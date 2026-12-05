#[cfg(unix)]
fn run() -> std::io::Result<()> {
    use plan9_libplumb::plumber::Plumber;
    use plan9_servers::plumb::PlumbServer;
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let (path, plumber) = match arguments.as_slice() {
        [socket] => (socket, Plumber::new()),
        [socket, rules] => (socket, Plumber::with_rules_file(rules.as_ref(), false)?),
        [flag, socket, rules] if flag == "--allow-launch" => {
            (socket, Plumber::with_rules_file(rules.as_ref(), true)?)
        }
        _ => return Err(io::Error::other("usage: rust-plumber [--allow-launch] SOCKET [RULES]")),
    };
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let server = Arc::new(PlumbServer::new(plumber));
    let connections = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let stream = stream?;
        if connections.load(Ordering::Relaxed) >= 64 {
            continue;
        }
        connections.fetch_add(1, Ordering::Relaxed);
        let active = Arc::clone(&connections);
        let server = Arc::clone(&server);
        if let Err(reason) = std::thread::Builder::new().spawn(move || {
            let _ = server.serve(stream);
            active.fetch_sub(1, Ordering::Relaxed);
        }) {
            connections.fetch_sub(1, Ordering::Relaxed);
            eprintln!("rust-plumber: {reason}");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn main() {
    if let Err(reason) = run() {
        eprintln!("rust-plumber: {reason}");
        std::process::exit(1);
    }
}

#[cfg(not(unix))]
fn main() {
    eprintln!("rust-plumber requires Unix domain sockets");
    std::process::exit(1);
}
