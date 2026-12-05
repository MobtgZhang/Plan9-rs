use plan9_servers::venti::wire::{serve_connection, MAX_BLOCK};
use plan9_servers::{VentiServer, VentiServerConfig};
use std::env;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_CONNECTIONS: usize = 64;

fn run() -> io::Result<()> {
    let arguments: Vec<_> = env::args().skip(1).collect();
    #[cfg(unix)]
    if let Some(arguments) = arguments.strip_prefix(&["format".to_owned()]) {
        return format_partition(arguments);
    }
    #[cfg(unix)]
    if let [command, rest @ ..] = arguments.as_slice() {
        use std::path::Path;
        match (command.as_str(), rest) {
            ("index-build", [arena, index, name, length]) => {
                return plan9_servers::venti::build_native_index(
                    Path::new(arena), Path::new(index), name, length.parse().map_err(io::Error::other)?,
                );
            }
            ("index-check", [arena, indexes @ ..]) if !indexes.is_empty() => {
                let paths: Vec<_> = indexes.iter().map(Path::new).collect();
                return plan9_servers::venti::check_native_index_sections(Path::new(arena), &paths);
            }
            ("index-build", _) => {
                return Err(io::Error::other("usage: rust-venti index-build ARENA INDEX NAME SIZE_IN_BYTES"));
            }
            ("index-check", _) => {
                return Err(io::Error::other("usage: rust-venti index-check ARENA INDEX [INDEX ...]"));
            }
            _ => {}
        }
    }
    let (readonly, arguments) = match arguments.strip_prefix(&["-r".to_owned()]) {
        Some(rest) => (true, rest),
        None => (false, arguments.as_slice()),
    };
    let [address, arena, indexes @ ..] = arguments else {
        return Err(io::Error::other("usage: rust-venti [-r] ADDRESS ARENA [INDEX ...]"));
    };
    let address: SocketAddr = address.parse().map_err(io::Error::other)?;
    let mut server = VentiServer::new(VentiServerConfig {
        arena_path: arena.clone(),
        max_block_size: MAX_BLOCK,
        ..Default::default()
    });
    if readonly { server.init_read_only() } else { server.init() }
        .map_err(|error| io::Error::other(error.to_string()))?;
    if !indexes.is_empty() {
        #[cfg(unix)]
        {
            let paths: Vec<_> = indexes.iter().map(std::path::Path::new).collect();
            server.open_native_index(&paths)?;
        }
        #[cfg(not(unix))]
        return Err(io::Error::other("native Venti index sections require Unix"));
    }
    let server = Arc::new(Mutex::new(server));
    let listener = TcpListener::bind(address)?;
    println!("{}", listener.local_addr()?);
    io::stdout().flush()?;
    let connections = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let mut stream = stream?;
        if connections.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
            continue;
        }
        stream.set_read_timeout(Some(Duration::from_secs(300)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
        connections.fetch_add(1, Ordering::Relaxed);
        let active = Arc::clone(&connections);
        let server = Arc::clone(&server);
        if let Err(error) = std::thread::Builder::new().spawn(move || {
            if let Err(error) = serve_connection(&mut stream, &server, readonly) {
                if !matches!(error.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset) {
                    eprintln!("rust-venti: {error}");
                }
            }
            active.fetch_sub(1, Ordering::Relaxed);
        }) {
            connections.fetch_sub(1, Ordering::Relaxed);
            eprintln!("rust-venti: {error}");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn format_partition(arguments: &[String]) -> io::Result<()> {
    let (version, arguments) = match arguments.strip_prefix(&["-4".to_owned()]) {
        Some(rest) => (4, rest),
        None => (5, arguments),
    };
    let [path, prefix, block_size, arena_size, count] = arguments else {
        return Err(io::Error::other(
            "usage: rust-venti format [-4] PATH NAME_PREFIX BLOCK_BYTES ARENA_BYTES COUNT",
        ));
    };
    plan9_servers::venti::format_native_partition(
        std::path::Path::new(path),
        prefix,
        version,
        block_size.parse().map_err(io::Error::other)?,
        arena_size.parse().map_err(io::Error::other)?,
        count.parse().map_err(io::Error::other)?,
    )
}

fn main() {
    if let Err(error) = run() {
        eprintln!("rust-venti: {error}");
        std::process::exit(1);
    }
}
