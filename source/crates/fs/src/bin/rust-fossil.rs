use plan9_fs::native_fossil::{
    edit_image, format_image, restore_image, server, FossilEdit, FossilReader,
};
use plan9_fs::FsBlockReader;
use plan9_libventi::{Score, VentiConn};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use plan9_common::error::Error;

struct Image {
    file: File,
    length: u64,
}

impl FsBlockReader for Image {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        self.file
            .read_exact_at(buf, offset)
            .map_err(|_| Error::Eio)?;
        Ok(buf.len())
    }

    fn total_bytes(&self) -> u64 {
        self.length
    }

    fn sector_size(&self) -> usize {
        512
    }
}

fn inspect() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let usage = "usage: rust-fossil IMAGE [--venti ADDRESS] {ls|cat} PATH\n       rust-fossil IMAGE [--venti ADDRESS] serve LOOPBACK_ADDRESS\n       rust-fossil IMAGE serve-write NEW_PRIVATE_DIRECTORY\n       rust-fossil IMAGE serve-write-auth LOOPBACK_ADDRESS FACTOTUM_SOCKET {WRITER|--users FILE}\n       rust-fossil ctl PRIVATE_DIRECTORY {snapshot NAME|drop-snapshot NAME|reclaim}\n       rust-fossil IMAGE format SIZE_IN_BYTES\n       rust-fossil IMAGE edit {put PATH HOST_FILE|mkdir PATH|remove PATH|snapshot NAME|drop-snapshot NAME|reclaim} ...\n       rust-fossil IMAGE --venti ADDRESS archive\n       rust-fossil IMAGE --venti ADDRESS restore SIZE_IN_BYTES SCORE";
    if let [image, command, address, socket, writer] = args.as_slice() {
        if command == "serve-write-auth" {
            let address = address.to_str().ok_or(usage)?.parse()?;
            let writer = writer.to_str().ok_or(usage)?.to_owned();
            let auth = server::WriteAuth::new(socket.into(), writer)?;
            serve_write_auth(Path::new(image), address, auth)?;
            return Ok(());
        }
    }
    if let [image, command, address, socket, option, users] = args.as_slice() {
        if command == "serve-write-auth" && option == "--users" {
            let address = address.to_str().ok_or(usage)?.parse()?;
            let auth = server::WriteAuth::from_users_file(socket.into(), Path::new(users))?;
            serve_write_auth(Path::new(image), address, auth)?;
            return Ok(());
        }
    }
    if let [command, directory, operation, rest @ ..] = args.as_slice() {
        if command == "ctl" {
            let directory = Path::new(directory);
            let name = match (operation.as_bytes(), rest) {
                (b"snapshot" | b"drop-snapshot", [name]) => Some(name.as_bytes()),
                (b"reclaim", []) => None,
                _ => return Err(usage.into()),
            };
            return Ok(send_control(directory, operation.as_bytes(), name)?);
        }
    }
    if let [image, command, operations @ ..] = args.as_slice() {
        if command == "edit" {
            let mut remaining = operations;
            let mut edits = Vec::new();
            while let Some((action, arguments)) = remaining.split_first() {
                let (edit, rest) = match (action.to_str(), arguments) {
                    (Some("put"), [path, file, rest @ ..]) => (
                        FossilEdit::Put {
                            path: path.as_bytes(),
                            source: Path::new(file),
                        },
                        rest,
                    ),
                    (Some("mkdir"), [path, rest @ ..]) => {
                        (FossilEdit::Mkdir(path.as_bytes()), rest)
                    }
                    (Some("remove"), [path, rest @ ..]) => {
                        (FossilEdit::Remove(path.as_bytes()), rest)
                    }
                    (Some("snapshot"), [name, rest @ ..]) => {
                        (FossilEdit::Snapshot(name.as_bytes()), rest)
                    }
                    (Some("drop-snapshot"), [name, rest @ ..]) => {
                        (FossilEdit::DropSnapshot(name.as_bytes()), rest)
                    }
                    (Some("reclaim"), rest) => (FossilEdit::Reclaim, rest),
                    _ => return Err(usage.into()),
                };
                edits.push(edit);
                remaining = rest;
            }
            if edits.is_empty() {
                return Err(usage.into());
            }
            return Ok(edit_image(Path::new(image), &edits)?);
        }
    }
    if let [image, command, length] = args.as_slice() {
        if command == "serve-write" {
            return Ok(serve_write(Path::new(image), Path::new(length))?);
        }
        if command == "format" {
            return Ok(format_image(
                Path::new(image),
                length.to_str().ok_or(usage)?.parse()?,
            )?);
        }
    }
    if let [image, option, address, command, length, score] = args.as_slice() {
        if option == "--venti" && command == "restore" {
            let score = score.to_str().ok_or(usage)?;
            let score = Score::from_hex(score.strip_prefix("vac:").unwrap_or(score))
                .map_err(|error| error.to_string())?;
            let length = length.to_str().ok_or(usage)?.parse()?;
            let mut venti = VentiConn::new(address.to_str().ok_or(usage)?);
            venti.reconnect().map_err(|error| error.to_string())?;
            return Ok(restore_image(Path::new(image), length, &mut venti, &score)?);
        }
    }
    let (image_path, venti_address, command, path) = match args.as_slice() {
        [image, option, address, command] if option == "--venti" && command == "archive" => {
            (image, Some(address.to_str().ok_or(usage)?), command, None)
        }
        [image, command, path] => (image, None, command, Some(path)),
        [image, option, address, command, path] if option == "--venti" => (
            image,
            Some(address.to_str().ok_or(usage)?),
            command,
            Some(path),
        ),
        _ => return Err(usage.into()),
    };
    let file = File::open(image_path)?;
    let image = Image {
        length: file.metadata()?.len(),
        file,
    };
    if command == "serve" {
        let address = path
            .and_then(|address| address.to_str())
            .ok_or(usage)?
            .parse()?;
        serve(image, venti_address, address)?;
        return Ok(());
    }
    let mut venti = venti_address.map(VentiConn::new);
    if let Some(connection) = &mut venti {
        connection.reconnect().map_err(|error| error.to_string())?;
    }
    let mut reader =
        FossilReader::open(&image, venti.as_mut()).map_err(|error| error.strerror())?;
    let Some(path) = path else {
        let score = reader.archive()?;
        writeln!(io::stdout().lock(), "vac:{score}")?;
        return Ok(());
    };
    let node = reader
        .resolve(path.as_bytes())
        .map_err(|error| error.strerror())?;
    let mut output = io::stdout().lock();
    match command.to_str() {
        Some("ls") => {
            for child in reader.list(&node).map_err(|error| error.strerror())? {
                output.write_all(&child.name)?;
                output.write_all(if child.is_dir() { b"/\n" } else { b"\n" })?;
            }
        }
        Some("cat") => {
            let mut buffer = [0; 32 * 1024];
            let mut offset = 0;
            loop {
                let count = reader
                    .read(&node, offset, &mut buffer)
                    .map_err(|error| error.strerror())?;
                if count == 0 {
                    break;
                }
                output.write_all(&buffer[..count])?;
                offset += count as u64;
            }
        }
        _ => return Err(usage.into()),
    }
    output.flush()?;
    Ok(())
}

fn serve(image: Image, venti_address: Option<&str>, address: SocketAddr) -> io::Result<()> {
    if !address.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "serve requires a loopback address",
        ));
    }
    FossilReader::open(&image, connect_venti(venti_address)?.as_mut())
        .map_err(|error| io::Error::other(error.strerror()))?;
    let listener = TcpListener::bind(address)?;
    {
        let mut output = io::stdout().lock();
        writeln!(output, "{}", listener.local_addr()?)?;
        output.flush()?;
    }
    let image = Arc::new(image);
    let venti_address = venti_address.map(Arc::<str>::from);
    for socket in listener.incoming() {
        let socket = socket?;
        if Arc::strong_count(&image) > 32 {
            continue;
        }
        let image = image.clone();
        let venti_address = venti_address.clone();
        std::thread::Builder::new().spawn(move || {
            let result = (|| {
                socket.set_write_timeout(Some(Duration::from_secs(30)))?;
                let mut venti = connect_venti(venti_address.as_deref())?;
                let reader = FossilReader::open(&*image, venti.as_mut())
                    .map_err(|error| io::Error::other(error.strerror()))?;
                server::serve(reader, socket)
            })();
            if let Err(error) = result {
                eprintln!("rust-fossil: 9P session: {error}");
            }
        })?;
    }
    Ok(())
}

fn serve_write(image: &Path, directory: &Path) -> io::Result<()> {
    let image = Arc::new(server::WritableFossil::open(image)?);
    std::fs::DirBuilder::new().mode(0o700).create(directory)?;
    let socket_path = directory.join("9p");
    let control_path = directory.join("ctl");
    let result = (|| {
        let listener = UnixListener::bind(&socket_path)?;
        let control = UnixListener::bind(&control_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        std::fs::set_permissions(&control_path, std::fs::Permissions::from_mode(0o600))?;
        let control_image = image.clone();
        std::thread::Builder::new().spawn(move || {
            for connection in control.incoming() {
                let result = match connection {
                    Ok(stream) => serve_control(&control_image, stream),
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        eprintln!("rust-fossil: control listener: {error}");
                        break;
                    }
                };
                if let Err(error) = result {
                    eprintln!("rust-fossil: control session: {error}");
                }
            }
        })?;
        {
            let mut output = io::stdout().lock();
            writeln!(output, "{}", socket_path.display())?;
            output.flush()?;
        }
        for socket in listener.incoming() {
            let socket = socket?;
            if Arc::strong_count(&image) >= 34 {
                continue;
            }
            let image = image.clone();
            std::thread::Builder::new().spawn(move || {
                let result = (|| {
                    socket.set_write_timeout(Some(Duration::from_secs(30)))?;
                    image.serve(socket)
                })();
                if let Err(error) = result {
                    eprintln!("rust-fossil: writable 9P session: {error}");
                }
            })?;
        }
        Ok(())
    })();
    let _ = std::fs::remove_file(&control_path);
    let _ = std::fs::remove_file(&socket_path);
    let _ = std::fs::remove_dir(directory);
    result
}

fn serve_write_auth(image: &Path, address: SocketAddr, auth: server::WriteAuth) -> io::Result<()> {
    if !address.ip().is_loopback() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "serve-write-auth requires a loopback address"));
    }
    let image = Arc::new(server::WritableFossil::open(image)?);
    let auth = Arc::new(auth);
    let listener = TcpListener::bind(address)?;
    {
        let mut output = io::stdout().lock();
        writeln!(output, "{}", listener.local_addr()?)?;
        output.flush()?;
    }
    for socket in listener.incoming() {
        let socket = socket?;
        if Arc::strong_count(&image) > 32 {
            continue;
        }
        let image = Arc::clone(&image);
        let auth = Arc::clone(&auth);
        std::thread::Builder::new().spawn(move || {
            let result = (|| {
                let timeout = Some(Duration::from_secs(30));
                socket.set_read_timeout(timeout)?;
                socket.set_write_timeout(timeout)?;
                image.serve_authenticated(socket, &auth)
            })();
            if let Err(error) = result {
                eprintln!("rust-fossil: authenticated 9P session: {error}");
            }
        })?;
    }
    Ok(())
}

fn serve_control(image: &server::WritableFossil, mut stream: UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut line = Vec::new();
    let mut input = BufReader::new((&stream).take(271));
    input.read_until(b'\n', &mut line)?;
    let result = line
        .strip_suffix(b"\n")
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected one newline-terminated command",
            )
        })
        .and_then(|command| image.control(command));
    match result {
        Ok(()) => stream.write_all(b"ok\n"),
        Err(error) => writeln!(
            stream,
            "error {}",
            error.to_string().replace(['\n', '\r'], " ")
        ),
    }
}

fn send_control(directory: &Path, operation: &[u8], name: Option<&[u8]>) -> io::Result<()> {
    if name.is_some_and(|name| name.len() > 255 || name.contains(&b'\n')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid snapshot name",
        ));
    }
    let mut command = operation.to_vec();
    if let Some(name) = name {
        command.push(b' ');
        command.extend_from_slice(name);
    }
    command.push(b'\n');
    let mut socket = UnixStream::connect(directory.join("ctl"))?;
    socket.set_write_timeout(Some(Duration::from_secs(5)))?;
    socket.write_all(&command)?;
    let mut reply = String::new();
    BufReader::new(socket.take(1024)).read_line(&mut reply)?;
    match reply.as_str() {
        "ok\n" => Ok(()),
        response => Err(io::Error::other(
            response.strip_prefix("error ").and_then(|message| message.strip_suffix('\n'))
                .unwrap_or("missing or invalid Fossil control reply; check whether the change was committed"),
        )),
    }
}

fn connect_venti(address: Option<&str>) -> io::Result<Option<VentiConn>> {
    let Some(address) = address else {
        return Ok(None);
    };
    let mut venti = VentiConn::new(address);
    venti
        .reconnect()
        .map_err(|error| io::Error::other(error.to_string()))?;
    Ok(Some(venti))
}

fn main() -> std::process::ExitCode {
    match inspect() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rust-fossil: {error}");
            std::process::ExitCode::FAILURE
        }
    }
}
