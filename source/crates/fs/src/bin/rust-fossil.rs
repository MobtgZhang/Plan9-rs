use plan9_fs::native_fossil::{format_image, restore_image, server, FossilReader};
use plan9_fs::FsBlockReader;
use plan9_libventi::{Score, VentiConn};
use std::fs::File;
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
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
    let usage = "usage: rust-fossil IMAGE [--venti ADDRESS] {ls|cat} PATH\n       rust-fossil IMAGE [--venti ADDRESS] serve LOOPBACK_ADDRESS\n       rust-fossil IMAGE format SIZE_IN_BYTES\n       rust-fossil IMAGE --venti ADDRESS archive\n       rust-fossil IMAGE --venti ADDRESS restore SIZE_IN_BYTES SCORE";
    if let [image, command, length] = args.as_slice() {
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
