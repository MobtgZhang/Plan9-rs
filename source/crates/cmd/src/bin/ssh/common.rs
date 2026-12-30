use alloc::{format, string::String, vec::Vec};
use cmd::syscall;
use linked_list_allocator::LockedHeap;
use sunset::{CliServ, Runner};

pub type Result<T> = core::result::Result<T, String>;
const HEAP_SIZE: usize = 768 * 1024;
const IO_SIZE: usize = 4096;

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

pub fn main(name: &str, run: impl FnOnce() -> Result<i32>) -> ! {
    unsafe {
        ALLOCATOR
            .lock()
            .init(core::ptr::addr_of_mut!(HEAP).cast(), HEAP_SIZE)
    };
    syscall::notify(Some(note));
    match run() {
        Ok(status) => syscall::exit(status),
        Err(error) => {
            syscall::write_all(2, format!("{name}: {error}\n").as_bytes());
            syscall::exit(255);
        }
    }
}

extern "C" fn note(_: *mut u8, message: *const u8) {
    if (0..6).all(|offset| unsafe { *message.add(offset) } == b"alarm\0"[offset]) {
        syscall::noted(0);
    }
    syscall::noted(1);
}

#[no_mangle]
unsafe extern "Rust" fn __getrandom_v03_custom(
    dest: *mut u8,
    len: usize,
) -> core::result::Result<(), getrandom::Error> {
    let path = syscall::make_cstr("/dev/random");
    let fd = syscall::open(path.as_ptr(), syscall::OREAD | syscall::OCEXEC);
    if fd < 0 {
        return Err(getrandom::Error::UNSUPPORTED);
    }
    let mut offset = 0;
    while offset < len {
        let count = syscall::read(fd, unsafe { dest.add(offset) }, len - offset);
        if count == syscall::EINTR {
            continue;
        }
        if count <= 0 {
            syscall::close(fd);
            return Err(getrandom::Error::UNEXPECTED);
        }
        offset += count as usize;
    }
    syscall::close(fd);
    Ok(())
}

pub fn random(data: &mut [u8]) -> Result<()> {
    getrandom::fill(data).map_err(|error| {
        if error == getrandom::Error::UNSUPPORTED {
            "cannot open /dev/random in this namespace".into()
        } else {
            "secure entropy unavailable from /dev/random; boot with a trusted RNG (QEMU: use make run-console or add virtio-rng-pci)".into()
        }
    })
}

pub fn protocol<T>(result: sunset::Result<T>) -> Result<T> {
    result.map_err(|error| format!("{error}"))
}

pub struct File(pub i64);

impl File {
    pub fn open(path: &str, mode: u32) -> Result<Self> {
        let path_c = c_string(path)?;
        let fd = syscall::open(path_c.as_ptr(), mode | syscall::OCEXEC);
        if fd < 0 {
            Err(format!("cannot open {path}"))
        } else {
            Ok(Self(fd))
        }
    }
}

impl Drop for File {
    fn drop(&mut self) {
        syscall::close(self.0);
    }
}

pub fn c_string(text: &str) -> Result<[u8; 256]> {
    if text.len() >= 256 || text.as_bytes().contains(&0) {
        return Err("invalid pathname or argument".into());
    }
    Ok(syscall::make_cstr(text))
}

pub fn read_file(path: &str, limit: usize) -> Result<Vec<u8>> {
    read_optional_file(path, limit)?.ok_or_else(|| format!("cannot open {path}"))
}

pub fn read_optional_file(path: &str, limit: usize) -> Result<Option<Vec<u8>>> {
    let name = c_string(path)?;
    let fd = syscall::open(name.as_ptr(), syscall::OREAD | syscall::OCEXEC);
    if fd == syscall::ENOENT {
        return Ok(None);
    }
    if fd < 0 {
        return Err(format!("cannot open {path}"));
    }
    read_contents(&File(fd), path, limit).map(Some)
}

pub fn read_contents(file: &File, path: &str, limit: usize) -> Result<Vec<u8>> {
    let mut contents = Vec::new();
    let mut data = zeroize::Zeroizing::new([0; IO_SIZE]);
    loop {
        let count = syscall::read(file.0, data.as_mut_ptr(), data.len());
        if count < 0 || contents.len() + count as usize > limit {
            return Err(format!("cannot read {path}"));
        }
        if count == 0 {
            return Ok(contents);
        }
        contents.extend_from_slice(&data[..count as usize]);
    }
}

pub fn pipe() -> Result<(File, File)> {
    let mut fds = [-1; 2];
    if syscall::pipe(&mut fds) < 0 {
        return Err("cannot create pipe".into());
    }
    Ok((File(fds[0]), File(fds[1])))
}

pub fn create(path: &str, flags: u32, mode: u32) -> Result<File> {
    let fd = syscall::create3(c_string(path)?.as_ptr(), flags | syscall::OCEXEC, mode);
    if fd < 0 {
        return Err(format!("cannot create {path} (error {fd})"));
    }
    Ok(File(fd))
}

pub fn mkdir(path: &str, mode: u32) -> Result<()> {
    let name = c_string(path)?;
    let fd = syscall::create3(name.as_ptr(), syscall::OREAD | syscall::OEXCL | syscall::OCEXEC,
        syscall::DMDIR | mode);
    if fd >= 0 {
        drop(File(fd));
    } else if fd != syscall::EEXIST {
        return Err(format!("cannot create directory {path} (error {fd})"));
    }
    Ok(())
}

pub fn stat_record(fd: i64, buffer: &mut [u8]) -> Result<&mut [u8]> {
    let count = syscall::fstat(fd, buffer);
    if count < 43 || count as usize > buffer.len() {
        return Err("cannot get file metadata".into());
    }
    Ok(&mut buffer[..count as usize])
}

pub fn stat_owner(record: &[u8]) -> Option<&[u8]> {
    let name = cmd::stat_name(record)?;
    let field = record.get(43 + name.len()..)?;
    let (len, bytes) = field.split_first_chunk::<2>()?;
    bytes.get(..u16::from_le_bytes(*len) as usize)
}

pub fn secure(file: &File, owner: &str, forbidden: u32, directory: bool) -> Result<()> {
    let mut buffer = [0; 1024];
    let record = stat_record(file.0, &mut buffer)?;
    let mode = u32::from_le_bytes(record[21..25].try_into().unwrap());
    let qtype = record[8];
    if mode & forbidden != 0 || (mode & syscall::DMDIR != 0) != directory
        || qtype & !0x80 != 0
        || !stat_owner(record).is_some_and(|name| name == owner.as_bytes() || name == b"root" || name == b"0")
    {
        return Err("unsafe SSH file ownership, type or permissions".into());
    }
    Ok(())
}

pub fn read_exact(fd: i64, mut data: &mut [u8]) -> Result<bool> {
    let total = data.len();
    while !data.is_empty() {
        let count = syscall::read(fd, data.as_mut_ptr(), data.len());
        if count == syscall::EINTR {
            continue;
        }
        if count == 0 && data.len() == total {
            return Ok(false);
        }
        if count <= 0 {
            return Err("read failed or ended mid-message".into());
        }
        data = &mut data[count as usize..];
    }
    Ok(true)
}

pub fn write_all(fd: i64, mut data: &[u8]) -> Result<()> {
    while !data.is_empty() {
        let count = syscall::write(fd, data.as_ptr(), data.len());
        if count == syscall::EINTR {
            continue;
        }
        if count <= 0 {
            return Err("write failed".into());
        }
        data = &data[count as usize..];
    }
    Ok(())
}

pub fn timed_read(fd: i64, data: &mut [u8], ms: u64) -> Result<Option<usize>> {
    let mut count = syscall::read_timeout(fd, data, ms);
    if count == syscall::ENOTSUP {
        // Console and regular files still use the traditional alarm path.
        syscall::alarm(ms);
        count = syscall::read(fd, data.as_mut_ptr(), data.len());
        syscall::alarm(0);
    }
    match count {
        syscall::EINTR | syscall::EAGAIN => Ok(None),
        count if count >= 0 => Ok(Some(count as usize)),
        _ => Err("read failed".into()),
    }
}

pub fn timed_write(fd: i64, data: &[u8], ms: u64) -> Result<usize> {
    let mut count = syscall::write_timeout(fd, data, ms);
    if count == syscall::ENOTSUP {
        syscall::alarm(ms);
        count = syscall::write(fd, data.as_ptr(), data.len());
        syscall::alarm(0);
    }
    match count {
        syscall::EINTR | syscall::EAGAIN => Ok(0),
        count if count > 0 => Ok(count as usize),
        _ => Err("write failed".into()),
    }
}

pub struct Buffer {
    data: [u8; IO_SIZE],
    start: usize,
    end: usize,
}

impl Default for Buffer {
    fn default() -> Self {
        Self {
            data: [0; IO_SIZE],
            start: 0,
            end: 0,
        }
    }
}

impl Buffer {
    pub fn empty(&self) -> bool {
        self.start == self.end
    }

    pub fn pending(&self) -> &[u8] {
        &self.data[self.start..self.end]
    }

    pub fn consume(&mut self, count: usize) {
        self.start += count;
    }

    pub fn refill(
        &mut self,
        read: impl FnOnce(&mut [u8]) -> Result<Option<usize>>,
    ) -> Result<Option<usize>> {
        self.start = 0;
        let count = read(&mut self.data)?;
        self.end = count.unwrap_or(0);
        Ok(count)
    }
}

pub struct Transport {
    fd: File,
    incoming: Buffer,
}

impl Transport {
    pub fn new(fd: File) -> Self {
        Self {
            fd,
            incoming: Buffer::default(),
        }
    }

    pub fn flush<CS: CliServ>(&self, runner: &mut Runner<'_, CS>) -> Result<()> {
        while !runner.output_buf().is_empty() {
            let count = timed_write(self.fd.0, runner.output_buf(), 30_000)?;
            if count == 0 {
                return Err("SSH transport write timed out".into());
            }
            runner.consume_output(count);
        }
        Ok(())
    }

    /// Pass pending network bytes to the runner before reading more from TCP.
    pub fn receive<CS: CliServ>(
        &mut self,
        runner: &mut Runner<'_, CS>,
        timeout: u64,
    ) -> Result<bool> {
        if !runner.is_input_ready() {
            return Ok(true);
        }
        if self.incoming.empty()
            && self
                .incoming
                .refill(|data| timed_read(self.fd.0, data, timeout))?
                == Some(0)
        {
            runner.close_input();
            return Ok(false);
        }
        if !self.incoming.empty() {
            let count = protocol(runner.input(self.incoming.pending()))?;
            self.incoming.consume(count);
        }
        Ok(true)
    }
}
