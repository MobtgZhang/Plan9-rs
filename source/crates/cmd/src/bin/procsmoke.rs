#![no_std]
#![no_main]
#![cfg_attr(any(target_arch = "mips64", target_arch = "sparc64"), feature(asm_experimental_arch))]

use plan9_libsys::{self as syscall, EINTR, RFCFDG, RFFDG, RFMEM, RFNOWAIT, RFPROC};
#[cfg(any(target_arch = "mips64", target_arch = "powerpc64"))]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

#[path = "../ipc.rs"]
mod ipc;

#[global_allocator]
static IPC_ALLOCATOR: linked_list_allocator::LockedHeap = linked_list_allocator::LockedHeap::empty();
static mut IPC_HEAP: [u8; 4096] = [0; 4096];
static IPC_CHANNEL: plan9_ipc::Channel<usize> = plan9_ipc::Channel::with_capacity(1);
static IPC_DIRECT: plan9_ipc::Channel<usize> = plan9_ipc::Channel::with_capacity(0);

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const NOTE_PC: usize = 15;
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64"))]
const NOTE_PC: usize = 31;
#[cfg(any(target_arch = "riscv64", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
const NOTE_PC: usize = 32;
#[cfg(target_arch = "mips64")]
const REGISTER_SP: usize = 29;
#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
const REGISTER_SP: usize = 1;
#[cfg(target_arch = "sparc64")]
const REGISTER_SP: usize = 14;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const REGISTER_SP: usize = 18;
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64", target_arch = "riscv64"))]
const REGISTER_SP: usize = NOTE_PC + 2;
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
const REGISTER_SIZE: usize = 20 * 8;
#[cfg(any(target_arch = "aarch64", target_arch = "loongarch64", target_arch = "riscv64"))]
const REGISTER_SIZE: usize = (REGISTER_SP + 1) * 8;
#[cfg(target_arch = "mips64")]
const REGISTER_SIZE: usize = 36 * 8;
#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
const REGISTER_SIZE: usize = 38 * 8;
const IO_ERROR: i64 = -3;
const CRASH_MARKER: u64 = 0x37c1_1fc3_b5e2_a069;
const CRASH_SNAPSHOT: &[u8] = b"/tmp/procsmoke.snap\0";

static SAVED_PC: AtomicUsize = AtomicUsize::new(0);
#[cfg(any(target_arch = "mips64", target_arch = "powerpc64"))]
static SAVED_ENTRY_REGISTER: AtomicU64 = AtomicU64::new(0);
#[cfg(target_arch = "mips64")]
const ENTRY_REGISTER: usize = 25;
#[cfg(target_arch = "powerpc64")]
const ENTRY_REGISTER: usize = 12;
static ASYNC_NOTES: AtomicUsize = AtomicUsize::new(0);
static DEADLINE_NOTES: AtomicUsize = AtomicUsize::new(0);
static CLOSED_PIPE_NOTES: AtomicUsize = AtomicUsize::new(0);
static SHARED_DATA: AtomicUsize = AtomicUsize::new(1);

fn check(condition: bool, message: &str) {
    if !condition {
        syscall::write_all(2, message.as_bytes());
        syscall::write_all(2, b"\n");
        syscall::exits(message);
    }
}

fn check_random(ready: bool) -> ! {
    let random = syscall::open(c"/dev/random".as_ptr().cast(), syscall::OREAD);
    let urandom = syscall::open(c"/dev/urandom".as_ptr().cast(), syscall::OREAD);
    check(random >= 0 && urandom >= 0, "open both random devices");

    let mut first = [0; 32];
    let mut second = [0; 32];
    let result = syscall::read(random, first.as_mut_ptr(), first.len());
    if ready {
        check(result == first.len() as i64, "read from /dev/random");
        check(syscall::read(urandom, second.as_mut_ptr(), second.len()) == second.len() as i64,
            "read from /dev/urandom");
        check(first != second && first != [0; 32] && second != [0; 32],
            "return distinct samples from both devices");
        let mut block = [0; 4096];
        for _ in 0..257 {
            check(syscall::read(urandom, block.as_mut_ptr(), block.len()) == block.len() as i64,
                "read past the CSPRNG reseed interval");
        }
    } else {
        check(result == IO_ERROR, "fail closed when /dev/random is unseeded");
        check(syscall::read(urandom, second.as_mut_ptr(), second.len()) == IO_ERROR,
            "fail closed when /dev/urandom is unseeded");
    }
    syscall::close(random);
    syscall::close(urandom);
    cmd::outln("random-smoke-ok");
    syscall::exit(0)
}

fn check_passwords() -> ! {
    let user = b"glenda\0".as_ptr();
    let root = b"root\0".as_ptr();
    let empty = b"\0".as_ptr();
    let old = b"demo-old\0".as_ptr();
    let new = b"demo-new\0".as_ptr();
    let former = b"authbefore\0".as_ptr();
    let renamed = b"authafter\0".as_ptr();
    check(syscall::auth(former, old) < 0, "recreated name must not inherit the old password");
    check(syscall::auth(renamed, old) == 0, "renamed account keeps its password");
    check(syscall::auth(root, empty) < 0, "deny empty unset credentials");
    check(syscall::auth(user, old) == 0, "authenticate root-provisioned password");
    check(syscall::change_password(root, empty, old) == 0, "set a root password for permission checks");
    check(syscall::login(user, empty) == 0 && syscall::getuid() == 1000, "enter unprivileged account");
    check(syscall::open(b"/etc/shadow\0".as_ptr(), syscall::OREAD) < 0, "protect shadow file");
    let account = b"unprivileged:x:12345:12345::/usr/unprivileged:/bin/rc\0";
    check(syscall::update_account(core::ptr::null(), account.as_ptr(), false) < 0, "deny unprivileged account edits");
    check(syscall::create_group(c"forbidden".as_ptr().cast(), 9001) < 0, "deny unprivileged group edits");
    check(syscall::login(root, old) < 0 && syscall::getuid() == 1000, "deny transition to uid 0");
    check(syscall::setuid(1000, 0, root) < 0 && syscall::getgid() == 1000, "deny forgery of group and login name");
    check(syscall::change_password(root, old, new) < 0, "deny password reset for another account");
    check(syscall::change_password(user, empty, new) < 0, "deny changes without old password");
    check(syscall::change_password(user, old, new) == 0, "allow authenticated self-service password change");
    check(syscall::auth(user, old) < 0 && syscall::auth(user, new) == 0, "accept only the new password");
    check(syscall::auth(root, old) == 0, "preserve other account records");
    cmd::outln("password-smoke-ok");
    syscall::exit(0);
}

fn check_pci(address: &str, class: &str, require_bars: bool) {
    let prefix = b"#$/pci/";
    let mut path = [0u8; 32];
    let suffix = prefix.len() + address.len();
    check(suffix + 4 <= path.len(), "PCI address fits in the device path");
    path[..prefix.len()].copy_from_slice(prefix);
    path[prefix.len()..suffix].copy_from_slice(address.as_bytes());
    path[suffix..suffix + 3].copy_from_slice(b"ctl");
    let ctl = syscall::open(path.as_ptr(), 0);
    path[suffix..suffix + 3].copy_from_slice(b"raw");
    let raw = syscall::open(path.as_ptr(), 0);
    check(ctl >= 0 && raw >= 0, "open PCI control and configuration files");
    let mut text = [0; 256];
    let size = syscall::read(ctl, text.as_mut_ptr(), text.len());
    check(size > 0, "read PCI control report");
    let mut fields = core::str::from_utf8(&text[..size as usize]).unwrap().split_ascii_whitespace();
    check(fields.next() == Some(class), "read the PCI class");
    let ids = fields.next().and_then(|field| field.split_once('/')).unwrap();
    let vendor = u16::from_str_radix(ids.0, 16).unwrap();
    let device = u16::from_str_radix(ids.1, 16).unwrap();
    let [vendor_lo, vendor_hi] = vendor.to_le_bytes();
    let [device_lo, device_hi] = device.to_le_bytes();
    let expected = [vendor_lo, vendor_hi, device_lo, device_hi];
    let mut config = [0; 256];
    check(syscall::read(raw, config.as_mut_ptr(), 4) == 4 && config[..4] == expected,
        "read the aligned PCI vendor and device IDs");
    check(syscall::seek(raw, 2, 0) == 2 && syscall::read(raw, config.as_mut_ptr(), 2) == 2
        && config[..2] == expected[2..], "read the aligned PCI device ID");
    check(syscall::seek(raw, 1, 0) == 1 && syscall::read(raw, config.as_mut_ptr(), 3) == 3
        && config[..3] == expected[1..], "read unaligned PCI config bytes");
    let mut class_bytes = class.rsplit('.').map(|value| u8::from_str_radix(value, 16).unwrap());
    check(syscall::pread(raw, &mut config[..3], 9) == 3
        && class_bytes.by_ref().eq(config[..3].iter().copied()), "read the raw PCI class bytes");
    let mut bars = fields.skip(1).peekable();
    check(!require_bars || bars.peek().is_some(), "PCI BAR resources present");
    while let Some(bar) = bars.next() {
        let (index, value) = bar.split_once(':').unwrap();
        let index = index.parse::<u64>().unwrap();
        let value = u64::from_str_radix(value, 16).unwrap();
        let size = bars.next().unwrap().parse::<u64>().unwrap();
        let width = if value & 7 == 4 { 8 } else { 4 };
        config[..8].fill(0);
        check(index < 6 && size.is_power_of_two()
            && syscall::pread(raw, &mut config[..width], 0x10 + 4 * index) == width as i64
            && u64::from_le_bytes(config[..8].try_into().unwrap()) == value, "read the reported PCI BAR");
    }
    check(syscall::seek(raw, 255, 0) == 255 && syscall::read(raw, config.as_mut_ptr(), 4) == 1
        && syscall::read(raw, config.as_mut_ptr(), 4) == 0, "stop at the PCI configuration limit");
    check(syscall::write(raw, config.as_ptr(), 1) < 0, "deny writes through a read-only PCI descriptor");
    syscall::close(raw);
    syscall::close(ctl);
}

fn check_sd_io(raw: *const u8, partition: *const u8, start: u64, sector: usize) -> ! {
    const LENGTH: usize = 8192;
    check(matches!(sector, 512 | 4096), "supported test sector size");
    let raw = syscall::open(raw, syscall::ORDWR);
    let part = syscall::open(partition, syscall::ORDWR);
    check(raw >= 0 && part >= 0 && start > 0, "open disposable SD test partition");
    let base = start * sector as u64;
    let guard = [0x9d; 4096];
    check(syscall::pwrite(raw, &guard[..sector], base - sector as u64) == sector as i64,
        "write preceding guard sector");
    check(syscall::pwrite(raw, &guard[..sector], base + LENGTH as u64) == sector as i64,
        "write following guard sector");
    let mut expected = [0x5a; LENGTH];
    check(syscall::pwrite(part, &expected, 0) == LENGTH as i64, "initialize test partition");
    let mut bulk = [0u8; LENGTH];
    check(syscall::pread(part, &mut bulk, 0) == LENGTH as i64 && bulk == expected,
        "read back multi-page partition write");
    let mut seed = 0x1234_5678u32;
    let mut input = [0u8; 1536];
    let mut output = [0u8; 1536];
    for round in 0..512 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let offset = (seed as usize) % (LENGTH + 1);
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let count = (seed as usize) % input.len() + 1;
        let effective = count.min(LENGTH - offset);
        for (index, byte) in input[..count].iter_mut().enumerate() {
            *byte = (round ^ index ^ (index >> 8)) as u8;
        }
        check(syscall::pwrite(part, &input[..count], offset as u64) == effective as i64,
            "unaligned SD write count and partition clipping");
        expected[offset..offset + effective].copy_from_slice(&input[..effective]);
        output.fill(0x7b);
        check(syscall::pread(part, &mut output[..count], offset as u64) == effective as i64,
            "unaligned SD read count and partition clipping");
        check(output[..effective] == expected[offset..offset + effective] && output[effective..].iter().all(|&byte| byte == 0x7b),
            "unaligned SD read data and buffer boundary");
    }
    for (index, chunk) in expected.chunks(sector).enumerate() {
        check(syscall::pread(raw, &mut bulk[..sector], base + (index * sector) as u64) == sector as i64
            && bulk[..sector] == *chunk, "raw data matches all partition writes");
    }
    for offset in [base - sector as u64, base + LENGTH as u64] {
        check(syscall::pread(raw, &mut bulk[..sector], offset) == sector as i64
            && bulk[..sector] == guard[..sector], "partition must preserve neighboring sectors");
    }
    check(syscall::pread(part, &mut output[..1], LENGTH as u64) == 0
        && syscall::pwrite(part, &input[..1], LENGTH as u64) == 0, "partition EOF");
    syscall::close(part);
    syscall::close(raw);
    cmd::outln("sd-io-stress-ok");
    syscall::exit(0);
}

fn check_image_tail(path: *const u8) -> ! {
    let fd = syscall::open(path, syscall::OREAD);
    let mut bytes = [0; 21];
    check(fd >= 0 && syscall::pread(fd, &mut bytes, 256 * 1024) == bytes.len() as i64
        && &bytes == b"\ndistributed-read-ok\n", "read the marker beyond direct volume blocks");
    syscall::close(fd);
    cmd::outln("distributed-read-ok");
    syscall::exit(0);
}

fn check_fat32_write(raw_path: *const u8) -> ! {
    const OTRUNC: u32 = 0x10;
    let parent = c"/tmp/fs-image/nested/directory with a long name";
    let original = c"/tmp/fs-image/nested/directory with a long name/Mixed name.bin";
    let renamed = c"/tmp/fs-image/nested/directory with a long name/Renamed file.bin";
    let child = syscall::create3(parent.as_ptr().cast(), syscall::OREAD, syscall::DMDIR | 0o755);
    check(child >= 0 && syscall::close(child) == 0, "create a long FAT32 directory name");
    let empty = c"/tmp/fs-image/nested/empty";
    let empty2 = c"/tmp/fs-image/nested/empty2";
    let first = syscall::create3(empty.as_ptr().cast(), syscall::ORDWR, 0o644);
    let second = syscall::create3(empty2.as_ptr().cast(), syscall::ORDWR, 0o644);
    let (mut stat1, mut stat2) = ([0; 256], [0; 256]);
    check(first >= 0 && second >= 0 && syscall::fstat(first, &mut stat1) > 21
        && syscall::fstat(second, &mut stat2) > 21 && stat1[13..21] != stat2[13..21],
        "give clusterless FAT32 files distinct identities");
    syscall::close(first);
    syscall::close(second);
    check(syscall::remove(empty.as_ptr().cast()) == 0 && syscall::remove(empty2.as_ptr().cast()) == 0,
        "delete clusterless FAT32 files");
    let fd = syscall::create3(original.as_ptr().cast(), syscall::ORDWR, 0o644);
    let mut output = [0xff; 96];
    let marker = b"fat32-guest-write-ok\n";
    check(fd >= 0 && syscall::pwrite(fd, b"start", 0) == 5
        && syscall::pwrite(fd, marker, 8195) == marker.len() as i64,
        "extend a FAT32 file across several clusters");
    check(syscall::pread(fd, &mut output, 8140) == (55 + marker.len()) as i64
        && output[..55].iter().all(|&b| b == 0) && &output[55..55 + marker.len()] == marker,
        "zero-fill a FAT32 extension and read across the cluster boundary");
    check(syscall::remove(parent.as_ptr().cast()) < 0, "refuse to remove a nonempty FAT32 directory");
    let new_name = b"Renamed file.bin";
    let mut change = [0xff; 49 + 16];
    change[..2].copy_from_slice(&63u16.to_le_bytes());
    change[41..43].copy_from_slice(&16u16.to_le_bytes());
    change[43..59].copy_from_slice(new_name);
    change[59..].fill(0);
    check(syscall::fwstat(fd, &change) == change.len() as i64,
        "rename an open FAT32 file and keep its identity");
    let other = syscall::open(renamed.as_ptr().cast(), syscall::OREAD);
    check(other >= 0 && syscall::open(original.as_ptr().cast(), syscall::OREAD) < 0
        && syscall::fstat(fd, &mut stat1) > 21 && syscall::fstat(other, &mut stat2) > 21
        && stat1[13..21] == stat2[13..21], "preserve FAT32 qid across a rename");
    syscall::close(other);
    let mut resize = [0xff; 49];
    resize[..2].copy_from_slice(&47u16.to_le_bytes());
    resize[33..41].copy_from_slice(&4u64.to_le_bytes());
    resize[41..].fill(0);
    check(syscall::fwstat(fd, &resize) == resize.len() as i64
        && syscall::pread(fd, &mut output, 0) == 4 && &output[..4] == b"star",
        "shrink a FAT32 file across cluster boundaries");
    check(syscall::chmod(renamed.as_ptr().cast(), 0o555) == 0
        && syscall::pwrite(fd, b"x", 0) < 0
        && syscall::open(renamed.as_ptr().cast(), syscall::ORDWR) < 0
        && syscall::remove(renamed.as_ptr().cast()) < 0,
        "apply the FAT32 read-only attribute to new and existing handles");
    check(syscall::chmod(renamed.as_ptr().cast(), 0o755) == 0
        && syscall::pwrite(fd, b"fat32-guest-write-ok\n", 0) == marker.len() as i64,
        "clear the FAT32 read-only attribute and rewrite the file");
    syscall::close(fd);
    check(syscall::chmod(renamed.as_ptr().cast(), 0o555) == 0, "persist FAT32 read-only permission");
    check(syscall::open(raw_path, syscall::OWRITE) < 0, "reserve the FAT32 device against raw writes");
    let scratch = c"/tmp/fs-image/nested/scratch";
    let scratch_file = c"/tmp/fs-image/nested/scratch/out";
    let dir = syscall::create3(scratch.as_ptr().cast(), syscall::OREAD, syscall::DMDIR | 0o755);
    check(dir >= 0 && syscall::close(dir) == 0, "create a scratch directory");
    let fd = syscall::create3(scratch_file.as_ptr().cast(), syscall::ORDWR, 0o644);
    check(fd >= 0 && syscall::pwrite(fd, marker, 0) == marker.len() as i64,
        "write data before truncation");
    let truncated = syscall::open(scratch_file.as_ptr().cast(), syscall::OWRITE | OTRUNC);
    check(truncated >= 0 && syscall::close(truncated) == 0
        && syscall::pread(fd, &mut output, 0) == 0, "truncate a FAT32 file through an open pathname");
    check(syscall::setuid(1000, 1000, c"glenda".as_ptr().cast()) == 0
        && syscall::pwrite(fd, marker, 0) < 0
        && syscall::open(scratch_file.as_ptr().cast(), syscall::OWRITE) < 0
        && syscall::remove(scratch_file.as_ptr().cast()) < 0,
        "deny FAT32 mutations after dropping privileges, including inherited open files");
    syscall::close(fd);
    cmd::outln("fat32-write-ok");
    syscall::exit(0);
}

fn clock_sample(fd: i64) -> [u64; 4] {
    let mut bytes = [0; 32];
    check(syscall::read(fd, bytes.as_mut_ptr(), bytes.len()) == 32, "read four binary clock fields");
    core::array::from_fn(|index| u64::from_be_bytes(bytes[index * 8..][..8].try_into().unwrap()))
}

fn clock_control(fd: i64, opcode: u8, value: u64) {
    let mut message = [opcode; 9];
    message[1..].copy_from_slice(&value.to_be_bytes());
    check(syscall::write(fd, message.as_ptr(), message.len()) == 9, "write a binary clock control");
}

fn check_clock() -> ! {
    const SECOND: u64 = 1_000_000_000;
    let fd = syscall::open(b"/dev/bintime\0".as_ptr(), 2);
    let special_fd = syscall::open(b"#c/bintime\0".as_ptr(), 0);
    let time_fd = syscall::open(b"/dev/time\0".as_ptr(), 2);
    check(fd >= 0 && special_fd >= 0 && time_fd >= 0, "open the clock device and its namespace alias");
    let mut text = [0; 100];
    check(syscall::read(time_fd, text.as_mut_ptr(), text.len()) == 100, "read the five text clock fields");
    check(syscall::read(time_fd, text.as_mut_ptr(), 1) == 0, "read time at EOF");
    let mut text_fields = core::str::from_utf8(&text).unwrap().split_ascii_whitespace();
    let text_seconds = text_fields.next().unwrap().parse::<u64>().unwrap();
    check(text_fields.count() == 4, "count the five text clock fields");

    let first = clock_sample(fd);
    let alias = clock_sample(special_fd);
    check(first[0] >= text_seconds * SECOND && first[0] / SECOND >= 1_767_225_600
        && first[2] > 0 && alias[0] >= first[0], "decode the big-endian wall clock and frequency");
    let mut short = [0; 8];
    check(syscall::read(fd, short.as_mut_ptr(), 7) == 0, "skip partial binary clock fields");
    check(syscall::read(fd, short.as_mut_ptr(), 8) == 8, "read just the Unix nanoseconds field");
    check(syscall::seek(fd, 0, 1) == 40, "sequential reads advance the binary clock descriptor offset");

    clock_control(fd, b'f', first[2] * 2);
    let changed = clock_sample(fd);
    check(changed[0] >= first[0] && changed[3] >= first[3] && changed[2] == first[2] * 2,
        "change reported frequency without a time discontinuity");
    clock_control(fd, b'f', first[2]);

    let set = 1_961_629_323 * SECOND;
    clock_control(fd, b'n', set);
    let before_trim = clock_sample(fd);
    check((set..set + SECOND).contains(&before_trim[0]) && before_trim[3] >= changed[3],
        "set Unix nanoseconds without changing monotonic time");
    let mut trim = [b'd'; 13];
    trim[1..9].copy_from_slice(&(SECOND as i64).to_be_bytes());
    trim[9..].copy_from_slice(&1i32.to_be_bytes());
    check(syscall::write(fd, trim.as_ptr(), trim.len()) == 13, "begin a positive clock trim");
    check(syscall::sleep_ms(150) == 0, "sleep during clock trim");
    let after_trim = clock_sample(fd);
    check(after_trim[0] - before_trim[0] >= after_trim[3] - before_trim[3] + 50_000_000,
        "advance the wall clock faster during clock trim");
    check(syscall::write(time_fd, b"1961629320\n".as_ptr(), 11) == 11
        && (1_961_629_320..1_961_629_323).contains(&syscall::time(0)), "set the same clock through the text device");
    clock_control(fd, b'n', first[0] + clock_sample(fd)[3] - first[3]);
    cmd::outln("clock-smoke-ok");
    syscall::exit(0)
}

fn check_errstr() -> ! {
    let mut error = [0; 128];
    check(syscall::close(-1) == -4, "retain the bad descriptor return code");
    check(syscall::getpid() > 0 && syscall::errstr(&mut error) == 0
        && error.starts_with(b"fd out of range or not open\0"), "read error after a successful syscall");

    let mut message = *b"abc\xc3";
    check(syscall::errstr(&mut message) == 0 && message[0] == 0, "swap with the cleared error");
    check(syscall::errstr(&mut error) == 0 && error.starts_with(b"abc\0"), "truncate an incomplete UTF-8 sequence");
    let mut short = *b"\xc3\xa9\xc3\xa9\0";
    check(syscall::errstr(&mut short) == 0 && short == *b"fd o\0", "truncate an ASCII error for a short buffer");
    let mut tiny = [0; 4];
    check(syscall::errstr(&mut tiny) == 0 && tiny.starts_with(b"\xc3\xa9\0"), "truncate an outgoing error at a UTF-8 boundary");

    let mut large = [b'x'; 256];
    check(syscall::errstr(&mut large) == 0 && large[0] == 0, "install an oversized error string");
    large.fill(b'y');
    check(syscall::errstr(&mut large) == 0 && large[..127].iter().all(|&byte| byte == b'x')
        && large[127] == 0 && large[128..].iter().all(|&byte| byte == b'y'), "cap the exchange at ERRMAX");

    check(syscall::errstr(&mut []) == -10 && syscall::errstr(&mut error) == 0
        && error.starts_with(b"bad arg in system call\0"), "reject a zero-length error buffer");
    let result = unsafe { syscall::syscall2(syscall::SYS_ERRSTR, 0, error.len() as u64) };
    check(result == -24 && syscall::errstr(&mut error) == 0
        && error.starts_with(b"bad address\0"), "reject a null error buffer");

    check(syscall::notify(Some(note_handler)) == 0, "register an alarm note handler for errstr");
    syscall::alarm(30);
    check(syscall::sleep_ms(500) == EINTR, "interrupt a blocking syscall");
    error.fill(0);
    check(syscall::errstr(&mut error) == 0 && error.starts_with(b"interrupted\0"), "read the asynchronous syscall error");
    check(syscall::notify(None) == 0, "remove the alarm note handler");

    let mut marker = *b"keep\0";
    check(syscall::errstr(&mut marker) == 0, "set a parent error marker");
    let child = syscall::fork();
    check(child >= 0, "fork to check per-process error strings");
    if child == 0 {
        syscall::close(-1);
        syscall::sleep_ms(30);
        syscall::exit(-4);
    }
    check(syscall::wait(child as i32) == -4, "return a negative exit status from a successful wait");
    error.fill(0);
    check(syscall::errstr(&mut error) == 0 && error.starts_with(b"keep\0"), "preserve the parent error on a successful wait");
    cmd::outln("errstr-smoke-ok");
    syscall::exit(0)
}

fn check_pipe_pair([first, second]: [i64; 2]) {
    check(first >= 0 && second >= 0, "open both pipe endpoints");
    let duplicate = syscall::dup(first);
    check(duplicate >= 0 && syscall::close(first) == 0, "duplicate pipe endpoint");
    check(syscall::seek(duplicate, 0, 0) < 0, "pipe endpoints cannot seek");

    let mut byte = 0;
    check(syscall::write(duplicate, b"a".as_ptr(), 1) == 1
        && syscall::write(second, b"b".as_ptr(), 1) == 1, "write in both directions");
    check(syscall::read(duplicate, &mut byte, 1) == 1 && byte == b'b', "read first endpoint");
    check(syscall::close(duplicate) == 0, "close last copy of pipe endpoint");
    check(syscall::read(second, &mut byte, 1) == 1 && byte == b'a', "drain closed pipe peer");
    check(syscall::read(second, &mut byte, 1) == 0, "EOF after draining closed pipe peer");
    let notes = CLOSED_PIPE_NOTES.load(Ordering::Relaxed);
    check(syscall::notify(Some(closed_pipe_note)) == 0, "register closed-pipe note handler");
    check(syscall::write(second, b"c".as_ptr(), 1) == IO_ERROR, "write to closed pipe peer");
    check(CLOSED_PIPE_NOTES.load(Ordering::Relaxed) == notes + 1, "receive closed-pipe note");
    check(syscall::notify(None) == 0, "unregister closed-pipe note handler");
    check(syscall::close(second) == 0, "close second pipe endpoint");
}

fn read_pipe_request(fd: i64, mut output: &mut [u8]) {
    while !output.is_empty() {
        let count = syscall::read(fd, output.as_mut_ptr(), output.len());
        check(count > 0 && count as usize <= output.len(), "read local 9P request");
        output = &mut output[count as usize..];
    }
}

fn reply_pipe_request(fd: i64, kind: u8, tag: [u8; 2], data: &[u8]) {
    let mut reply = [0; 1024];
    let size = 7 + data.len();
    reply[..4].copy_from_slice(&(size as u32).to_le_bytes());
    reply[4] = kind + 1;
    reply[5..7].copy_from_slice(&tag);
    reply[7..size].copy_from_slice(data);
    check(syscall::write(fd, reply.as_ptr(), size) == size as i64, "reply to local 9P request");
}

fn export_request(fd: i64, kind: u8, tag: u16, data: &[u8]) {
    let mut frame = [0; 128];
    let length = 7 + data.len();
    frame[..4].copy_from_slice(&(length as u32).to_le_bytes());
    frame[4] = kind;
    frame[5..7].copy_from_slice(&tag.to_le_bytes());
    frame[7..length].copy_from_slice(data);
    check(syscall::write(fd, frame.as_ptr(), length) == length as i64, "send exportfs request");
}

fn export_response(fd: i64, kind: u8, tag: u16, message: &str) -> [u8; 1024] {
    let mut frame = [0; 1024];
    read_pipe_request(fd, &mut frame[..7]);
    let length = u32::from_le_bytes(frame[..4].try_into().unwrap()) as usize;
    check((7..=frame.len()).contains(&length), "exportfs response length");
    read_pipe_request(fd, &mut frame[7..length]);
    check(frame[4] == kind && frame[5..7] == tag.to_le_bytes(), message);
    frame
}

fn export_directory_request(fd: i64, tag: u16, offset: u64, count: u32) {
    let mut request = [0u8; 16];
    request[..4].copy_from_slice(&1u32.to_le_bytes());
    request[4..12].copy_from_slice(&offset.to_le_bytes());
    request[12..16].copy_from_slice(&count.to_le_bytes());
    export_request(fd, 116, tag, &request);
}

fn start_exportfs(root: &core::ffi::CStr) -> (i64, i64) {
    let mut pipe = [-1; 2];
    check(syscall::pipe(&mut pipe) == 0, "pipe for exportfs test");
    let [client, server] = pipe;
    let pid = syscall::rfork(RFPROC | RFFDG);
    check(pid >= 0, "fork exportfs test server");
    if pid == 0 {
        syscall::close(client);
        check(syscall::dup2(server, 0) == 0 && syscall::dup2(server, 1) == 1, "redirect exportfs transport");
        syscall::close(server);
        let argv = [c"exportfs".as_ptr().cast(), c"-r".as_ptr().cast(), root.as_ptr().cast(), core::ptr::null()];
        syscall::exec(c"/bin/exportfs".as_ptr().cast(), argv.as_ptr());
        syscall::exits("cannot execute exportfs");
    }
    syscall::close(server);
    (pid, client)
}

fn check_private_exportfs_mount() -> ! {
    let source = c"/tmp/exportfs-private-source";
    let target = c"/tmp/exportfs-private-target";
    let alias = c"/tmp/exportfs-private-alias";
    let source_file = c"/tmp/exportfs-private-source/payload";
    let mounted_file = c"/tmp/exportfs-private-alias/payload";
    let content = b"local 9P over a pipe";

    for path in [source, target, alias] {
        let fd = syscall::create3(path.as_ptr().cast(), syscall::OREAD, syscall::DMDIR | 0o700);
        check(fd >= 0 && syscall::close(fd) == 0, "create private exportfs test directory");
    }

    let worker = syscall::rfork(RFPROC | RFFDG | syscall::RFNAMEG);
    check(worker >= 0, "fork a client with a private namespace");
    if worker == 0 {
        syscall::alarm(15_000);
        let (server, transport) = start_exportfs(source);
        check(syscall::mount(transport, -1, target.as_ptr().cast(), syscall::MCREATE, core::ptr::null()) == 0,
            "mount user-space exportfs over a pipe");
        check(syscall::close(transport) == 0, "the mount retains the 9P transport");
        check(syscall::bind(target.as_ptr().cast(), alias.as_ptr().cast(), syscall::MCREATE) == 0,
            "bind the mounted 9P root at a second path");

        let fd = syscall::create3(mounted_file.as_ptr().cast(), syscall::OWRITE, 0o600);
        check(fd >= 0, "create a file through the bound 9P mount");
        check(syscall::write(fd, content.as_ptr(), content.len()) == content.len() as i64,
            "write a file through the bound 9P mount");
        check(syscall::close(fd) == 0, "clunk the written file");
        let fd = syscall::open(mounted_file.as_ptr().cast(), syscall::OREAD);
        let mut output = [0; 64];
        check(fd >= 0 && syscall::read(fd, output.as_mut_ptr(), output.len()) == content.len() as i64
            && &output[..content.len()] == content, "read back the file through 9P");
        check(syscall::close(fd) == 0, "clunk the read file");

        check(syscall::rendezvous(0x9f50, 1) == 2, "report the active private mount");
        check(syscall::rendezvous(0x9f51, 1) == 2, "keep the mount active during the isolation check");
        check(syscall::unmount(core::ptr::null(), alias.as_ptr().cast()) == 0
            && syscall::unmount(core::ptr::null(), target.as_ptr().cast()) == 0,
            "remove the bind and the private mount");
        check(syscall::open(mounted_file.as_ptr().cast(), syscall::OREAD) == syscall::ENOENT,
            "restore the local directory after unmount");
        check(syscall::wait(server as i32) == 0, "exportfs exits after the last mount reference closes");
        syscall::exit(0);
    }

    syscall::alarm(20_000);
    check(syscall::rendezvous(0x9f50, 2) == 1, "wait for the private mount");
    for path in [mounted_file, c"/tmp/exportfs-private-target/payload"] {
        check(syscall::open(path.as_ptr().cast(), syscall::OREAD) == syscall::ENOENT,
            "the parent cannot resolve the child's private mount");
    }
    check(syscall::rendezvous(0x9f51, 2) == 1, "release the client after checking isolation");
    check(syscall::wait(worker as i32) == 0, "reap the private namespace client");
    for path in [source_file, source, target, alias] {
        check(syscall::remove(path.as_ptr().cast()) == 0, "remove private exportfs test files");
    }
    cmd::outln("private-exportfs-mount-ok");
    syscall::exit(0)
}

fn mount_ramfs(target: &core::ffi::CStr, backing: &core::ffi::CStr) -> i64 {
    let mut transport = [-1; 2];
    check(syscall::pipe(&mut transport) == 0, "open ramfs transport");
    let [client, server] = transport;
    let pid = syscall::rfork(RFPROC | RFFDG);
    check(pid >= 0, "fork ramfs server");
    if pid == 0 {
        syscall::close(client);
        check(syscall::dup2(server, 0) == 0 && syscall::dup2(server, 1) == 1, "redirect ramfs transport");
        syscall::close(server);
        let argv = [c"ramfs".as_ptr().cast(), c"-s".as_ptr().cast(), backing.as_ptr().cast(), core::ptr::null()];
        syscall::exec(c"/bin/ramfs".as_ptr().cast(), argv.as_ptr());
        syscall::exits("cannot execute ramfs");
    }
    syscall::close(server);
    check(syscall::mount(client, -1, target.as_ptr().cast(), syscall::MCREATE, core::ptr::null()) == 0,
        "mount the user-space ramfs server");
    check(syscall::close(client) == 0, "retain ramfs only through the mount");
    pid
}

fn check_ramfs_mount() -> ! {
    const PAYLOAD: &[u8] = b"private user-space file data";
    let target = c"/tmp/ramfs-private";
    let original = c"/tmp/ramfs-private/original";
    let renamed = c"/tmp/ramfs-private/renamed";
    let backing = c"/tmp/ramfs-private.ext4";
    let image = syscall::create3(backing.as_ptr().cast(), syscall::ORDWR | syscall::OEXCL, 0o600);
    check(image >= 0, "create a private backing file");
    // Include a legacy P9RAMFS1 image to exercise migration through the real
    // stdio mount. The root record is followed by one regular-file record.
    let mut legacy = [0; 12 + 25 + 24 + 8 + PAYLOAD.len()];
    legacy[..8].copy_from_slice(b"P9RAMFS1");
    let legacy_len = legacy.len() as u32;
    for (offset, value) in [
        (8, legacy_len), (12, u32::MAX), (16, syscall::DMDIR | 0o700),
        (28, 1), (41, 0o600), (53, 8), (57, PAYLOAD.len() as u32),
    ] {
        legacy[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    legacy[36] = b'/';
    legacy[61..69].copy_from_slice(b"original");
    legacy[69..].copy_from_slice(PAYLOAD);
    check(syscall::pwrite(image, &legacy, 0) == legacy.len() as i64 && syscall::close(image) == 0,
        "prepare legacy data for EXT4 migration");
    let fd = syscall::create3(target.as_ptr().cast(), syscall::OREAD, syscall::DMDIR | 0o700);
    check(fd >= 0 && syscall::close(fd) == 0, "create ramfs mountpoint");

    let worker = syscall::rfork(RFPROC | RFFDG | syscall::RFNAMEG);
    check(worker >= 0, "fork private ramfs client");
    if worker == 0 {
        syscall::alarm(15_000);
        let server = mount_ramfs(target, backing);
        let fd = syscall::open(original.as_ptr().cast(), syscall::ORDWR);
        let mut output = [0; 64];
        check(fd >= 0 && syscall::pread(fd, &mut output, 0) == PAYLOAD.len() as i64
            && &output[..PAYLOAD.len()] == PAYLOAD, "read the migrated legacy file");
        check(fd >= 0 && syscall::write(fd, PAYLOAD.as_ptr(), PAYLOAD.len()) == PAYLOAD.len() as i64,
            "write the migrated EXT4 file");
        check(syscall::pwrite(fd, b"x", 32 * 1024) < 0, "reject writes beyond the ramfs file limit");

        let mut rename = [0xff; 49 + 7];
        rename[..2].copy_from_slice(&54u16.to_le_bytes());
        rename[41..43].copy_from_slice(&7u16.to_le_bytes());
        rename[43..50].copy_from_slice(b"renamed");
        rename[50..].fill(0);
        check(syscall::fwstat(fd, &rename) == rename.len() as i64, "rename a 9P file with its fid open");
        check(syscall::open(original.as_ptr().cast(), syscall::OREAD) == syscall::ENOENT,
            "remove the original ramfs name");
        let new_fd = syscall::open(renamed.as_ptr().cast(), syscall::OREAD);
        check(new_fd >= 0, "open the renamed ramfs file");
        let (mut before, mut after) = ([0; 128], [0; 128]);
        check(syscall::fstat(fd, &mut before) > 21 && syscall::fstat(new_fd, &mut after) > 21
            && before[13..21] == after[13..21], "retain the file qid after rename");
        for open_fd in [fd, new_fd] {
            check(syscall::pread(open_fd, &mut output, 0) == PAYLOAD.len() as i64
                && &output[..PAYLOAD.len()] == PAYLOAD, "read the unchanged data through both fids");
        }

        check(syscall::rendezvous(0x9f60, 1) == 2 && syscall::rendezvous(0x9f61, 1) == 2,
            "keep ramfs mounted during namespace isolation check");
        check(syscall::unmount(core::ptr::null(), target.as_ptr().cast()) == 0,
            "detach ramfs with open descriptors");
        check(syscall::pread(fd, &mut output, 0) == PAYLOAD.len() as i64
            && &output[..PAYLOAD.len()] == PAYLOAD, "use an open fid after unmount");
        check(syscall::close(fd) == 0 && syscall::close(new_fd) == 0,
            "close the final ramfs references");
        check(syscall::wait(server as i32) == 0, "reap ramfs after transport EOF");

        let server = mount_ramfs(target, backing);
        let restored = syscall::open(renamed.as_ptr().cast(), syscall::OREAD);
        check(restored >= 0 && syscall::pread(restored, &mut output, 0) == PAYLOAD.len() as i64
            && &output[..PAYLOAD.len()] == PAYLOAD, "restore renamed data from EXT4");
        check(syscall::close(restored) == 0, "close the restored file");
        check(syscall::unmount(core::ptr::null(), target.as_ptr().cast()) == 0
            && syscall::wait(server as i32) == 0, "detach and reap the replacement ramfs");
        syscall::exit(0);
    }

    syscall::alarm(20_000);
    check(syscall::rendezvous(0x9f60, 2) == 1, "wait for the private ramfs mount");
    check(syscall::open(renamed.as_ptr().cast(), syscall::OREAD) == syscall::ENOENT,
        "hide the private ramfs file from the parent namespace");
    check(syscall::rendezvous(0x9f61, 2) == 1 && syscall::wait(worker as i32) == 0,
        "release and reap the ramfs client");
    check(syscall::remove(target.as_ptr().cast()) == 0
        && syscall::remove(backing.as_ptr().cast()) == 0, "remove the mountpoint and EXT4 fixture");
    cmd::outln("ramfs-mount-ok");
    syscall::exit(0)
}

fn read_service_pid(fd: i64) -> i64 {
    let mut line = [0; 24];
    for end in 0..line.len() {
        check(syscall::read(fd, line[end..].as_mut_ptr(), 1) == 1, "read ramfs readiness");
        if line[end] == b'\n' {
            return core::str::from_utf8(&line[..end]).ok().and_then(|text| text.parse().ok())
                .filter(|pid| *pid > 0).unwrap_or(-1);
        }
    }
    -1
}

fn start_ramfs_supervisor(arguments: &[*const u8]) -> (i64, i64) {
    let mut status = [-1; 2];
    check(syscall::pipe(&mut status) == 0, "create supervisor readiness pipe");
    let supervisor = syscall::rfork(RFPROC | RFFDG);
    check(supervisor >= 0, "fork ramfs supervisor");
    if supervisor == 0 {
        syscall::close(status[0]);
        check(syscall::dup2(status[1], 1) == 1, "redirect ramfs readiness");
        syscall::close(status[1]);
        syscall::exec(arguments[0], arguments.as_ptr());
        syscall::exits("cannot execute ramfs supervisor");
    }
    syscall::close(status[1]);
    (supervisor, status[0])
}

fn stop_ramfs_supervisor(supervisor: i64) {
    let note = open_proc(supervisor, b"/note", syscall::OWRITE);
    check(note >= 0 && syscall::write(note, b"interrupt".as_ptr(), 9) == 9, "stop the supervisor");
    syscall::close(note);
    check(syscall::wait(supervisor as i32) == 0, "stop and reap the supervisor");
}

fn check_ramfs_supervised(backing: *const u8, recovered: bool) -> ! {
    let target = c"/tmp/ramfs-supervised".as_ptr().cast();
    let service = c"/srv/procsmoke-ramfs".as_ptr().cast();
    let file = c"/tmp/ramfs-supervised/data".as_ptr().cast();
    let dir = syscall::create3(target, syscall::OREAD, syscall::DMDIR | 0o700);
    check(dir >= 0 && syscall::close(dir) == 0, "create a dedicated mountpoint");
    let program = c"/bin/ramfs".as_ptr().cast();
    let (supervisor, status) = start_ramfs_supervisor(&[program, service, target, backing, core::ptr::null()]);
    syscall::alarm(20_000);
    let first = read_service_pid(status);
    check(first > 0, "announce the first mounted generation");
    let published = syscall::open(service, syscall::ORDWR);
    check(published >= 0 && syscall::close(published) == 0, "open published service as its owner");
    let mut output = [0; 8];
    let old = if recovered {
        let fd = syscall::open(file, syscall::ORDWR);
        check(fd >= 0 && syscall::pread(fd, &mut output, 0) == 6 && &output[..6] == b"second",
            "restore the file from the booted checkpoint");
        fd
    } else {
        syscall::create3(file, syscall::ORDWR, 0o600)
    };
    let first_payload: &[u8] = if recovered { b"replay" } else { b"first" };
    check(old >= 0 && syscall::pwrite(old, first_payload, 0) == first_payload.len() as i64,
        "write in the first generation");
    check(ctl(first, b"kill"), "terminate the first service worker");
    check(syscall::pread(old, &mut output, 0) < 0, "fail a read on the previous generation's fid");
    let second = read_service_pid(status);
    check(second > 0 && second != first, "announce a fresh service worker");
    let new = syscall::open(file, syscall::ORDWR);
    check(new >= 0 && syscall::pread(new, &mut output, 0) == first_payload.len() as i64
        && &output[..first_payload.len()] == first_payload, "restore data after service restart");
    check(new >= 0 && syscall::pwrite(new, b"second", 0) == 6 &&
        syscall::pread(new, &mut output, 0) == 6 && &output[..6] == b"second",
        "read and write through the replacement mount");
    syscall::close(old);
    syscall::close(new);
    stop_ramfs_supervisor(supervisor);
    check(syscall::open(service, syscall::OREAD) == syscall::ENOENT, "remove the published channel on stop");
    check(syscall::open(file, syscall::OREAD) == syscall::ENOENT, "detach the stopped service");
    check(syscall::close(status) == 0 && syscall::remove(target) == 0, "clean up the readiness pipe and mountpoint");
    syscall::alarm(0);
    let image = syscall::open(backing, syscall::OREAD);
    let mut magic = [0; 2];
    check(image >= 0 && syscall::pread(image, &mut magic, 1080) == 2 && magic == [0x53, 0xef]
        && syscall::close(image) == 0, "backing file contains an EXT superblock");
    cmd::outln("ramfs-persistent-ok");
    syscall::exit(0)
}

fn check_ramfs_dependencies() -> ! {
    let services = [c"/srv/procsmoke-base-a", c"/srv/procsmoke-base-b", c"/srv/procsmoke-dependent"]
        .map(|name| name.as_ptr().cast());
    let targets = [c"/tmp/ramfs-base-a", c"/tmp/ramfs-base-b", c"/tmp/ramfs-dependent"]
        .map(|name| name.as_ptr().cast());
    let images = [c"/tmp/ramfs-base-a.ext4", c"/tmp/ramfs-base-b.ext4", c"/tmp/ramfs-dependent.ext4"]
        .map(|name| name.as_ptr().cast());
    let account = cmd::passwd::lookup_name("glenda").expect("glenda service test account");
    for (target, image) in targets.into_iter().zip(images) {
        for (path, mode) in [(target, syscall::DMDIR | 0o700), (image, 0o600)] {
            let fd = syscall::create3(path, syscall::OREAD | syscall::OEXCL, mode);
            check(fd >= 0 && syscall::close(fd) == 0
                && syscall::chown(path, account.uid, account.gid) == 0, "prepare a service-account-owned fixture");
        }
    }
    let program = c"/bin/ramfs".as_ptr().cast();
    let user = c"-u".as_ptr().cast();
    let glenda = c"glenda".as_ptr().cast();
    let depends = c"-d".as_ptr().cast();
    let start_provider = |index: usize| start_ramfs_supervisor(&[
        program, user, glenda, services[index], targets[index], images[index], core::ptr::null(),
    ]);
    let (dependent, readiness) = start_ramfs_supervisor(&[
        program, user, glenda, depends, services[0], depends, services[1],
        services[2], targets[2], images[2], core::ptr::null(),
    ]);
    syscall::alarm(35_000);
    let (provider_a, ready_a) = start_provider(0);
    let first_a = read_service_pid(ready_a);
    check(first_a > 0, "publish the first provider as glenda");
    syscall::sleep_ms(600);
    check(syscall::open(services[2], syscall::ORDWR) == syscall::ENOENT,
        "hold the dependent service while a provider is unavailable");
    let (provider_b, ready_b) = start_provider(1);
    check(read_service_pid(ready_b) > 0, "publish the second provider");
    let first = read_service_pid(readiness);
    check(first > 0, "publish the dependent after both providers are ready");
    let mut stat = [0; 128];
    let size = syscall::stat(services[2], stat.as_mut_ptr(), stat.len());
    check(size >= 43 && size as usize <= stat.len() && stat[..size as usize].windows(6).any(|name| name == b"glenda"),
        "publish the service under its configured account");

    let data = c"/tmp/ramfs-dependent/data".as_ptr().cast();
    let check_result = |success, failure| {
        if success {
            return;
        }
        let mut error = [0; 128];
        if syscall::errstr(&mut error) == 0 {
            let message = error.split(|&byte| byte == 0).next().unwrap_or_default();
            syscall::write_all(2, message);
            syscall::write_all(2, b"\n");
        }
        check(false, failure);
    };
    let old = syscall::create3(data, syscall::ORDWR, 0o600);
    check_result(old >= 0, "create data file through the dependent service");
    check_result(syscall::write(old, b"live".as_ptr(), 4) == 4, "persist data through the dependent service");
    stop_ramfs_supervisor(provider_a);
    syscall::close(ready_a);
    let deadline = syscall::time(1) + 5_000;
    loop {
        let open = syscall::open(services[2], syscall::ORDWR);
        if open == syscall::ENOENT {
            break;
        }
        check(open >= 0 && syscall::close(open) == 0 && syscall::time(1) < deadline,
            "wait for the dependent publication to be revoked");
        syscall::sleep_ms(50);
    }
    let mut contents = [0; 4];
    check(syscall::pread(old, &mut contents, 0) < 0, "retire the dependent's old session");
    let other = syscall::open(services[1], syscall::ORDWR);
    check(other >= 0 && syscall::close(other) == 0, "leave the other provider available");
    let (provider_a, ready_a) = start_provider(0);
    let second_a = read_service_pid(ready_a);
    check(second_a > 0 && second_a != first_a, "replace the retired provider");
    let second = read_service_pid(readiness);
    check(second > 0 && second != first, "restart the dependent on the replacement generation");
    let new = syscall::open(data, syscall::OREAD);
    check(new >= 0 && syscall::pread(new, &mut contents, 0) == 4 && &contents == b"live",
        "restore persisted data in the replacement generation");
    check(syscall::pread(old, &mut contents, 0) < 0, "keep the old session retired after replacement");
    for fd in [old, new, readiness, ready_a, ready_b] {
        check(syscall::close(fd) == 0, "close service test descriptors");
    }
    for supervisor in [dependent, provider_a, provider_b] {
        stop_ramfs_supervisor(supervisor);
    }
    for (service, (target, image)) in services.into_iter().zip(targets.into_iter().zip(images)) {
        check(syscall::open(service, syscall::ORDWR) == syscall::ENOENT
            && syscall::remove(target) == 0 && syscall::remove(image) == 0, "remove withdrawn service fixtures");
    }
    syscall::alarm(0);
    cmd::outln("ramfs-dependencies-ok");
    syscall::exit(0)
}

fn network_stat(field: &str) -> usize {
    let fd = syscall::open(c"/net/ipifc/stats".as_ptr().cast(), syscall::OREAD);
    check(fd >= 0, "open network statistics");
    let mut output = [0; 1024];
    let count = syscall::read(fd, output.as_mut_ptr(), output.len());
    syscall::close(fd);
    check(count > 0, "read network statistics");
    core::str::from_utf8(&output[..count as usize]).ok()
        .and_then(|text| text.lines().find_map(|line| line.strip_prefix(field)?.parse().ok()))
        .unwrap_or_else(|| syscall::exits("missing network statistic"))
}

fn check_network_budget() -> ! {
    let clone = c"/net/udp/clone".as_ptr().cast();
    let before = network_stat("Conversations: ");
    let refused = network_stat("ConversationsRefused: ");
    let limit = if syscall::getuid() == 0 {
        network_stat("ConversationLimit: ").saturating_sub(before)
    } else {
        network_stat("UserConversationLimit: ")
    };
    let mut sockets = [-1; 64];
    check((2..=sockets.len()).contains(&limit), "usable network conversation budget");
    for fd in &mut sockets[..limit] {
        *fd = syscall::open(clone, syscall::ORDWR);
        check(*fd >= 0, "allocate a conversation within its budget");
    }
    check(syscall::open(clone, syscall::ORDWR) < 0, "reject a conversation above its budget");
    check(network_stat("ConversationsRefused: ") == refused + 1, "count the rejected conversation");
    let mut id = [0; 32];
    check(syscall::read(sockets[0], id.as_mut_ptr(), id.len()) > 0,
        "previous conversation stays usable at capacity");
    check(syscall::close(sockets[limit - 1]) == 0, "release one conversation");
    sockets[limit - 1] = syscall::open(clone, syscall::ORDWR);
    check(sockets[limit - 1] >= 0, "reuse the released capacity");
    for fd in &sockets[..limit] {
        check(syscall::close(*fd) == 0, "release a conversation");
    }
    check(network_stat("Conversations: ") == before, "restore the conversation count");
    if syscall::getuid() != 0 {
        check_socket_buffer_budget();
        check_packet_queue_budget();
    }
    cmd::outln("network-budget-ok");
    syscall::exit(0)
}

fn check_socket_buffer_budget() {
    const SOCKET_BYTES: usize = 2 * 8192;
    let bytes = network_stat("UserSocketBufferBytes: ");
    let limit = network_stat("UserSocketBufferLimit: ");
    let refused = network_stat("SocketBuffersRefused: ");
    let capacity = limit.saturating_sub(bytes) / SOCKET_BYTES;
    let mut sockets = [-1; 16];
    check((1..sockets.len()).contains(&capacity), "usable TCP socket buffer capacity");

    let announce = |fd| {
        let message = b"announce 127.0.0.1!0";
        syscall::write(fd, message.as_ptr(), message.len()) == message.len() as i64
    };
    for fd in &mut sockets[..=capacity] {
        *fd = syscall::open(c"/net/tcp/clone".as_ptr().cast(), syscall::ORDWR);
        check(*fd >= 0, "allocate an unbound conversation without reserving socket buffers");
    }
    for fd in &sockets[..capacity] {
        check(announce(*fd), "reserve TCP buffers within the UID budget");
    }
    check(network_stat("UserSocketBufferBytes: ") == bytes + capacity * SOCKET_BYTES,
        "count both directions of each TCP socket");
    check(!announce(sockets[capacity]), "reject binding a socket above the UID budget");
    check(network_stat("SocketBuffersRefused: ") == refused + 1, "count the rejected socket reservation");
    check(syscall::close(sockets[0]) == 0 && announce(sockets[capacity]),
        "release listener buffers and retry the same conversation");
    for fd in &sockets[1..=capacity] {
        check(syscall::close(*fd) == 0, "release TCP listener");
    }
    check(network_stat("UserSocketBufferBytes: ") == bytes, "restore the original UID socket usage");
    cmd::outln("network-socket-budget-ok");
}

fn check_packet_queue_budget() {
    let bytes = network_stat("UserPacketQueueBytes: ");
    let limit = network_stat("UserPacketQueueLimit: ");
    let refused = network_stat("PacketQueuesRefused: ");
    let mut sockets = [-1; 16];
    for fd in &mut sockets {
        *fd = syscall::open(c"/net/udp/clone".as_ptr().cast(), syscall::ORDWR);
        check(*fd >= 0, "allocate a UDP conversation before reserving its queue");
    }
    let control = |fd, message: &[u8]| syscall::write(fd, message.as_ptr(), message.len()) == message.len() as i64;
    let announce = |fd| control(fd, b"announce 127.0.0.1!0");
    check(announce(sockets[0]), "reserve the first UDP queue");
    let per_queue = network_stat("UserPacketQueueBytes: ") - bytes;
    check(per_queue > 0, "account for the announced UDP queue");
    let capacity = (limit - bytes) / per_queue;
    check((1..sockets.len()).contains(&capacity), "usable UDP queue capacity");

    for fd in &sockets[1..capacity] {
        check(announce(*fd), "reserve a UDP queue within the UID budget");
    }
    check(network_stat("UserPacketQueueBytes: ") == bytes + capacity * per_queue,
        "account for each UDP queue reservation");
    check(!announce(sockets[capacity]), "reject a UDP queue above the UID budget");
    check(network_stat("PacketQueuesRefused: ") == refused + 1, "count the rejected UDP queue reservation");
    check(control(sockets[0], b"headers") && announce(sockets[capacity]),
        "return the datagram queue when enabling UDP headers mode");
    check(!control(sockets[0], b"noheaders"), "reject restoring UDP datagram mode while the budget is full");
    check(syscall::close(sockets[capacity]) == 0 && control(sockets[0], b"noheaders"),
        "restore UDP datagram mode after releasing the competing queue");
    for fd in sockets.into_iter().enumerate().filter_map(|(index, fd)| (index != capacity).then_some(fd)) {
        check(syscall::close(fd) == 0, "release UDP conversation");
    }
    check(network_stat("UserPacketQueueBytes: ") == bytes, "restore the original UID packet queue usage");
    cmd::outln("network-packet-budget-ok");
}

fn udp_endpoint(address: &[u8]) -> (i64, i64) {
    let control = syscall::open(c"/net/udp/clone".as_ptr().cast(), syscall::ORDWR);
    check(control >= 0, "clone a UDP conversation");

    let prefix = b"/net/udp/";
    let suffix = b"/data\0";
    let mut path = [0; 32];
    path[..prefix.len()].copy_from_slice(prefix);
    let count = syscall::read(control, path[prefix.len()..].as_mut_ptr(), 10);
    check((1..=10).contains(&count), "read the UDP conversation number");
    let end = prefix.len() + count as usize;
    path[end..end + suffix.len()].copy_from_slice(suffix);

    check(syscall::write(control, address.as_ptr(), address.len()) == address.len() as i64,
        "connect the loopback UDP conversation");
    let data = syscall::open(path.as_ptr(), syscall::ORDWR);
    check(data >= 0, "open a UDP conversation's data file");
    (control, data)
}

fn check_network_pending() -> ! {
    let (receiver_control, receiver) = udp_endpoint(b"connect 127.0.0.1!47719 127.0.0.1!47718");
    let (sender_control, sender) = udp_endpoint(b"connect 127.0.0.1!47718 127.0.0.1!47719");
    let mut ready = [-1; 2];
    check(syscall::pipe(&mut ready) == 0, "create UDP test synchronization pipe");
    let child = syscall::fork();
    check(child >= 0, "fork a UDP reader");
    let mut byte = 0;
    if child == 0 {
        syscall::close(ready[0]);
        check(syscall::write(ready[1], b"r".as_ptr(), 1) == 1, "start waiting for UDP data");
        check(syscall::read(receiver, &mut byte, 1) == 1 && byte == b'a',
            "read a datagram sent by another guest process while waiting");

        check(syscall::notify(Some(note_handler)) == 0, "register UDP alarm handler");
        syscall::alarm(40);
        check(syscall::read(receiver, &mut byte, 1) == EINTR, "interrupt an empty UDP read with a note");
        check(syscall::notify(None) == 0, "remove UDP alarm handler");
        check(syscall::write(ready[1], b"c".as_ptr(), 1) == 1, "confirm UDP read cancellation");
        check(syscall::read(receiver, &mut byte, 1) == 1 && byte == b'b',
            "reuse the same UDP conversation after cancellation");
        syscall::exit(0);
    }

    syscall::close(ready[1]);
    for (state, payload) in [(b'r', b'a'), (b'c', b'b')] {
        check(syscall::read(ready[0], &mut byte, 1) == 1 && byte == state, "wait for UDP reader state");
        syscall::sleep_ms(50);
        check(syscall::write(sender, &payload, 1) == 1, "send a loopback UDP datagram");
    }
    check(syscall::wait(child as i32) == 0, "reap the UDP reader");
    for fd in [receiver, sender, receiver_control, sender_control, ready[0]] {
        check(syscall::close(fd) == 0, "release the UDP test descriptors");
    }
    cmd::outln("network-pending-ok");
    syscall::exit(0)
}

fn check_tcp_connect_cancel() -> ! {
    let before = network_stat("SocketBufferBytes: ");
    let fd = syscall::open(c"/net/tcp/clone".as_ptr().cast(), syscall::ORDWR);
    check(fd >= 0, "clone a TCP conversation before canceling connect");
    check(syscall::notify(Some(note_handler)) == 0, "register TCP alarm handler");
    syscall::alarm(40);
    let connect = b"connect 10.0.2.199!47720";
    check(syscall::write(fd, connect.as_ptr(), connect.len()) == EINTR, "interrupt an unanswered TCP connect");
    syscall::alarm(0);
    check(syscall::notify(None) == 0, "remove TCP alarm handler");
    check(network_stat("SocketBufferBytes: ") == before, "canceling connect releases its TCP socket buffers");

    let announce = b"announce 127.0.0.1!0";
    check(syscall::write(fd, announce.as_ptr(), announce.len()) == announce.len() as i64,
        "reuse the same TCP control file after cancellation");
    check(syscall::close(fd) == 0, "close the listener after retrying the TCP control file");
    cmd::outln("network-connect-cancel-ok");
    syscall::exit(0)
}

fn check_exportfs_create() {
    let path = c"/tmp/exportfs-create-smoke".as_ptr().cast();
    syscall::remove(path);
    let (pid, client) = start_exportfs(c"/tmp");
    export_request(client, 100, u16::MAX, b"\x00\x04\x00\x00\x06\x009P2000");
    export_response(client, 101, u16::MAX, "negotiate create test version");
    export_request(client, 104, 1, b"\x01\x00\x00\x00\xff\xff\xff\xff\x00\x00\x00\x00");
    export_response(client, 105, 1, "attach for exportfs create test");
    export_request(client, 110, 2, b"\x01\x00\x00\x00\x02\x00\x00\x00\x00\x00");
    export_response(client, 111, 2, "clone the create directory fid");
    export_request(client, 114, 3, b"\x02\x00\x00\x00\x15\x00exportfs-create-smoke\x80\x01\x00\x00\x42");
    export_response(client, 115, 3, "create a file with ORDWR and ORCLOSE");
    export_request(client, 118, 4, b"\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00data");
    let written = export_response(client, 119, 4, "write through the created fid");
    check(written[7..11] == 4u32.to_le_bytes(), "write all bytes to created file");
    export_request(client, 114, 5, b"\x01\x00\x00\x00\x15\x00exportfs-create-smoke\x80\x01\x00\x00\x02");
    export_response(client, 107, 5, "reject a second create with the same name");
    export_request(client, 116, 6, b"\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00");
    let read = export_response(client, 117, 6, "read through the created fid");
    check(&read[7..15] == b"\x04\x00\x00\x00data", "duplicate create preserves existing data");
    export_request(client, 120, 7, &2u32.to_le_bytes());
    export_response(client, 121, 7, "clunk the ORCLOSE fid");
    let mut record = [0; 256];
    check(syscall::stat(path, record.as_mut_ptr(), record.len()) < 0, "ORCLOSE removes the created file");
    export_request(client, 114, 8, b"\x01\x00\x00\x00\x15\x00exportfs-create-smoke\xc0\x01\x00\x80\x00");
    let directory = export_response(client, 115, 8, "create a directory after the failed create");
    check(directory[7] & 0x80 != 0, "Rcreate returns a directory qid");
    export_directory_request(client, 9, 0, 128);
    let empty = export_response(client, 117, 9, "read the created directory");
    check(empty[7..11] == 0u32.to_le_bytes(), "the new directory is empty");
    export_request(client, 122, 10, &1u32.to_le_bytes());
    export_response(client, 123, 10, "remove the directory through its created fid");
    syscall::close(client);
    check(syscall::wait(pid as i32) == 0, "exportfs exits after the create test");
}

fn flush_export_request(client: i64, kind: u8, request: &[u8]) {
    export_request(client, kind, 9, request);
    syscall::sleep_ms(100);
    export_request(client, 124, 10, &1u32.to_le_bytes());
    export_response(client, 125, 10, "another fid responds while the remote operation waits");
    export_request(client, 108, 11, &9u16.to_le_bytes());
    export_response(client, 109, 11, "flush the pending operation on the exported 9P mount");
}

fn request_export_rename(client: i64, tag: u16, fid: u32, name: &[u8; 15]) {
    let mut wstat = [0xff; 55 + 15];
    wstat[..4].copy_from_slice(&fid.to_le_bytes());
    wstat[4..6].copy_from_slice(&64u16.to_le_bytes());
    wstat[6..8].copy_from_slice(&62u16.to_le_bytes());
    wstat[47..49].copy_from_slice(&(name.len() as u16).to_le_bytes());
    wstat[49..64].copy_from_slice(name);
    wstat[64..].fill(0);
    export_request(client, 126, tag, &wstat);
}

fn check_exportfs_rename(client: i64) {
    let ready = cmd::open_read("/tmp/mnt9p/rename-ready");
    let release = cmd::open_read("/tmp/mnt9p/rename-release");
    check(ready >= 0 && release >= 0, "open exportfs rename barriers");
    let walk = b"\x01\x00\x00\x00\x06\x00\x00\x00\x01\x00\x0f\x00rename-original";
    export_request(client, 110, 19, walk);
    export_response(client, 111, 19, "walk to the original filename");
    let mut pending = *walk;
    pending[4] = 7;
    export_request(client, 110, 20, &pending);
    let mut byte = 0;
    check(syscall::pread(ready, core::slice::from_mut(&mut byte), 0) == 1 && byte == b'y',
        "observe a walk blocked on remote stat");
    let name = b"rename-finished";
    request_export_rename(client, 21, 6, name);
    export_response(client, 127, 21, "rename while the other walk waits for stat");
    check(syscall::pread(release, core::slice::from_mut(&mut byte), 0) == 1 && byte == b'r',
        "release the old stat after a successful rename");
    export_response(client, 111, 20, "finish a walk that overlapped the rename");
    export_request(client, 124, 22, &7u32.to_le_bytes());
    let reply = export_response(client, 125, 22, "stat the delayed walk's fid under its new name");
    check(&reply[52..67] == name, "stat returns the renamed file");
    syscall::close(ready);
    syscall::close(release);

    let ready = cmd::open_read("/tmp/mnt9p/rename-commit");
    let release = cmd::open_read("/tmp/mnt9p/rename-unblock");
    check(ready >= 0 && release >= 0, "open exportfs rename commit barriers");
    request_export_rename(client, 23, 6, b"rename-pendingx");
    check(syscall::pread(ready, core::slice::from_mut(&mut byte), 0) == 1 && byte == b'y',
        "observe downstream rename commit before its reply");
    request_export_rename(client, 24, 7, b"rename-discardx");
    export_request(client, 108, 25, &24u16.to_le_bytes());
    export_response(client, 109, 25, "cancel a queued rename before dispatch");
    request_export_rename(client, 24, 7, b"rename-complete");
    export_request(client, 108, 26, &23u16.to_le_bytes());
    export_response(client, 109, 26, "flush a committed rename while its result is withheld");
    export_request(client, 124, 23, &1u32.to_le_bytes());
    export_response(client, 125, 23, "reuse a flushed tag while the rename finishes");
    check(syscall::pread(release, core::slice::from_mut(&mut byte), 0) == 1 && byte == b'r',
        "release the first rename completion");
    export_response(client, 127, 24, "rename through an alias after applying the flushed result");
    export_request(client, 124, 27, &6u32.to_le_bytes());
    let reply = export_response(client, 125, 27, "stat through the first rename fid");
    check(&reply[52..67] == b"rename-complete", "stat returns the final rename");
    syscall::close(ready);
    syscall::close(release);
}

fn check_exportfs_mount() -> ! {
    syscall::alarm(15_000);
    let (pid, client) = start_exportfs(c"/tmp/mnt9p");
    export_request(client, 100, u16::MAX, b"\x00\x04\x00\x00\x06\x009P2000");
    export_response(client, 101, u16::MAX, "negotiate exportfs mount test version");
    export_request(client, 104, 1, b"\x01\x00\x00\x00\xff\xff\xff\xff\x00\x00\x00\x00");
    export_response(client, 105, 1, "attach to the exported 9P mount");

    let walk = b"\x01\x00\x00\x00\x02\x00\x00\x00\x01\x00\x0b\x00export-walk";
    flush_export_request(client, 110, walk);
    export_request(client, 110, 9, walk);
    export_response(client, 111, 9, "reuse the pending walk's target fid and tag");

    export_request(client, 110, 2, b"\x01\x00\x00\x00\x03\x00\x00\x00\x01\x00\x0b\x00export-stat");
    export_response(client, 111, 2, "walk to the file with the delayed stat");
    flush_export_request(client, 124, &3u32.to_le_bytes());
    export_request(client, 124, 9, &3u32.to_le_bytes());
    export_response(client, 125, 9, "stat again after flushing remote stat");

    export_request(client, 110, 3, b"\x01\x00\x00\x00\x04\x00\x00\x00\x01\x00\x0c\x00export-wstat");
    export_response(client, 111, 3, "walk to the file with the delayed wstat");
    let mut wstat = [0xff; 55];
    wstat[..4].copy_from_slice(&4u32.to_le_bytes());
    wstat[4..6].copy_from_slice(&49u16.to_le_bytes());
    wstat[6..8].copy_from_slice(&47u16.to_le_bytes());
    wstat[27..31].copy_from_slice(&0o640u32.to_le_bytes());
    wstat[47..].fill(0);
    flush_export_request(client, 126, &wstat);
    export_request(client, 126, 9, &wstat);
    export_response(client, 127, 9, "update metadata after flushing remote wstat");

    export_request(client, 110, 4, b"\x01\x00\x00\x00\x05\x00\x00\x00\x00\x00");
    export_response(client, 111, 4, "clone the directory for a remote create");
    let create = b"\x05\x00\x00\x00\x0d\x00export-create\x80\x01\x00\x00\x02";
    flush_export_request(client, 114, create);
    export_request(client, 114, 9, create);
    export_response(client, 115, 9, "create after flushing the original remote create");
    export_request(client, 122, 12, &5u32.to_le_bytes());
    export_response(client, 123, 12, "remove the new file");

    let walk = b"\x01\x00\x00\x00\x05\x00\x00\x00\x01\x00\x0d\x00export-remove";
    export_request(client, 110, 5, walk);
    export_response(client, 111, 5, "walk to the file with the delayed remove");
    flush_export_request(client, 122, &5u32.to_le_bytes());
    export_request(client, 110, 9, walk);
    export_response(client, 111, 9, "walk again using the removed fid number");
    export_request(client, 122, 13, &5u32.to_le_bytes());
    export_response(client, 123, 13, "remove after flushing the original remote remove");
    let ready = cmd::open_read("/tmp/mnt9p/clunk-ready");
    let release = cmd::open_read("/tmp/mnt9p/clunk-read");
    check(ready >= 0 && release >= 0, "open exportfs clunk barriers");
    for flush in [false, true] {
        export_request(client, 110, 14, b"\x01\x00\x00\x00\x05\x00\x00\x00\x01\x00\x0a\x00clunk-hold");
        export_response(client, 111, 14, "walk to file with delayed clunk");
        export_request(client, 112, 15, b"\x05\x00\x00\x00\x00");
        export_response(client, 113, 15, "open file with delayed clunk");
        export_request(client, 120, 16, &5u32.to_le_bytes());
        let mut byte = 0;
        check(syscall::pread(ready, core::slice::from_mut(&mut byte), 0) == 1 && byte == b'c',
            "observe downstream Tclunk");
        export_request(client, 124, 17, &1u32.to_le_bytes());
        export_response(client, 125, 17, "stat another fid while clunk is outstanding");
        if flush {
            export_request(client, 108, 18, &16u16.to_le_bytes());
            export_response(client, 109, 18, "flush the outstanding clunk");
        }
        check(syscall::pread(release, core::slice::from_mut(&mut byte), 0) == 1 && byte == b'r',
            "release downstream Rclunk");
        if flush {
            export_request(client, 124, 16, &1u32.to_le_bytes());
            export_response(client, 125, 16, "reuse the clunk tag without a stale response");
        } else {
            export_response(client, 121, 16, "complete clunk after the downstream reply");
        }
    }
    syscall::close(ready);
    syscall::close(release);
    check_exportfs_rename(client);
    syscall::close(client);
    check(syscall::wait(pid as i32) == 0, "exportfs exits after serving the mounted filesystem");
    cmd::outln("exportfs-mount-ok");
    syscall::exit(0);
}

fn check_exportfs() -> ! {
    syscall::alarm(10_000);
    let listener = syscall::open(c"/net/tcp/clone".as_ptr().cast(), syscall::ORDWR);
    check(listener >= 0, "open TCP clone for exportfs test");
    let mut number = [0; 24];
    let length = syscall::read(listener, number.as_mut_ptr(), number.len());
    check(length > 0 && length as usize <= number.len(), "read the TCP conversation number");
    let number = core::str::from_utf8(&number[..length as usize]).unwrap().trim().as_bytes();
    let announce = b"announce 127.0.0.1!0";
    check(syscall::write(listener, announce.as_ptr(), announce.len()) == announce.len() as i64,
        "announce TCP listener for exportfs test");

    let (pid, client) = start_exportfs(c"/net/tcp");
    export_request(client, 100, u16::MAX, b"\x00\x04\x00\x00\x06\x009P2000");
    export_response(client, 101, u16::MAX, "negotiate exportfs 9P version");
    export_request(client, 104, 1, b"\x01\x00\x00\x00\xff\xff\xff\xff\x00\x00\x00\x00");
    export_response(client, 105, 1, "attach to exportfs");

    let mut walk = [0; 42];
    walk[..12].copy_from_slice(b"\x01\x00\x00\x00\x02\x00\x00\x00\x02\x00\x00\x00");
    walk[10..12].copy_from_slice(&(number.len() as u16).to_le_bytes());
    let end = 12 + number.len();
    walk[12..end].copy_from_slice(number);
    walk[end..end + 8].copy_from_slice(b"\x06\x00listen");
    export_request(client, 110, 2, &walk[..end + 8]);
    export_response(client, 111, 2, "walk to the TCP listen file");
    export_request(client, 112, 3, b"\x02\x00\x00\x00\x00");
    syscall::sleep_ms(100);
    export_request(client, 124, 4, &1u32.to_le_bytes());
    export_response(client, 125, 4, "stat completes while Topen waits for a connection");
    export_request(client, 108, 5, &3u16.to_le_bytes());
    export_response(client, 109, 5, "flush the blocked open");
    export_request(client, 110, 3, b"\x02\x00\x00\x00\x03\x00\x00\x00\x00\x00");
    export_response(client, 111, 3, "reuse the canceled open's tag and unopened fid");
    export_request(client, 112, 6, b"\x01\x00\x00\x00\x00");
    export_response(client, 113, 6, "open a directory after canceling a blocked open");
    export_directory_request(client, 7, 0, 80);
    let first = export_response(client, 117, 7, "read the first directory record");
    let size = u32::from_le_bytes(first[7..11].try_into().unwrap()) as usize;
    check((2..=80).contains(&size), "first directory read returns data");
    export_directory_request(client, 8, size as u64, 80);
    let second = export_response(client, 117, 8, "continue from the directory cursor");
    let next = u32::from_le_bytes(second[7..11].try_into().unwrap()) as usize;
    check((2..=80).contains(&next) && first[11..11 + size] != second[11..11 + next],
        "directory continuation returns different records");
    export_directory_request(client, 9, size as u64 + next as u64 + 1, 80);
    export_response(client, 107, 9, "reject a directory offset that splits a record");
    export_directory_request(client, 10, 0, 80);
    let rewind = export_response(client, 117, 10, "rewind the directory");
    check(first[7..11 + size] == rewind[7..11 + size], "rewind returns the first records again");
    export_request(client, 120, 11, &1u32.to_le_bytes());
    export_response(client, 121, 11, "clunk the directory opened by the shared descriptor worker");
    syscall::close(client);
    check(syscall::wait(pid as i32) == 0, "exportfs exits after a complete stream");
    syscall::close(listener);

    for invalid in [b"\x06\x00\x00\x00".as_slice(), b"\x07\x00\x00\x00\x64".as_slice()] {
        let (pid, client) = start_exportfs(c"/net/tcp");
        check(syscall::write(client, invalid.as_ptr(), invalid.len()) == invalid.len() as i64,
            "send a malformed frame to exportfs");
        syscall::close(client);
        let mut status = [0; 128];
        let length = syscall::wait_status(pid as i32, &mut status);
        check(length > 0 && status[..length as usize].starts_with(b"invalid or incomplete 9P request frame"),
            "exportfs rejects a malformed frame");
    }
    check_exportfs_create();
    cmd::outln("exportfs-flush-ok");
    syscall::exit(0);
}

fn check_exportfs_pipe_io() -> ! {
    syscall::alarm(15_000);
    check(syscall::rfork(syscall::RFNAMEG) == 0, "create a private namespace for the exported pipe");
    let directory = c"/tmp/exportfs-pipe";
    let fd = syscall::create3(directory.as_ptr().cast(), syscall::OREAD, syscall::DMDIR | 0o700);
    check(fd >= 0 && syscall::close(fd) == 0, "create the export mountpoint");
    check(syscall::bind(c"#|".as_ptr().cast(), directory.as_ptr().cast(), 0) == 0, "bind a private pipe");
    let other = syscall::open(c"/tmp/exportfs-pipe/data1".as_ptr().cast(), syscall::ORDWR);
    check(other >= 0, "hold the other pipe endpoint open");

    let (pid, client) = start_exportfs(directory);
    export_request(client, 100, u16::MAX, b"\x00\x04\x00\x00\x06\x009P2000");
    export_response(client, 101, u16::MAX, "negotiate the exported pipe session");
    export_request(client, 104, 1, b"\x01\x00\x00\x00\xff\xff\xff\xff\x00\x00\x00\x00");
    export_response(client, 105, 1, "attach to the exported pipe");
    export_request(client, 110, 2, b"\x01\x00\x00\x00\x02\x00\x00\x00\x01\x00\x04\x00data");
    export_response(client, 111, 2, "walk to the pipe endpoint");
    export_request(client, 112, 3, b"\x02\x00\x00\x00\x02");
    export_response(client, 113, 3, "open the exported pipe endpoint");

    let read = b"\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00";
    flush_export_request(client, 116, read);
    check(syscall::write(other, b"r".as_ptr(), 1) == 1, "send a byte after flushing the empty read");
    export_request(client, 116, 9, read);
    let reply = export_response(client, 117, 9, "reuse the canceled read's fid and tag");
    check(&reply[7..12] == b"\x01\x00\x00\x00r", "only the replacement read consumes the byte");

    check(syscall::fwstat(other, &pipe_limit_record(0)) == 49, "make the pipe writer wait for its reader");
    let mut write = *b"\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00w";
    export_request(client, 118, 9, &write);
    let mut record = [0; 128];
    loop {
        check(syscall::fstat(other, &mut record) >= 49, "observe outstanding pipe data");
        if record[33..41] == 1u64.to_le_bytes() {
            break;
        }
        syscall::sleep_ms(10);
    }
    export_request(client, 124, 10, &1u32.to_le_bytes());
    export_response(client, 125, 10, "stat another fid while the pipe write waits");
    export_request(client, 108, 11, &9u16.to_le_bytes());
    export_response(client, 109, 11, "cancel a blocked pipe write");

    let mut byte = 0;
    check(syscall::read(other, &mut byte, 1) == 1 && byte == b'w', "drain the byte already committed by the write");
    check(syscall::fwstat(other, &pipe_limit_record(1)) == 49, "allow a new pipe write to complete");
    write[16] = b'x';
    export_request(client, 118, 9, &write);
    let reply = export_response(client, 119, 9, "reuse the canceled write's fid and tag");
    check(reply[7..11] == 1u32.to_le_bytes(), "report exactly one byte written");
    check(syscall::read(other, &mut byte, 1) == 1 && byte == b'x', "read the replacement write without duplication");

    export_request(client, 120, 12, &2u32.to_le_bytes());
    export_response(client, 121, 12, "clunk the pipe endpoint after cancellation");
    check(syscall::read(other, &mut byte, 1) == 0, "clunk releases the last reference to the exported endpoint");
    syscall::close(other);
    syscall::close(client);
    check(syscall::wait(pid as i32) == 0, "exportfs exits after both workers are canceled and reaped");
    check(syscall::unmount(core::ptr::null(), directory.as_ptr().cast()) == 0, "unmount the private pipe");
    check(syscall::remove(directory.as_ptr().cast()) == 0, "remove the export mountpoint");
    cmd::outln("exportfs-pipe-io-ok");
    syscall::exit(0);
}

fn serve_pipe_mount(fd: i64) -> ! {
    let mut requests = [0; 256];
    let mut fids = [0u8; 32];
    let binary = cmd::open_read("/bin/echo");
    check(binary >= 0, "open the ELF served by the local 9P peer");
    let mut waiting_read: Option<([u8; 2], [u8; 5])> = None;
    let mut canceled = None;
    let mut flushed = false;
    let mut exec_flushed = false;
    let mut seek_flushed = false;
    let mut exec_clunked = false;
    let mut waiting_auth: Option<([u8; 2], [u8; 13])> = None;
    let mut permissions_changed = false;
    let mut authenticated = 0;
    let mut negotiated = false;
    loop {
        let mut header = [0; 7];
        read_pipe_request(fd, &mut header);
        let size = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        check((9..=requests.len() + 7).contains(&size), "validate local 9P request size");
        let data = &mut requests[..size - 7];
        read_pipe_request(fd, data);
        let kind = header[4];
        let tag: [u8; 2] = header[5..].try_into().unwrap();
        let fid = data.get(..4).map_or(0, |word| u32::from_le_bytes(word.try_into().unwrap()) as usize);
        let mut qid = [0; 17];
        match kind {
            100 => {
                check(!negotiated && tag == [0xff; 2] && &data[4..] == b"\x06\x009P2000", "negotiate pipe msize once");
                reply_pipe_request(fd, kind, tag, b"\x00\x04\x00\x00\x06\x009P2000");
                negotiated = true;
            }
            102 => {
                qid[0] = 0x08;
                qid[5] = fid as u8;
                check(negotiated && authenticated < 2, "authenticate both local 9P clients");
                authenticated += 1;
                if let Some((prior_tag, prior_qid)) = waiting_auth.take() {
                    reply_pipe_request(fd, kind, tag, &qid[..13]);
                    reply_pipe_request(fd, kind, prior_tag, &prior_qid);
                } else {
                    waiting_auth = Some((tag, <[u8; 13]>::try_from(&qid[..13]).unwrap()));
                }
            }
            104 => {
                let auth = u32::from_le_bytes(data[4..8].try_into().unwrap());
                check(authenticated == 2 && auth < 2, "attach using the pipe auth fid");
                qid[0] = 0x80;
                reply_pipe_request(fd, kind, tag, &qid[..13]);
            }
            108 => {
                let (old, file) = canceled.take().unwrap();
                check(data == old, "flush the outstanding local 9P request tag");
                flushed |= file == b'f';
                exec_flushed |= file == b'c';
                seek_flushed |= file == b'x';
                reply_pipe_request(fd, kind, tag, &[]);
            }
            110 => {
                let next = u32::from_le_bytes(data[4..8].try_into().unwrap()) as usize;
                fids[next] = match &data[8..] {
                    b"\0\0" => fids[fid],
                    b"\x01\x00\x03\x00one" => b'1',
                    b"\x01\x00\x03\x00two" => b'2',
                    b"\x01\x00\x05\x00flush" => b'f',
                    b"\x01\x00\x04\x00echo" => b'e',
                    b"\x01\x00\x06\x00script" => b's',
                    b"\x01\x00\x03\x00bad" => b'x',
                    b"\x01\x00\x0b\x00exec-cancel" => b'c',
                    b"\x01\x00\x03\x00bye" => b'b',
                    _ => { check(false, "walk a local 9P file"); unreachable!() }
                };
                qid[7] = fids[next];
                let count = data[8];
                qid[0] = count;
                reply_pipe_request(fd, kind, tag, &qid[..2 + usize::from(count) * 13]);
            }
            112 => {
                qid[5] = fids[fid];
                reply_pipe_request(fd, kind, tag, &qid);
            }
            116 => {
                let file = fids[fid];
                let result = [1, 0, 0, 0, file];
                match file {
                    b'f' if !flushed => canceled = Some((tag, file)),
                    b'f' => {
                        check(data[4..12] == [0; 8], "preserve offset after flushing a local 9P read");
                        reply_pipe_request(fd, kind, tag, &result);
                    }
                    b'b' => {
                        check(negotiated && authenticated == 2 && flushed && exec_flushed && exec_clunked && seek_flushed
                            && permissions_changed && waiting_read.is_none(),
                            "complete local 9P session before closing the peer");
                        syscall::exit(0);
                    }
                    b'c' if data[4..12] != [0; 8] => canceled = Some((tag, file)),
                    b'e' | b's' | b'x' | b'c' => {
                        let offset = u64::from_le_bytes(data[4..12].try_into().unwrap());
                        let mut payload = [0; 1017];
                        let count = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
                        let output = &mut payload[4..4 + count.min(1013)];
                        let count = if matches!(file, b'e' | b'c') {
                            check(syscall::seek(binary, offset as i64, 0) == offset as i64, "seek the mounted ELF");
                            let count = syscall::read(binary, output.as_mut_ptr(), output.len());
                            check(count >= 0, "read a chunk of the mounted ELF");
                            count as usize
                        } else {
                            let text: &[u8] = if file == b's' { b"#!/tmp/pipe9p/echo pipe-exec-ok\n" } else { b"invalid executable" };
                            let text = text.get(offset as usize..).unwrap_or_default();
                            let count = text.len().min(output.len());
                            output[..count].copy_from_slice(&text[..count]);
                            count
                        };
                        payload[..4].copy_from_slice(&(count as u32).to_le_bytes());
                        reply_pipe_request(fd, kind, tag, &payload[..4 + count]);
                    }
                    _ => {
                        if let Some((prior_tag, prior_result)) = waiting_read.take() {
                            reply_pipe_request(fd, kind, tag, &result);
                            reply_pipe_request(fd, kind, prior_tag, &prior_result);
                        } else {
                            waiting_read = Some((tag, result));
                        }
                    }
                }
            }
            120 => {
                if fids[fid] == b'c' {
                    check(exec_flushed, "flush mounted exec before releasing its fid");
                    exec_clunked = true;
                }
                reply_pipe_request(fd, kind, tag, &[]);
            }
            124 => {
                if fids[fid] == b'x' {
                    canceled = Some((tag, b'x'));
                    continue;
                }
                check(fids[fid] == b'1', "stat the local 9P file");
                let mut stat = [0; 62];
                stat[..2].copy_from_slice(&60u16.to_le_bytes());
                stat[2..4].copy_from_slice(&58u16.to_le_bytes());
                stat[23..27].copy_from_slice(&0o644u32.to_le_bytes());
                stat[35..43].copy_from_slice(&4u64.to_le_bytes());
                stat[43..].copy_from_slice(b"\x03\0one\x04\0root\x04\0root\0\0");
                reply_pipe_request(fd, kind, tag, &stat);
            }
            126 => {
                check(fids[fid] == b'1' && !permissions_changed, "update the local 9P permission target");
                check(data[27..31] == 0o600u32.to_le_bytes() && data[31..47].iter().all(|&byte| byte == 0xff)
                    && data[47..] == [0; 8], "send only the requested permission bits");
                permissions_changed = true;
                reply_pipe_request(fd, kind, tag, &[]);
            }
            _ => check(false, "local 9P request type"),
        }
    }
}

fn check_pipe_mount() -> ! {
    let mut endpoints = [-1; 2];
    check(syscall::pipe(&mut endpoints) == 0, "allocate local 9P pipe");
    let [client, server] = endpoints;
    let server_pid = syscall::fork();
    check(server_pid >= 0, "fork local 9P server");
    if server_pid == 0 {
        syscall::close(client);
        serve_pipe_mount(server);
    }
    syscall::close(server);
    // The peer waits for two auth requests before sending either reply.
    // A full FD table must reject auth without sending the first request.
    let mut fillers = [-1; 100];
    for slot in &mut fillers {
        *slot = syscall::dup(1);
        if *slot < 0 {
            break;
        }
    }
    check(fillers[0] >= 0 && fillers.contains(&-1), "fill the descriptor table before 9P auth");
    check(syscall::fauth(client, core::ptr::null()) == syscall::ENOMEM,
        "reject 9P auth before sending a request when descriptors are exhausted");
    for fd in fillers.into_iter().take_while(|&fd| fd >= 0) {
        check(syscall::close(fd) == 0, "release descriptor used to exhaust the FD table");
    }
    let authenticator = syscall::fork();
    check(authenticator >= 0, "fork another client to share 9P negotiation");
    let auth = syscall::fauth(client, core::ptr::null());
    check(auth >= 0, "authenticate local 9P pipe");
    if authenticator == 0 {
        check(syscall::close(auth) == 0, "clunk the second local 9P auth fid");
        syscall::exit(0);
    }
    check(syscall::wait(authenticator as i32) == 0, "reap second local 9P authentication client");
    let target = c"/tmp/pipe9p".as_ptr().cast();
    check(syscall::mount(client, auth, target, 0, core::ptr::null()) == 0, "mount local 9P pipe");
    check(syscall::close(auth) == 0, "clunk local 9P auth fid");

    check(syscall::chmod(c"/tmp/pipe9p/one".as_ptr().cast(), 0o600) == 0,
        "change permissions through a local 9P mount");
    check(syscall::acl(c"/tmp/pipe9p/one".as_ptr().cast(), 1000, 7, false) < 0,
        "scope RAM root ACLs to the local device");

    let files = ["/tmp/pipe9p/one", "/tmp/pipe9p/two"].map(cmd::open_read);
    check(files.iter().all(|fd| *fd >= 0), "open both local 9P files");
    check(syscall::seek(files[0], -1, 2) == 3, "seek from EOF on a local 9P mount");
    check(syscall::seek(files[0], -5, 2) < 0 && syscall::seek(files[0], 0, 1) == 3,
        "preserve the local 9P offset after an invalid EOF-relative seek");
    check(syscall::seek(files[0], 0, 0) == 0, "rewind the local 9P file");
    let reader = syscall::fork();
    check(reader >= 0, "fork local 9P reader");
    let index = usize::from(reader == 0);
    let mut byte = 0;
    check(syscall::read(files[index], &mut byte, 1) == 1 && byte == b'1' + index as u8,
        "route out-of-order local 9P replies to the right reader");
    if reader == 0 {
        syscall::exit(0);
    }
    check(syscall::wait(reader as i32) == 0, "reap local 9P reader");
    for fd in files {
        check(syscall::close(fd) == 0, "close local 9P file");
    }

    let seek_fd = cmd::open_read("/tmp/pipe9p/bad");
    check(seek_fd >= 0 && syscall::notify(Some(note_handler)) == 0, "prepare a local 9P seek for cancellation");
    syscall::alarm(250);
    check(syscall::seek(seek_fd, 0, 2) == EINTR && syscall::seek(seek_fd, 0, 1) == 0,
        "flush the EOF stat and preserve the offset after a canceled seek");
    check(syscall::close(seek_fd) == 0, "close the local 9P seek file");

    let bad = c"/tmp/pipe9p/bad".as_ptr().cast();
    check(syscall::exec(bad, [bad, core::ptr::null()].as_ptr()) == -23, "reject a mounted invalid executable");
    let child = syscall::fork();
    check(child >= 0, "fork a client for mounted exec");
    if child == 0 {
        check(ctl(syscall::getpid(), b"hang"), "stop the client after mounted exec");
        let script = c"/tmp/pipe9p/script".as_ptr().cast();
        syscall::exec(script, [script, core::ptr::null()].as_ptr());
        check(false, "execute a mounted script and its mounted interpreter");
    }
    check(ctl(child, b"waitstop"), "wait for the mounted image to stop before its first instruction");
    let fd = open_proc(child, b"/args", syscall::OREAD);
    let mut args = [0; 128];
    let count = syscall::read(fd, args.as_mut_ptr(), args.len());
    let argument = b"pipe-exec-ok";
    check(fd >= 0 && count > 0 && args[..count as usize].windows(argument.len()).any(|part| part == argument),
        "inspect the new interpreter arguments while the child is stopped");
    syscall::close(fd);
    check(ctl(child, b"nohang") && ctl(child, b"start"), "start the mounted interpreter");
    check(syscall::wait(child as i32) == 0, "reap the mounted executable");

    let flushed = cmd::open_read("/tmp/pipe9p/flush");
    check(flushed >= 0, "open local 9P file for cancellation");
    check(syscall::notify(Some(note_handler)) == 0, "register local 9P alarm handler");
    syscall::alarm(250);
    check(syscall::read(flushed, &mut byte, 1) == EINTR, "interrupt an active local 9P read");
    check(syscall::read(flushed, &mut byte, 1) == 1 && byte == b'f', "reuse local 9P fid after Rflush");
    check(syscall::close(flushed) == 0, "close canceled local 9P file");

    let executable = c"/tmp/pipe9p/exec-cancel".as_ptr().cast();
    syscall::alarm(250);
    check(syscall::exec(executable, [executable, core::ptr::null()].as_ptr()) == EINTR,
        "interrupt mounted exec after its first read and resume the old image");
    cmd::outln("pipe-exec-cancel-ok");

    let disconnected = cmd::open_read("/tmp/pipe9p/bye");
    check(disconnected >= 0, "open local 9P file for peer closure");
    check(syscall::read(disconnected, &mut byte, 1) == IO_ERROR, "fail outstanding reads when local 9P peer closes");
    check(syscall::wait(server_pid as i32) == 0, "reap local 9P server");
    check(syscall::close(disconnected) == 0, "close the disconnected local 9P file");
    check(syscall::unmount(core::ptr::null(), target) == 0, "unmount local 9P pipe");
    check(syscall::notify(Some(closed_pipe_note)) == 0, "register mounted pipe note handler");
    let notes = CLOSED_PIPE_NOTES.load(Ordering::Relaxed);
    check(syscall::write(client, b"x".as_ptr(), 1) == IO_ERROR, "write to closed mounted pipe fails");
    check(CLOSED_PIPE_NOTES.load(Ordering::Relaxed) == notes, "suppress the closed pipe note for a mounted queue");
    syscall::close(client);
    cmd::outln("pipe-mount-ok");
    syscall::exit(0)
}

fn serve_pipe_mux_budget(fd: i64, negotiation: usize) -> ! {
    let mut body = [0; 128];
    let mut receive = |kind| {
        let mut header = [0; 7];
        read_pipe_request(fd, &mut header);
        let size = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        check((7..=7 + body.len()).contains(&size) && header[4] == kind,
            "validate the 9P budget probe request");
        read_pipe_request(fd, &mut body[..size - 7]);
        [header[5], header[6]]
    };
    let version = receive(100);
    if negotiation == 1 {
        reply_pipe_request(fd, 100, version, b"\x00\x04\x00\x00\x07\x00unknown");
    }
    if negotiation < 2 {
        let mut byte = 0;
        check(syscall::read(fd, &mut byte, 1) == 0, "wait for the failed 9P transport to close");
        syscall::exit(0);
    }

    reply_pipe_request(fd, 100, version, b"\x00\x04\x00\x00\x06\x009P2000");
    let auth = receive(102);
    let mut qid = [0; 13];
    qid[0] = 0x08;
    reply_pipe_request(fd, 102, auth, &qid);
    let clunk = receive(120);
    reply_pipe_request(fd, 120, clunk, &[]);
    syscall::exit(0)
}

fn serve_pipe_flush_timeout(fd: i64, sync: i64) -> ! {
    let mut read_tag = None;
    let mut flushed = false;
    loop {
        let mut header = [0; 7];
        let count = syscall::read(fd, header.as_mut_ptr(), header.len());
        if count == 0 {
            check(flushed, "observe Tflush before the slow peer closes");
            syscall::exit(0);
        }
        check(count > 0 && count as usize <= header.len(), "read a slow peer request header");
        read_pipe_request(fd, &mut header[count as usize..]);
        let size = u32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
        let mut body = [0; 128];
        check((7..=7 + body.len()).contains(&size), "validate the slow peer request size");
        let body = &mut body[..size - 7];
        read_pipe_request(fd, body);
        let kind = header[4];
        let tag = [header[5], header[6]];
        let mut qid = [0; 17];
        match kind {
            100 => reply_pipe_request(fd, kind, tag, b"\x00\x04\x00\x00\x06\x009P2000"),
            104 => {
                qid[0] = 0x80;
                reply_pipe_request(fd, kind, tag, &qid[..13]);
            }
            110 => {
                let count = body[8];
                check(count <= 1, "walk the slow peer's single file");
                qid[0] = count;
                reply_pipe_request(fd, kind, tag, &qid[..2 + usize::from(count) * 13]);
            }
            112 => reply_pipe_request(fd, kind, tag, &qid),
            116 => {
                check(read_tag.replace(tag).is_none(), "observe one outstanding slow read");
                check(syscall::write(sync, b"R".as_ptr(), 1) == 1, "signal the outstanding slow read");
            }
            108 => {
                check(!flushed && read_tag.as_ref().is_some_and(|old| body == old), "flush the terminated reader's tag");
                flushed = true;
                check(syscall::write(sync, b"F".as_ptr(), 1) == 1, "signal Tflush without replying to it");
            }
            120 => reply_pipe_request(fd, kind, tag, &[]),
            _ => check(false, "slow peer request type"),
        }
    }
}

fn abandon_pipe_read() -> (i64, i64, i64) {
    let target = c"/tmp/pipe9p-timeout".as_ptr().cast();
    let directory = syscall::create3(target, syscall::OREAD, syscall::DMDIR | 0o700);
    check(directory >= 0 && syscall::close(directory) == 0, "prepare the slow 9P mount target");
    let mut endpoints = [-1; 2];
    let mut sync = [-1; 2];
    check(syscall::pipe(&mut endpoints) == 0 && syscall::pipe(&mut sync) == 0, "allocate slow peer pipes");
    let [client, server] = endpoints;
    let [signals, events] = sync;
    let peer = syscall::fork();
    check(peer >= 0, "fork a slow 9P peer");
    if peer == 0 {
        syscall::close(client);
        syscall::close(signals);
        serve_pipe_flush_timeout(server, events);
    }
    syscall::close(server);
    syscall::close(events);
    check(syscall::mount(client, -1, target, 0, core::ptr::null()) == 0, "mount the slow 9P peer");
    let file = cmd::open_read("/tmp/pipe9p-timeout/slow");
    check(file >= 0, "open the slow 9P file");
    let reader = syscall::fork();
    check(reader >= 0, "fork a reader for the slow 9P file");
    let mut byte = 0;
    if reader == 0 {
        syscall::close(signals);
        syscall::read(file, &mut byte, 1);
        check(false, "the slow read stays pending until its caller is terminated");
    }
    check(syscall::read(signals, &mut byte, 1) == 1 && byte == b'R', "wait for the slow peer to receive Tread");
    check(syscall::unmount(core::ptr::null(), target) == 0 && cmd::open_read("/tmp/pipe9p-timeout/slow") < 0,
        "remove the mount while its read is pending");
    check(syscall::remove(target) == 0, "remove the slow 9P mount directory");
    check(ctl(reader, b"kill") && syscall::wait(reader as i32) != 0, "terminate the blocked 9P reader");
    check(syscall::read(signals, &mut byte, 1) == 1 && byte == b'F', "observe Tflush after terminating the reader");
    syscall::close(signals);
    (client, file, peer)
}

fn check_pipe_mux_budget() -> ! {
    let mut abandoned = [[-1; 2]; 2];
    for (endpoints, interrupt) in abandoned.iter_mut().zip([false, true]) {
        check(syscall::pipe(endpoints) == 0, "allocate a pipe for an abandoned 9P negotiation");
        let [client, server] = *endpoints;
        let pid = syscall::fork();
        check(pid >= 0, "fork a client for an abandoned 9P negotiation");
        if pid == 0 {
            syscall::close(server);
            if interrupt {
                check(syscall::notify(Some(note_handler)) == 0, "register the 9P negotiation note handler");
            }
            check(syscall::fauth(client, core::ptr::null()) == EINTR, "interrupt a pending 9P negotiation");
            syscall::exit(0);
        }
        let mut request = [0; 19];
        read_pipe_request(server, &mut request);
        check(request[..7] == [19, 0, 0, 0, 100, 255, 255] && request[11..] == *b"\x06\x009P2000",
            "observe Tversion before abandoning its caller");
        if interrupt {
            let note = open_proc(pid, b"/note", syscall::OWRITE);
            check(note >= 0 && syscall::write(note, b"alarm".as_ptr(), 5) == 5,
                "send a note during 9P negotiation");
            syscall::close(note);
            check(syscall::wait(pid as i32) == 0, "reap the interrupted 9P negotiator");
        } else {
            check(ctl(pid, b"kill") && syscall::wait(pid as i32) != 0, "terminate a pending 9P negotiator");
        }
    }

    let (slow_client, slow_file, slow_peer) = abandon_pipe_read();
    let mut failed = [-1; 2];
    let mut live = [(-1, -1); 16];
    for negotiation in 0..failed.len() + live.len() {
        let mut endpoints = [-1; 2];
        check(syscall::pipe(&mut endpoints) == 0, "allocate a 9P budget probe pipe");
        let [client, server] = endpoints;
        let pid = syscall::fork();
        check(pid >= 0, "fork a 9P budget probe peer");
        if pid == 0 {
            syscall::close(client);
            syscall::close(slow_client);
            syscall::close(slow_file);
            for fd in abandoned.into_iter().flatten().chain(failed).chain(live.into_iter().map(|(auth, _)| auth)) {
                if fd >= 0 {
                    syscall::close(fd);
                }
            }
            serve_pipe_mux_budget(server, negotiation);
        }
        syscall::close(server);
        let auth = syscall::fauth(client, core::ptr::null());
        match negotiation {
            0 => check(auth == IO_ERROR, "time out a silent 9P peer"),
            1 => check(auth < 0 && auth != IO_ERROR && auth != syscall::EAGAIN,
                "reject an unsupported 9P version"),
            _ => check(auth >= 0, "use all 16 live 9P slots while failed descriptors remain open"),
        }
        if negotiation < failed.len() {
            failed[negotiation] = client;
            check(ctl(pid, b"kill") && syscall::wait(pid as i32) != 0, "reap the failed 9P peer");
        } else {
            syscall::close(client);
            live[negotiation - failed.len()] = (auth, pid);
        }
    }

    let mut extra = [-1; 2];
    check(syscall::pipe(&mut extra) == 0, "allocate a pipe beyond the 9P transport limit");
    check(syscall::fauth(extra[0], core::ptr::null()) == syscall::EAGAIN, "enforce the live 9P transport limit");
    let mut byte = 0;
    check(syscall::read(slow_file, &mut byte, 1) == IO_ERROR, "fail the slow session after the missing Rflush times out");
    check(syscall::close(slow_file) == 0 && syscall::close(slow_client) == 0, "close the expired 9P session");
    check(syscall::wait(slow_peer as i32) == 0, "reap the slow 9P peer");
    cmd::outln("pipe-mux-flush-timeout-ok");
    for fd in extra.into_iter().chain(failed).chain(abandoned.into_iter().flatten()) {
        syscall::close(fd);
    }
    for (auth, pid) in live {
        check(syscall::close(auth) == 0, "close a live 9P authentication fid");
        check(syscall::wait(pid as i32) == 0, "reap a 9P budget probe peer");
    }
    cmd::outln("pipe-mux-abandoned-version-ok");
    cmd::outln("pipe-mux-budget-ok");
    syscall::exit(0)
}

extern "C" fn closed_pipe_note(_registers: *mut u8, message: *const u8) {
    let expected = b"sys: write on closed pipe\0";
    if unsafe { core::slice::from_raw_parts(message, expected.len()) } == expected {
        CLOSED_PIPE_NOTES.fetch_add(1, Ordering::Relaxed);
        syscall::noted(0);
    }
    syscall::noted(1);
}

fn pipe_limit_record(limit: u64) -> [u8; 49] {
    let mut record = [0xff; 49];
    record[..2].copy_from_slice(&47u16.to_le_bytes());
    record[33..41].copy_from_slice(&limit.to_le_bytes());
    record[41..].fill(0);
    record
}

fn check_pipe_backpressure() {
    static PAYLOAD: [u8; 65537] = [0x8f; 65537];

    let mut endpoints = [-1; 2];
    check(syscall::pipe(&mut endpoints) == 0, "create pipe for backpressure test");
    let [sender, receiver] = endpoints;
    check(syscall::fwstat(sender, &pipe_limit_record(u64::MAX)) == -10,
        "do not replace the unspecified pipe limit with the stat length");
    check(syscall::fwstat(sender, &pipe_limit_record(256 * 1024 + 1)) == -10, "reject a pipe limit above the maximum");
    check(syscall::fwstat(sender, &pipe_limit_record(0)) == 49, "set a zero pipe queue limit");
    let child = syscall::rfork(RFPROC | RFFDG);
    check(child >= 0, "fork pipe reader");
    if child == 0 {
        check(syscall::close(sender) == 0, "close child's pipe sender");
        let mut record = [0; 128];
        let start = syscall::time(1);
        loop {
            check(syscall::fstat(receiver, &mut record) >= 49, "stat data queued for the pipe reader");
            let queued = u64::from_le_bytes(record[33..41].try_into().unwrap());
            if queued != 0 {
                check(queued == 65536, "queue one complete atomic write before blocking");
                break;
            }
            check(syscall::time(1) - start < 2000, "the pipe writer enqueues data before it blocks");
            syscall::sleep_ms(10);
        }
        let mut received = 0;
        let mut buffer = [0; 1024];
        while received < PAYLOAD.len() {
            let count = syscall::read(receiver, buffer.as_mut_ptr(), buffer.len());
            check(count > 0, "read blocked writer's payload");
            let count = count as usize;
            check(buffer[..count] == PAYLOAD[received..received + count], "verify large pipe payload");
            received += count;
        }
        check(syscall::read(receiver, buffer.as_mut_ptr(), 1) == 0, "wake reader on peer close");
        syscall::exit(0);
    }
    check(syscall::close(receiver) == 0, "close parent's pipe receiver");
    let written = unsafe {
        syscall::syscall3(syscall::SYS_WRITE, sender as u64, PAYLOAD.as_ptr() as u64, PAYLOAD.len() as u64)
    };
    check(written == PAYLOAD.len() as i64, "one write blocks until the pipe admits the whole payload");
    syscall::sleep_ms(30);
    check(syscall::close(sender) == 0, "close parent's pipe sender");
    check(syscall::wait(child as i32) == 0, "wait for pipe reader");
}

fn check_pipe_timeout() {
    let mut endpoints = [-1; 2];
    check(syscall::pipe(&mut endpoints) == 0, "allocate a timed I/O pipe");
    let [writer, reader] = endpoints;
    let mut data = [0; 2];
    check(syscall::read_timeout(reader, &mut data, 50) == syscall::EAGAIN,
        "time out an empty pipe without a note handler");
    check(syscall::fwstat(writer, &pipe_limit_record(0)) == 49, "set a zero timed pipe queue limit");
    check(syscall::write_timeout(writer, b"ab", 50) == 2,
        "report bytes already queued when a timed write expires");
    check(syscall::read_timeout(reader, &mut data, 250) == 2 && &data == b"ab",
        "read the timed write exactly once");
    check(syscall::pipe_shutdown_write(writer) == 0, "close the timed write direction");
    check(syscall::read_timeout(reader, &mut data, 250) == 0, "distinguish timed pipe EOF from a timeout");
    syscall::close(writer);
    syscall::close(reader);
}

fn check_pipes() -> ! {
    let mut endpoints = [-1; 2];
    check(syscall::pipe(&mut endpoints) == 0, "create pipe syscall endpoints");
    check_pipe_pair(endpoints);

    let open = |path: &core::ffi::CStr| syscall::open(path.as_ptr().cast(), syscall::ORDWR);
    let first = c"/dev/pipe/data";
    let second = c"/dev/pipe/data1";
    let independent = open(c"#|/data1");
    let sender = open(first);
    let receiver = open(second);
    check(independent >= 0 && sender >= 0 && receiver >= 0, "attach independent pipe instances");
    check(syscall::wstat(c"/dev/pipe".as_ptr().cast(), &pipe_limit_record(32)) < 0,
        "reject a queue limit on the pipe directory");
    check(syscall::wstat(first.as_ptr().cast(), &pipe_limit_record(32)) == 49,
        "set a queue limit by pipe endpoint path");
    check(syscall::write(sender, b"d".as_ptr(), 1) == 1, "write to mounted pipe");
    let mut byte = 0u8;
    check(syscall::notify(Some(note_handler)) == 0, "register pipe alarm handler");
    syscall::alarm(30);
    let pending = unsafe {
        syscall::syscall3(syscall::SYS_READ, independent as u64, &mut byte as *mut u8 as u64, 1)
    };
    check(pending == EINTR, "alarm interrupts empty independent pipe");
    check(syscall::notify(None) == 0, "unregister pipe alarm handler");
    check(syscall::read(receiver, &mut byte, 1) == 1 && byte == b'd', "read mounted pipe data");
    check(syscall::close(independent) == 0, "close independent pipe");
    check_pipe_pair([sender, receiver]);
    check_pipe_pair([open(first), open(second)]);
    check_pipe_backpressure();
    check_pipe_timeout();

    cmd::outln("pipe-smoke-ok");
    syscall::exit(0)
}

fn check_descriptors(flags: u32) {
    let fd = cmd::open_read("/dev/null");
    check(fd >= 3, "open descriptor");
    let pid = syscall::rfork(RFPROC | flags);
    check(pid >= 0, "rfork descriptor group");
    if pid == 0 {
        let closed = syscall::close(fd) == 0;
        check(closed == (flags != RFCFDG), "child descriptor table");
        syscall::exit(0);
    }
    check(syscall::wait(pid as i32) == 0, "wait for descriptor test");
    check((syscall::close(fd) == 0) == (flags != 0), "parent descriptor table");
    let stdout = syscall::dup(1);
    check(stdout >= 0, "parent descriptor after child exit");
    syscall::close(stdout);
}

fn check_close_on_exec() {
    let flagged = syscall::open(c"/dev/null".as_ptr().cast(), syscall::OREAD | syscall::OCEXEC);
    let ordinary = cmd::open_read("/dev/null");
    let created = syscall::create3(c"/tmp/procsmoke-cexec".as_ptr().cast(),
        syscall::OWRITE | syscall::OCEXEC, 0o600);
    check(flagged >= 0 && ordinary >= 0 && created >= 0, "open close-on-exec test files");
    let pid = syscall::rfork(RFPROC | RFFDG);
    check(pid >= 0, "fork close-on-exec test");
    if pid == 0 {
        check(syscall::dup2(flagged, -2) < 0, "reject invalid negative dup target");
        check(syscall::dup2(flagged, 70) == 70 && syscall::dup2(created, 71) == 71,
            "duplicate close-on-exec test files");
        let missing = b"/tmp/procsmoke-no-such-image\0";
        let args = [missing.as_ptr(), core::ptr::null()];
        check(syscall::exec(missing.as_ptr(), args.as_ptr()) < 0 && syscall::dup2(flagged, 70) == 70,
            "failed exec leaves marked descriptors open");

        let image_path = c"/bin/aux/procsmoke";
        let source = syscall::open(image_path.as_ptr().cast(), syscall::OREAD);
        let mut header = [0; 64];
        check(source >= 0 && syscall::read(source, header.as_mut_ptr(), header.len()) == header.len() as i64
            && syscall::close(source) == 0, "read the ELF executable header");
        let invalid_path = c"/tmp/procsmoke-truncated-elf".as_ptr().cast();
        let invalid = syscall::create3(invalid_path, syscall::OWRITE, 0o700);
        check(invalid >= 0 && syscall::write(invalid, header.as_ptr(), header.len()) == header.len() as i64
            && syscall::close(invalid) == 0, "write an ELF image with truncated program headers");
        let args = [invalid_path, core::ptr::null()];
        check(syscall::exec(invalid_path, args.as_ptr()) == -23 && syscall::dup2(created, 71) == 71,
            "reject a truncated ELF before replacing the current image and descriptors");
        check(syscall::remove(invalid_path) == 0, "remove the malformed executable");

        let descriptors = [flagged, created, ordinary].map(|fd| {
            check(fd < 70, "close-on-exec test descriptor is below duplicate slots");
            [b'0' + (fd / 10) as u8, b'0' + (fd % 10) as u8, 0]
        });
        let argv = [image_path.as_ptr().cast(), c"close-on-exec".as_ptr().cast(),
            descriptors[0].as_ptr(), descriptors[1].as_ptr(), descriptors[2].as_ptr(), core::ptr::null()];
        let envp = [c"PROCSMOKE=exec-stack".as_ptr(), core::ptr::null()];
        unsafe { syscall::syscall3(syscall::SYS_EXEC, image_path.as_ptr() as u64, argv.as_ptr() as u64, envp.as_ptr() as u64) };
        syscall::exits("exec procsmoke with environment failed");
    }
    check(syscall::wait(pid as i32) == 0, "successful exec closes only marked descriptors");
    for fd in [flagged, ordinary, created] {
        check(syscall::close(fd) == 0, "exec in copied group leaves parent descriptors open");
    }
}

extern "C" fn note_handler(_registers: *mut u8, message: *const u8) {
    let message = unsafe { core::slice::from_raw_parts(message, 6) };
    if message == b"alarm\0" {
        syscall::noted(0);
    }
    syscall::noted(1);
}

extern "C" fn restore_note(registers: *mut u8, message: *const u8) {
    check(unsafe { core::slice::from_raw_parts(message, 6) } == b"alarm\0", "saved note message");
    let saved_pc = SAVED_PC.swap(0, Ordering::Relaxed);
    check(saved_pc != 0, "saved note context");
    unsafe { registers.cast::<u64>().add(NOTE_PC).write(saved_pc as u64) };
    #[cfg(any(target_arch = "mips64", target_arch = "powerpc64"))]
    unsafe { registers.cast::<u64>().add(ENTRY_REGISTER).write(SAVED_ENTRY_REGISTER.load(Ordering::Relaxed)) };
    syscall::noted(3);
    syscall::exits("NRSTR returned to its caller");
}

extern "C" fn save_note(registers: *mut u8, _message: *const u8) {
    let pc = unsafe { registers.cast::<u64>().add(NOTE_PC) };
    SAVED_PC.store(unsafe { pc.read() } as usize, Ordering::Relaxed);
    #[cfg(any(target_arch = "mips64", target_arch = "powerpc64"))]
    unsafe {
        let entry = registers.cast::<u64>().add(ENTRY_REGISTER);
        SAVED_ENTRY_REGISTER.store(entry.read(), Ordering::Relaxed);
        entry.write(restore_note as *const () as u64);
    }
    unsafe { pc.write(restore_note as *const () as u64) };
    syscall::noted(2);
    syscall::exits("NSAVE returned to its caller");
}

fn check_saved_note() {
    check(syscall::notify(Some(save_note)) == 0, "register saved note handler");
    syscall::alarm(20);
    check(syscall::sleep_ms(500) == EINTR, "NSAVE and NRSTR restore interrupted syscall");
    check(SAVED_PC.load(Ordering::Relaxed) == 0, "consume saved note context");
    check(syscall::notify(None) == 0, "unregister saved note handler");
}

#[inline(never)]
fn illegal_instruction() {
    unsafe {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        core::arch::asm!("ud2", options(nomem, nostack));
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64"))]
        core::arch::asm!(".4byte 0", options(nomem, nostack));
        #[cfg(target_arch = "mips64")]
        core::arch::asm!(".4byte 0x00000037", options(nomem, nostack));
        #[cfg(target_arch = "sparc64")]
        core::arch::asm!("unimp 0", options(nomem, nostack));
    }
}

#[cfg(target_arch = "loongarch64")]
const UNMAPPED_ADDRESS: usize = 0xffff_8000_0000_0001;
#[cfg(target_arch = "powerpc")]
const UNMAPPED_ADDRESS: usize = 0x4000_0001;
#[cfg(not(any(target_arch = "loongarch64", target_arch = "powerpc")))]
const UNMAPPED_ADDRESS: usize = 1;

#[inline(never)]
fn unmapped_load() {
    unsafe {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        core::arch::asm!("movzx eax, byte ptr [{address}]", address = in(reg) UNMAPPED_ADDRESS,
            out("eax") _, options(readonly, nostack));
        #[cfg(target_arch = "aarch64")]
        core::arch::asm!("ldrb wzr, [{address}]", address = in(reg) UNMAPPED_ADDRESS, options(readonly, nostack));
        #[cfg(target_arch = "riscv64")]
        core::arch::asm!("lbu zero, 0({address})", address = in(reg) UNMAPPED_ADDRESS, options(readonly, nostack));
        #[cfg(target_arch = "mips64")]
        core::arch::asm!("lbu {value}, 0({address})", address = in(reg) UNMAPPED_ADDRESS,
            value = out(reg) _, options(readonly, nostack));
        #[cfg(target_arch = "loongarch64")]
        core::arch::asm!("ld.b {value}, {address}, 0", address = in(reg) UNMAPPED_ADDRESS,
            value = out(reg) _, options(readonly, nostack));
        #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
        core::arch::asm!("lbz {value}, 0({address})", address = in(reg_nonzero) UNMAPPED_ADDRESS,
            value = out(reg) _, options(readonly, nostack));
        #[cfg(target_arch = "sparc64")]
        core::arch::asm!("ldub [{address}], %g0", address = in(reg) UNMAPPED_ADDRESS, options(readonly, nostack));
    }
}

extern "C" fn fault_handler(registers: *mut u8, message: *const u8) {
    let prefix = b"sys: trap: illegal instruction pc=";
    check(unsafe { core::slice::from_raw_parts(message, prefix.len()) } == prefix, "fault note message");
    let pc = unsafe { registers.cast::<u64>().add(NOTE_PC) };
    let instruction_size = if cfg!(any(target_arch = "x86", target_arch = "x86_64")) { 2 } else { 4 };
    unsafe { pc.write(pc.read() + instruction_size) };
    syscall::noted(0);
    syscall::exits("fault noted returned");
}

fn check_fault_notes() {
    check(syscall::notify(Some(fault_handler)) == 0, "register fault handler");
    illegal_instruction();
    check(syscall::notify(None) == 0, "unregister fault handler after NCONT");

    check_broken_child(illegal_instruction, b"sys: trap: illegal instruction", false);
    check_broken_child(unmapped_load, b"sys: trap: fault read addr=", true);
    check(syscall::remove(CRASH_SNAPSHOT.as_ptr()) == 0, "remove crash snapshot");
}

fn check_broken_child(fault: fn(), message: &[u8], capture: bool) {
    let mut marker = 0u64;
    let pid = syscall::fork();
    check(pid >= 0, "fork faulting child");
    if pid == 0 {
        unsafe { core::ptr::write_volatile(&mut marker, CRASH_MARKER) };
        fault();
        syscall::exit(0);
    }
    let mut record = [0; 256];
    let size = syscall::await_child(&mut record);
    if size <= 0 || !record[..size as usize].windows(message.len()).any(|part| part == message) {
        if size < 0 {
            let length = syscall::errstr(&mut record);
            if length > 0 {
                cmd::out(&record[..length as usize]);
            }
        } else {
            cmd::out(&record[..size as usize]);
        }
        cmd::outln("");
        check(false, "await unhandled fault");
    }
    check(ctl(pid, b"waitstop"), "inspect faulting process after await");
    let fd = open_proc(pid, b"/status", syscall::OREAD);
    check(fd >= 0, "open faulting process status");
    let count = syscall::read(fd, record.as_mut_ptr(), record.len());
    syscall::close(fd);
    check(count > 0 && record[..count as usize].windows(6).any(|part| part == b"Broken"),
        "unhandled fault enters Broken");
    let fd = open_proc(pid, b"/regs", syscall::OREAD);
    let mut registers = [0; REGISTER_SIZE];
    check(fd >= 0 && syscall::read(fd, registers.as_mut_ptr(), registers.len()) == REGISTER_SIZE as i64,
        "read fault registers");
    syscall::close(fd);
    let register = |index| u64::from_ne_bytes(registers[index * 8..][..8].try_into().unwrap());
    let (pc, sp) = (register(NOTE_PC), register(REGISTER_SP));
    let fd = open_proc(pid, b"/kregs", syscall::OREAD);
    let mut kernel = [0; REGISTER_SIZE];
    check(fd >= 0 && syscall::read(fd, kernel.as_mut_ptr(), kernel.len()) == REGISTER_SIZE as i64,
        "read fault kernel register frame");
    check(kernel[NOTE_PC * 8..][..8] != [0; 8] && kernel[REGISTER_SP * 8..][..8] != [0; 8],
        "read fault kernel PC and SP");
    check(syscall::read(fd, record.as_mut_ptr(), 1) == 0, "kernel register frame ends at EOF");
    syscall::close(fd);
    if capture {
        let marker_address = &marker as *const u64 as u64;
        check_snapshot(pid, marker_address);
        cmd::out_str("crash registers ");
        let mut digits = [0; 20];
        for value in [pc, sp] {
            cmd::out_str(cmd::utoa(value, &mut digits));
            cmd::out_str(" ");
        }
        cmd::outln(cmd::utoa(marker_address, &mut digits));
    }
    check(!ctl(pid, b"start"), "cannot resume a Broken process");
    check(ctl(pid, b"kill") && !ctl(pid, b"waitstop"), "reclaim faulting process");
    check(syscall::await_child(&mut record) < 0, "do not report a Broken exit twice");
}

fn snap_read(fd: i64, mut bytes: &mut [u8]) {
    while !bytes.is_empty() {
        let count = syscall::read(fd, bytes.as_mut_ptr(), bytes.len());
        check(count > 0 && count as usize <= bytes.len(), "read complete snapshot record");
        bytes = &mut bytes[count as usize..];
    }
}

fn snap_line(fd: i64, line: &mut [u8]) -> &[u8] {
    for index in 0..line.len() {
        snap_read(fd, &mut line[index..=index]);
        if line[index] == b'\n' {
            return &line[..index];
        }
    }
    syscall::exits("snapshot line too long")
}

fn snap_number(fd: i64) -> u64 {
    let mut digits = [0; 20];
    let mut length = 0;
    loop {
        let mut byte = [0];
        snap_read(fd, &mut byte);
        if byte[0] == b' ' {
            break;
        }
        check(length < digits.len() && byte[0].is_ascii_digit(), "snapshot number prefix");
        digits[length] = byte[0];
        length += 1;
    }
    for _ in length + 1..12 {
        let mut padding = [0];
        snap_read(fd, &mut padding);
        check(padding[0] == b' ', "snapshot number padding");
    }
    core::str::from_utf8(&digits[..length]).ok().and_then(cmd::parse_u64).unwrap_or_else(|| {
        syscall::exits("invalid snapshot number")
    })
}

fn check_snapshot(pid: i64, marker: u64) {
    let snap = b"/bin/snap\0";
    let mut number = [0; 24];
    cmd::utoa(pid as u64, &mut number);
    let args = [snap.as_ptr(), b"-o\0".as_ptr(), CRASH_SNAPSHOT.as_ptr(), number.as_ptr(), core::ptr::null()];
    for expected_success in [true, false] {
        let child = syscall::fork();
        check(child >= 0, "fork snapshot command");
        if child == 0 {
            if !expected_success {
                let null = cmd::open_read("/dev/null");
                syscall::dup2(null, 2);
            }
            syscall::exec(snap.as_ptr(), args.as_ptr());
            syscall::exits("exec snap failed");
        }
        check((syscall::wait(child as i32) == 0) == expected_success, "snapshot exclusive output");
    }

    let fd = syscall::open(CRASH_SNAPSHOT.as_ptr(), syscall::OREAD);
    check(fd >= 0, "open crash snapshot");
    let mut line = [0; 96];
    check(snap_line(fd, &mut line).starts_with(b"process snapshot "), "snapshot signature");
    loop {
        let record = snap_line(fd, &mut line);
        check(record.starts_with(cmd::utoa(pid as u64, &mut number).as_bytes()), "snapshot process ID");
        let field = record.get(12..).unwrap_or_default();
        if field == b"text" {
            break;
        }
        let length = snap_number(fd);
        if field == b"status" {
            let mut status = [0; 176];
            check(length == status.len() as u64, "snapshot status length");
            snap_read(fd, &mut status);
            check(&status[56..62] == b"Broken", "snapshot retained Broken status");
        } else {
            check(syscall::seek(fd, length as i64, 1) >= 0, "skip snapshot metadata");
        }
    }

    check(snap_number(fd) == 0, "snapshot executable file offset");
    let text_len = snap_number(fd);
    let mut found_stack = false;
    for region in 0..=1 {
        let count = if region == 0 { 1 } else {
            check(snap_line(fd, &mut line).ends_with(b" mem"), "snapshot memory section");
            snap_number(fd)
        };
        for _ in 0..count {
            let base = if region == 0 { 0 } else { snap_number(fd) };
            let length = if region == 0 { text_len } else { snap_number(fd) };
            for offset in (0..length).step_by(1024) {
                let mut page = [0; 1024];
                let size = (length - offset).min(1024) as usize;
                let mut tag = [0];
                snap_read(fd, &mut tag);
                check(matches!(tag[0], b'r' | b'z'), "snapshot page tag");
                if tag[0] == b'r' {
                    snap_read(fd, &mut page[..size]);
                }
                if region == 0 && offset == 0 {
                    check(&page[..4] == b"\x7fELF", "snapshot executable header");
                }
                if region == 1 {
                    if let Some(index) = marker.checked_sub(base + offset).filter(|index| *index + 8 <= size as u64) {
                        check(page[index as usize..][..8] == CRASH_MARKER.to_ne_bytes(), "snapshot crash stack bytes");
                        found_stack = true;
                    }
                }
            }
        }
    }
    let mut tail = [0];
    check(found_stack && syscall::read(fd, tail.as_mut_ptr(), 1) == 0, "complete crash snapshot");
    syscall::close(fd);
}

fn check_bad_syscall_buffers() {
    const BAD_ADDRESS: i64 = -24;
    let invalid = UNMAPPED_ADDRESS as *mut u8;
    let path = c"/dev/null".as_ptr().cast::<u8>();
    let fd = syscall::open(path, syscall::ORDWR);
    check(fd >= 0, "open channel for invalid buffer checks");
    check(syscall::read(fd, invalid, 1) == BAD_ADDRESS, "reject unmapped read destination");
    check(syscall::write(fd, invalid, 1) == BAD_ADDRESS, "reject unmapped write source");
    check(syscall::read(fd, path.cast_mut(), 1) == BAD_ADDRESS, "reject read into read-only memory");
    check(syscall::write(fd, path, usize::MAX) == BAD_ADDRESS, "reject overflowing buffer length");
    check(syscall::open(invalid, syscall::OREAD) == BAD_ADDRESS, "reject unmapped pathname");
    check(syscall::exec(path, invalid.cast()) == BAD_ADDRESS, "reject unmapped argument vector");
    let result = unsafe { syscall::syscall1(syscall::SYS_PIPE, UNMAPPED_ADDRESS as u64) };
    check(result == BAD_ADDRESS, "reject invalid pipe descriptor output");
    check(syscall::write(fd, path, 1) == 1, "channel still usable after bad addresses");
    syscall::close(fd);
}

extern "C" fn async_note_handler(_registers: *mut u8, message: *const u8) {
    let message = unsafe { core::slice::from_raw_parts(message, 6) };
    let bit = match message {
        b"alarm\0" => 1,
        b"child\0" => 2,
        _ => {
            syscall::noted(1);
            return;
        }
    };
    ASYNC_NOTES.fetch_or(bit, Ordering::Relaxed);
    syscall::noted(0);
}

fn check_async_notes() {
    check(syscall::notify(Some(async_note_handler)) == 0, "register asynchronous note handler");
    let parent = syscall::getpid();
    let child = syscall::fork();
    check(child >= 0, "fork for timer preemption");
    if child == 0 {
        let mut number_buffer = [0; 24];
        let number = cmd::itoa(parent, &mut number_buffer).as_bytes();
        let mut path = [0; 40];
        path[..6].copy_from_slice(b"/proc/");
        path[6..6 + number.len()].copy_from_slice(number);
        path[6 + number.len()..11 + number.len()].copy_from_slice(b"/note");
        let fd = syscall::open(path.as_ptr(), syscall::OWRITE);
        check(fd >= 0 && syscall::write(fd, b"child".as_ptr(), 5) == 5, "post note to spinning parent");
        syscall::close(fd);
        syscall::exit(0);
    }
    syscall::alarm(60);
    while ASYNC_NOTES.load(Ordering::Relaxed) != 3 {
        core::hint::spin_loop();
    }
    check(syscall::wait(child as i32) == 0, "run child while parent is spinning");
    check(syscall::notify(None) == 0, "unregister asynchronous note handler");
}

fn check_rendezvous() -> ! {
    use syscall::{rendezvous, RFREND};

    const TAG: usize = 0x715a;
    for flags in [0, RFREND] {
        let child = syscall::rfork(RFPROC | RFFDG | flags);
        check(child >= 0, "fork rendezvous partner");
        if child == 0 {
            if flags == 0 {
                check(syscall::rfork(RFREND) == 0, "replace rendezvous group in place");
            }
            check(syscall::notify(Some(async_note_handler)) == 0, "register child alarm handler");
            syscall::alarm(100);
            check(rendezvous(TAG, 19) == usize::MAX, "interrupt isolated child rendezvous");
            check(ASYNC_NOTES.load(Ordering::Relaxed) == 1, "deliver child alarm note");
            syscall::exit(0);
        }
        check(syscall::notify(Some(async_note_handler)) == 0, "register parent alarm handler");
        ASYNC_NOTES.store(0, Ordering::Relaxed);
        syscall::alarm(130);
        check(rendezvous(TAG, 13) == usize::MAX, "isolate identical tags across groups");
        check(ASYNC_NOTES.load(Ordering::Relaxed) == 1, "deliver parent alarm note");
        check(syscall::wait(child as i32) == 0, "reap isolated child");
    }

    let child = syscall::fork();
    check(child >= 0, "fork shared rendezvous group");
    if child == 0 {
        check(rendezvous(TAG, 29) == 23, "return parent's offered value to child");
        check(rendezvous(TAG, 37) == 31, "reuse tag after matching");
        syscall::exit(0);
    }
    check(rendezvous(TAG, 23) == 29, "return child's offered value after cancellation");
    check(rendezvous(TAG, 31) == 37, "exchange a second pair of values");
    check(syscall::wait(child as i32) == 0, "reap rendezvous partner");
    cmd::outln("rendezvous-smoke-ok");
    syscall::exit(0);
}

static THREAD_ARGUMENT: AtomicUsize = AtomicUsize::new(0);
static THREAD_PEER_TID: AtomicI32 = AtomicI32::new(0);
static THREAD_GATE: AtomicI32 = AtomicI32::new(0);

static IPC_PARK: ipc::Rendez = ipc::Rendez::new();
const IPC_TAG: usize = 0x7ab5;

#[repr(align(16))]
struct SmokeThreadStack([u8; 4096]);

static mut SMOKE_THREAD_STACK: SmokeThreadStack = SmokeThreadStack([0; 4096]);
static mut SMOKE_THREAD_STACK_TWO: SmokeThreadStack = SmokeThreadStack([0; 4096]);

extern "C" fn smoke_thread_entry(argument: usize) {
    THREAD_ARGUMENT.store(argument, Ordering::Release);
    syscall::threadexit(37);
}

extern "C" fn smoke_joining_thread(_: usize) {
    syscall::semrelease(&THREAD_GATE, 1);
    let tid = THREAD_PEER_TID.load(Ordering::Acquire) as i64;
    let status = syscall::threadwait(tid);
    syscall::threadexit(if status == 37 { 38 } else { 99 });
}

extern "C" fn smoke_gated_thread(_: usize) {
    check(syscall::semacquire(&THREAD_GATE, true) == 1, "block peer until joiner is waiting");
    syscall::threadexit(37);
}

extern "C" fn smoke_delayed_thread(_: usize) {
    syscall::sleep_ms(30);
    syscall::threadexit(13);
}

fn check_blocking_stop() {
    const TAG: usize = 0x9f56;
    let child = syscall::fork();
    check(child >= 0, "fork debugger stop test");
    if child == 0 {
        syscall::alarm(10_000);
        let fd = open_proc(syscall::getpid(), b"/ctl", syscall::OWRITE);
        check(fd >= 0 && syscall::write(fd, b"stop".as_ptr(), 4) == 4,
            "stop before entering a blocking syscall");
        check(syscall::rendezvous(TAG, 1) == 2, "preserve the stopped rendezvous");
        syscall::close(fd);
        syscall::exit(0);
    }
    syscall::alarm(15_000);
    check(ctl(child, b"waitstop"), "wait for the child to stop itself");
    check(ctl(child, b"startstop"), "stop the child when its next syscall blocks");
    check(syscall::rendezvous(TAG, 2) == 1, "complete the stopped child's rendezvous");
    check(ctl(child, b"start"), "resume the child after completing its wait");
    check(syscall::wait(child as i32) == 0, "reap the resumed child");
    syscall::alarm(0);
}

fn check_thread_isolation() {
    let child = syscall::fork();
    check(child >= 0, "fork thread isolation test");
    if child != 0 {
        check(syscall::wait(child as i32) == 0, "reap thread isolation test");
        return;
    }

    let current = syscall::getpid();
    let stack = unsafe { &mut (*core::ptr::addr_of_mut!(SMOKE_THREAD_STACK)).0 };
    THREAD_GATE.store(0, Ordering::Relaxed);
    let peer = syscall::threadcreate(smoke_gated_thread, 0, stack);
    check(peer > 0, "create thread for address space checks");
    check(syscall::setuid(1000, 1000, c"glenda".as_ptr().cast()) == syscall::EBUSY && syscall::getuid() == 0,
        "reject changing credentials while a thread shares the address space");
    check(syscall::login(c"glenda".as_ptr().cast(), core::ptr::null()) == syscall::EBUSY && syscall::getuid() == 0,
        "reject login while a thread shares the address space");

    check(ctl(peer, b"stop"), "stop a member of a shared address space");
    let memory = open_proc(peer, b"/mem", syscall::ORDWR);
    let address = core::ptr::addr_of!(THREAD_ARGUMENT) as i64;
    let mut byte = 0;
    check(memory >= 0 && syscall::seek(memory, address, 0) == address
        && syscall::read(memory, &mut byte, 1) == 1,
        "read a shared address through the stopped thread");
    check(syscall::seek(memory, address, 0) == address && syscall::write(memory, &byte, 1) < 0,
        "deny debug writes with only one thread stopped");
    check(ctl(peer, b"start"), "resume the stopped thread");
    let control = open_proc(peer, b"/ctl", syscall::OWRITE);
    check(control >= 0 && ctl(current, b"private"), "make the shared address space private");
    check(syscall::read(memory, &mut byte, 1) < 0
        && syscall::write(control, b"stop".as_ptr(), 4) < 0
        && open_proc(peer, b"/mem", syscall::OREAD) < 0,
        "apply privacy to peer and existing debugger descriptors");
    syscall::close(memory);
    syscall::close(control);
    check(syscall::semrelease(&THREAD_GATE, 1) == 1 && syscall::threadwait(peer) == 37,
        "reap the peer of a private thread");

    let peer = syscall::threadcreate(smoke_gated_thread, 0, stack);
    check(peer > 0 && open_proc(peer, b"/mem", syscall::OREAD) < 0,
        "new thread inherits shared address space privacy");
    check(syscall::semrelease(&THREAD_GATE, 1) == 1 && syscall::threadwait(peer) == 37,
        "reap the thread that inherited privacy");
    check(syscall::setuid(1000, 1000, c"glenda".as_ptr().cast()) == 0 && syscall::getuid() == 1000,
        "allow credential changes after the last peer exits");
    syscall::exit(0);
}

fn check_threads() -> ! {
    THREAD_ARGUMENT.store(0, Ordering::Relaxed);
    let stack = unsafe { &mut (*core::ptr::addr_of_mut!(SMOKE_THREAD_STACK)).0 };
    let tid = syscall::threadcreate(smoke_thread_entry, 0x9a73, stack);
    check(tid > 0, "create thread in shared address space");
    check(syscall::threadwait(tid) == 37, "join thread and receive exit status");
    check(THREAD_ARGUMENT.load(Ordering::Acquire) == 0x9a73, "pass thread argument and share memory");
    check(syscall::threadwait(tid) < 0, "reject duplicate thread join");

    check(syscall::notify(Some(note_handler)) == 0, "register thread join note handler");
    THREAD_GATE.store(0, Ordering::Relaxed);
    let gated_stack = unsafe { &mut (*core::ptr::addr_of_mut!(SMOKE_THREAD_STACK_TWO)).0 };
    let gated_tid = syscall::threadcreate(smoke_gated_thread, 0, gated_stack);
    check(gated_tid > 0, "create thread for interrupted join retry");
    syscall::alarm(30);
    check(syscall::threadwait(gated_tid) == EINTR, "interrupt blocked join with alarm note");
    check(syscall::semrelease(&THREAD_GATE, 1) == 1, "release thread after interrupted join");
    check(syscall::threadwait(gated_tid) == 37, "retry join after interruption");
    check(syscall::notify(None) == 0, "unregister thread join note handler");

    THREAD_GATE.store(0, Ordering::Relaxed);
    let peer_stack = unsafe { &mut (*core::ptr::addr_of_mut!(SMOKE_THREAD_STACK_TWO)).0 };
    let peer_tid = syscall::threadcreate(smoke_gated_thread, 0, peer_stack);
    if peer_tid <= 0 {
        syscall::write_all(2, b"threadcreate failed: ");
        if peer_tid < 0 {
            syscall::write_all(2, b"-");
        }
        let mut digits = [0; 20];
        let rendered = cmd::utoa(peer_tid.unsigned_abs(), &mut digits);
        syscall::write_all(2, rendered.as_bytes());
        syscall::write_all(2, b"\n");
    }
    check(peer_tid > 0, "create gated peer thread");
    THREAD_PEER_TID.store(peer_tid as i32, Ordering::Release);
    let joining_stack = unsafe { &mut (*core::ptr::addr_of_mut!(SMOKE_THREAD_STACK)).0 };
    let joining_tid = syscall::threadcreate(smoke_joining_thread, 0, joining_stack);
    check(joining_tid > 0, "create thread that joins a peer");
    check(syscall::threadwait(joining_tid) == 38, "join a thread blocked in its own join");
    check(syscall::threadwait(peer_tid) < 0, "reject second join after peer was joined");

    let child = syscall::fork();
    check(child >= 0, "fork leader-exit wait test");
    if child == 0 {
        let stack = unsafe { &mut (*core::ptr::addr_of_mut!(SMOKE_THREAD_STACK)).0 };
        check(syscall::threadcreate(smoke_delayed_thread, 0, stack) > 0,
            "create surviving thread before leader exit");
        syscall::threadexit(7);
    }
    check(syscall::wait(child as i32) == 13, "wait for process after thread-group leader exits first");
    check_thread_isolation();
    check_blocking_stop();
    cmd::outln("thread-smoke-ok");
    syscall::exit(0);
}

extern "C" fn ipc_peer(_: usize) {
    check(ipc::exchange(IPC_TAG, 47) == Ok(31), "exchange blocked caller value");
    check(ipc::thread_sleep_ms(80).is_ok(), "delay the park wakeup");
    check(IPC_PARK.wake().is_ok() && IPC_PARK.wake().is_ok(), "wake registered waiter only once");
    syscall::threadexit(0);
}

extern "C" fn ipc_channel_sender(value: usize) {
    syscall::sleep_ms(30);
    syscall::threadexit(if IPC_CHANNEL.send(value).is_ok() { 0 } else { 91 });
}

extern "C" fn ipc_channel_receiver(_: usize) {
    syscall::semrelease(&THREAD_GATE, 1);
    syscall::threadexit(if IPC_CHANNEL.recv() == Err(plan9_ipc::ChannelError::Closed) { 0 } else { 92 });
}

extern "C" fn ipc_direct_sender(value: usize) {
    syscall::sleep_ms(30);
    syscall::threadexit(if IPC_DIRECT.send(value).is_ok() { 0 } else { 93 });
}

fn check_ipc_runtime() -> ! {
    use ipc::RendezvousError::{Interrupted, Timeout};
    use plan9_ipc::{alt, AltEntry, ChannelError};

    unsafe { IPC_ALLOCATOR.lock().init(core::ptr::addr_of_mut!(IPC_HEAP).cast(), 4096) };
    ipc::init();
    let spare = plan9_ipc::Channel::with_capacity(0);
    let channel_stack = unsafe { &mut (*core::ptr::addr_of_mut!(SMOKE_THREAD_STACK)).0 };
    let sender = syscall::threadcreate(ipc_channel_sender, 71, channel_stack);
    check(sender > 0, "create sender for blocking channel receive");
    check(IPC_CHANNEL.recv() == Ok(71), "block receiver until channel sender publishes");
    check(syscall::threadwait(sender) == 0, "join blocking channel sender");
    check(IPC_CHANNEL.try_send(81).is_ok(), "fill single-element channel buffer");
    let blocked_sender = syscall::threadcreate(ipc_channel_sender, 82, channel_stack);
    check(blocked_sender > 0, "create sender for full channel");
    syscall::sleep_ms(40);
    check(IPC_CHANNEL.recv() == Ok(81), "receive buffered value and release blocked sender");
    check(syscall::threadwait(blocked_sender) == 0, "join sender after channel space becomes available");
    check(IPC_CHANNEL.recv() == Ok(82), "receive value from unblocked sender");

    let direct_sender = syscall::threadcreate(ipc_direct_sender, 83, channel_stack);
    check(direct_sender > 0, "create unbuffered channel sender");
    let mut unselected = None;
    let mut selected = None;
    check(alt(&mut [AltEntry::Recv(&spare, &mut unselected), AltEntry::Recv(&IPC_DIRECT, &mut selected)]) == Ok(1),
        "blocking ALT selects the ready unbuffered channel");
    check(selected == Some(83) && unselected.is_none(), "ALT commits exactly one receive");
    check(syscall::threadwait(direct_sender) == 0, "join unbuffered channel sender");
    check(spare.try_send(84) == Err(ChannelError::WouldBlock), "ALT removes unmatched registration");

    THREAD_GATE.store(0, Ordering::Relaxed);
    let waiting_receiver = syscall::threadcreate(ipc_channel_receiver, 0, channel_stack);
    check(waiting_receiver > 0 && syscall::semacquire(&THREAD_GATE, true) == 1,
        "wait until channel receiver starts");
    syscall::sleep_ms(20);
    IPC_CHANNEL.close();
    check(syscall::threadwait(waiting_receiver) == 0, "wake blocked receiver on channel close");

    let stack = unsafe { &mut (*core::ptr::addr_of_mut!(SMOKE_THREAD_STACK)).0 };
    let peer = syscall::threadcreate(ipc_peer, 0, stack);
    check(peer > 0, "create IPC peer");
    check(ipc::exchange(IPC_TAG, 31) == Ok(47), "receive peer IPC value");
    check(IPC_PARK.sleep(1000).is_ok(), "park until peer wakes caller");
    check(syscall::threadwait(peer) == 0, "reap IPC peer");
    check(IPC_PARK.wake().is_ok(), "idle wake is harmless");
    let start = syscall::time(1);
    check(IPC_PARK.sleep(40) == Err(Timeout), "idle and duplicate wakes do not leak across waits");
    check(syscall::time(1) - start >= 40, "park respects monotonic deadline");
    let start = syscall::time(1);
    check(ipc::thread_sleep_ms(40).is_ok() && syscall::time(1) - start >= 40, "runtime sleep waits for deadline");
    check(ipc::thread_sleep_ms(0).is_ok(), "zero-duration runtime sleep yields");
    check(syscall::notify(Some(note_handler)) == 0, "register IPC alarm handler");
    syscall::alarm(40);
    check(alt(&mut [AltEntry::Send(&IPC_DIRECT, 85), AltEntry::Recv(&spare, &mut unselected)])
        == Err(ChannelError::Runtime(Interrupted)), "note cancels every ALT registration");
    check(IPC_DIRECT.try_recv() == Err(ChannelError::WouldBlock)
        && spare.try_send(86) == Err(ChannelError::WouldBlock), "interrupted ALT transfers no values");
    syscall::alarm(40);
    check(IPC_PARK.sleep(0) == Err(Interrupted), "note cancels indefinite park");
    check(IPC_PARK.sleep(25) == Err(Timeout), "cancelled park can be reused");
    syscall::alarm(40);
    check(ipc::exchange(IPC_TAG, 43) == Err(Interrupted), "note cancels unmatched exchange");
    syscall::alarm(40);
    check(ipc::thread_sleep_ms(500) == Err(Interrupted), "note cancels runtime sleep");
    check(syscall::notify(None) == 0, "unregister IPC alarm handler");
    cmd::outln("ipc-runtime-smoke-ok");
    syscall::exit(0);
}

fn check_semaphore() -> ! {
    use syscall::{semacquire, semrelease, tsemacquire};

    let counter = AtomicI32::new(0);
    check(semacquire(&counter, false) == 0, "empty semaphore is unavailable");
    check(tsemacquire(&counter, 0) == 0, "zero timeout tries once");
    check(semrelease(&counter, 2) == 2 && counter.load(Ordering::Acquire) == 2, "release increments user counter");
    check(tsemacquire(&counter, 50) == 1, "timed acquire takes an available permit");
    check(semacquire(&counter, false) == 1 && counter.load(Ordering::Acquire) == 0, "acquire decrements user counter");
    let start = syscall::time(1);
    check(tsemacquire(&counter, 50) == 0 && syscall::time(1) - start >= 50, "timed wait expires");
    check(semrelease(&counter, -1) == -10, "negative release fails");
    check(semrelease(&counter, 0) == 0, "zero release preserves the value");
    counter.store(-1, Ordering::Release);
    check(semacquire(&counter, false) == -10 && semrelease(&counter, 1) == -10, "negative count fails");
    counter.store(i32::MAX, Ordering::Release);
    check(semrelease(&counter, 1) == -10 && counter.load(Ordering::Acquire) == i32::MAX, "overflow leaves count unchanged");
    let unaligned = counter.as_ptr() as u64 + 1;
    check(unsafe { syscall::syscall2(syscall::SYS_SEMACQUIRE, unaligned, 0) } == -10, "unaligned counter fails");
    let text = check_semaphore as *const () as u64;
    check(unsafe { syscall::syscall2(syscall::SYS_SEMACQUIRE, (text + 3) & !3, 0) } == -24, "read-only counter fails");

    counter.store(0, Ordering::Release);
    check(syscall::notify(Some(async_note_handler)) == 0, "register semaphore note handler");
    syscall::alarm(50);
    check(semacquire(&counter, true) == EINTR, "alarm interrupts blocking acquire");
    check(ASYNC_NOTES.load(Ordering::Relaxed) == 1, "deliver semaphore alarm note");
    ASYNC_NOTES.store(0, Ordering::Relaxed);
    syscall::alarm(50);
    check(tsemacquire(&counter, 1000) == EINTR, "alarm interrupts timed acquire");
    check(ASYNC_NOTES.load(Ordering::Relaxed) == 1, "deliver timed acquire alarm note");
    check(syscall::notify(None) == 0, "unregister semaphore note handler");
    check(semrelease(&counter, 1) == 1 && semacquire(&counter, true) == 1, "reuse counter after cancellation");
    cmd::outln("semaphore-smoke-ok");
    syscall::exit(0);
}

fn check_bad_exec(path: *const u8) -> ! {
    let args = [path, core::ptr::null()];
    check(syscall::exec(path, args.as_ptr()) == -23, "reject executable with invalid entry point");
    let mut error = [0; 128];
    check(syscall::errstr(&mut error) == 0 && error.starts_with(b"exec header invalid\0"),
        "report an invalid executable header");
    cmd::outln("invalid-entry-rejected");
    syscall::exit(0);
}

fn check_await() {
    let pid = syscall::fork();
    check(pid >= 0, "fork for await");
    if pid == 0 {
        syscall::sleep_ms(500);
        syscall::exits("await status");
    }
    check(syscall::notify(Some(note_handler)) == 0, "register await note handler");
    syscall::alarm(20);
    let mut record = [0; 256];
    check(syscall::await_child(&mut record) == EINTR, "alarm interrupts blocked await");
    let size = syscall::await_child(&mut record);
    check(size > 0 && record[..size as usize].ends_with(b" 'await status'"), "retry await and read child status");
    check(syscall::wait(pid as i32) < 0, "await consumes the wait record");
    check(syscall::notify(None) == 0, "unregister await note handler");
}

fn open_proc(pid: i64, leaf: &[u8], mode: u32) -> i64 {
    let mut number = [0; 24];
    let number = cmd::itoa(pid, &mut number).as_bytes();
    let mut path = [0; 40];
    path[..6].copy_from_slice(b"/proc/");
    path[6..6 + number.len()].copy_from_slice(number);
    path[6 + number.len()..6 + number.len() + leaf.len()].copy_from_slice(leaf);
    syscall::open(path.as_ptr(), mode)
}

fn check_proc_descriptors() {
    let pid = syscall::getpid();
    check(syscall::chdir(c"/tmp".as_ptr().cast()) == 0, "change process working directory");
    check(open_proc(pid, b"/fd", syscall::OWRITE) < 0, "proc descriptor report is read-only");
    let input = cmd::open_read("/dev/zero");
    check(input >= 0 && syscall::dup2(input, 71) == 71, "install descriptor 71");
    let report = open_proc(pid, b"/fd", syscall::OREAD);
    let duplicate = syscall::dup(report);
    check(report >= 0 && duplicate >= 0, "open and duplicate own proc descriptor report");

    let mut bytes = [0; 1024];
    check(syscall::fstat(report, &mut bytes) > 0, "stat proc descriptor report");
    check(syscall::read(report, bytes.as_mut_ptr(), 2) == 2 && &bytes[..2] == b"/t",
        "read a partial working directory record");
    check(syscall::read(duplicate, bytes.as_mut_ptr(), bytes.len()) == 3 && &bytes[..3] == b"mp\n",
        "a duplicate resumes at the shared offset");
    check(syscall::seek(report, 0, 0) == 0, "rewind the proc descriptor report");
    check(syscall::read(report, bytes.as_mut_ptr(), bytes.len()) == 5 && &bytes[..5] == b"/tmp\n",
        "working directory is the first record");

    let mut found_report = false;
    let mut found_input = false;
    let mut number = [0; 24];
    let report_fd = cmd::itoa(report, &mut number).as_bytes();
    loop {
        let size = syscall::read(report, bytes.as_mut_ptr(), bytes.len());
        check(size >= 0, "read proc descriptor record");
        if size == 0 {
            break;
        }
        let record = &bytes[..size as usize];
        let fd = record.split(|byte| byte.is_ascii_whitespace()).find(|field| !field.is_empty());
        found_report |= fd == Some(report_fd) && record.ends_with(b"/fd\n");
        found_input |= fd == Some(b"71") && record.ends_with(b"/dev/zero\n");
    }
    check(found_report && found_input, "report describes itself and the open input descriptor");

    let init = open_proc(1, b"/fd", syscall::OREAD);
    check(init >= 0, "open init proc descriptor report");
    let size = syscall::read(init, bytes.as_mut_ptr(), bytes.len());
    check(size > 0 && bytes[0] == b'/' && &bytes[..size as usize] != b"/tmp\n",
        "proc descriptor report uses the target working directory");
}

fn check_proc_wait() {
    let pid = syscall::getpid();
    let fd = open_proc(pid, b"/wait", syscall::OREAD);
    check(fd >= 0, "open own proc wait");
    let mut record = [0; 256];
    check(syscall::read(fd, record.as_mut_ptr(), record.len()) < 0, "proc wait without children");
    let mut pipe = [-1; 2];
    check(syscall::pipe(&mut pipe) == 0, "pipe for proc wait");
    let [reader, writer] = pipe;
    let child = syscall::rfork(RFPROC | RFFDG);
    check(child >= 0, "fork for proc wait");
    if child == 0 {
        syscall::close(writer);
        check(syscall::read(reader, record.as_mut_ptr(), 1) == 1, "release proc wait child");
        syscall::exits("proc wait 'status'");
    }
    syscall::close(reader);
    check(syscall::notify(Some(note_handler)) == 0, "register proc wait note handler");
    syscall::alarm(20);
    check(syscall::read(fd, record.as_mut_ptr(), record.len()) == EINTR, "note interrupts blocked proc wait");
    check(syscall::notify(None) == 0, "unregister proc wait note handler");
    syscall::write_all(writer, b"x");
    syscall::close(writer);
    let count = syscall::read(fd, record.as_mut_ptr(), record.len());
    check(count > 0 && record[..count as usize].ends_with(b" 'proc wait ''status'''"), "read proc wait record");
    check(syscall::wait(child as i32) < 0, "proc wait consumes await record");

    let child = syscall::fork();
    check(child >= 0, "fork for short proc wait");
    if child == 0 {
        syscall::exits("short wait record");
    }
    record[3] = u8::MAX;
    check(syscall::read(fd, record.as_mut_ptr(), 4) == 3 && record[3] == 0, "truncate and terminate short proc wait record");
    check(syscall::wait(child as i32) < 0, "short proc wait consumes wait record");
    syscall::close(fd);

    let parent = syscall::fork();
    check(parent >= 0, "fork target for external proc wait");
    if parent == 0 {
        let grandchild = syscall::fork();
        check(grandchild >= 0, "fork child for external proc wait");
        if grandchild == 0 {
            syscall::sleep_ms(100);
            syscall::exits("external proc wait");
        }
        syscall::sleep_ms(250);
        check(syscall::wait(grandchild as i32) < 0, "external reader consumes await record");
        syscall::exit(0);
    }
    let fd = open_proc(parent, b"/wait", syscall::OREAD);
    check(fd >= 0, "open external proc wait");
    let count = syscall::read(fd, record.as_mut_ptr(), record.len());
    check(count > 0 && record[..count as usize].ends_with(b" 'external proc wait'"), "read external proc wait record");
    check(syscall::read(fd, record.as_mut_ptr(), record.len()) < 0, "target exit unblocks external proc wait");
    syscall::close(fd);
    check(syscall::wait(parent as i32) == 0, "reap external wait target");

    let status = open_proc(pid, b"/status", syscall::OREAD);
    check(status >= 0, "open proc status");
    check(syscall::read(status, record.as_mut_ptr(), record.len()) == 176
        && record[..27].starts_with(b"procsmoke") && record[56..67].starts_with(b"Run")
        && record[68..176].chunks_exact(12).all(|field| field[11] == b' '), "Plan 9 proc status fields");
    syscall::close(status);

    let text = open_proc(pid, b"/text", syscall::OREAD);
    check(text >= 0, "open proc executable image");
    check(syscall::read(text, record.as_mut_ptr(), 4) == 4 && record[..4] == *b"\x7fELF", "read proc executable image");
    syscall::close(text);
    check(open_proc(pid, b"/text", syscall::OWRITE) < 0, "proc executable image is read only");

    let init_text = open_proc(1, b"/text", syscall::OREAD);
    check(init_text >= 0, "open boot init executable image");
    check(syscall::read(init_text, record.as_mut_ptr(), 4) == 4 && record[..4] == *b"\x7fELF", "read boot init executable image");
    syscall::close(init_text);
}

fn ctl(pid: i64, command: &[u8]) -> bool {
    let fd = open_proc(pid, b"/ctl", syscall::OWRITE);
    if fd < 0 {
        return false;
    }
    let count = syscall::write(fd, command.as_ptr(), command.len());
    syscall::close(fd);
    count == command.len() as i64
}

fn check_registers() {
    let pid = syscall::fork();
    check(pid >= 0, "fork register target");
    if pid == 0 {
        syscall::sleep_ms(250);
        syscall::exit(0);
    }
    check(ctl(pid, b"stop"), "stop register target");
    let regs = open_proc(pid, b"/regs", syscall::ORDWR);
    check(regs >= 0, "open stopped target registers");
    let pc_offset = (NOTE_PC * 8) as i64;
    let mut pc = [0; 8];
    check(syscall::seek(regs, pc_offset, 0) == pc_offset
        && syscall::read(regs, pc.as_mut_ptr(), pc.len()) == 8 && pc != [0; 8], "read saved program counter");
    check(syscall::seek(regs, pc_offset, 0) == pc_offset
        && syscall::write(regs, [0u8; 8].as_ptr(), 8) < 0, "reject invalid program counter");
    check(syscall::write(regs, pc.as_ptr(), pc.len()) == 8, "write valid program counter");
    syscall::close(regs);
    check_text_write(pid, u64::from_ne_bytes(pc));
    check(ctl(pid, b"start") && syscall::wait(pid as i32) == 0, "resume register target");
}

fn check_text_write(pid: i64, pc: u64) {
    let fd = open_proc(pid, b"/mem", syscall::ORDWR);
    check(fd >= 0, "open stopped target memory");
    let mut original = [0; 1];
    let mut changed = [0; 1];
    check(syscall::seek(fd, pc as i64, 0) == pc as i64
        && syscall::read(fd, original.as_mut_ptr(), 1) == 1, "read text segment byte");
    let patch = [original[0] ^ 0xff];
    check(syscall::seek(fd, pc as i64, 0) == pc as i64 && syscall::write(fd, patch.as_ptr(), 1) == 1,
        "write stopped target text");
    check(syscall::seek(fd, pc as i64, 0) == pc as i64 && syscall::read(fd, changed.as_mut_ptr(), 1) == 1
        && changed == patch, "read back text patch");
    check(syscall::seek(fd, pc as i64, 0) == pc as i64 && syscall::write(fd, original.as_ptr(), 1) == 1,
        "restore stopped target text");
    syscall::close(fd);
}

#[cfg(target_arch = "x86_64")]
const FP_OFFSET: i64 = 160 + 15 * 16;
#[cfg(target_arch = "x86")]
const FP_OFFSET: i64 = 160 + 7 * 16;
#[cfg(target_arch = "aarch64")]
const FP_OFFSET: i64 = 31 * 16;
#[cfg(target_arch = "riscv64")]
const FP_OFFSET: i64 = 31 * 8;
#[cfg(target_arch = "loongarch64")]
const FP_OFFSET: i64 = 23 * 8;
#[cfg(target_arch = "mips64")]
const FP_OFFSET: i64 = 23 * 8;
#[cfg(target_arch = "powerpc64")]
const FP_OFFSET: i64 = 31 * 16;
#[cfg(any(target_arch = "powerpc", target_arch = "sparc64"))]
const FP_OFFSET: i64 = 31 * 8;

#[inline(always)]
fn set_fp_marker(value: u64) {
    unsafe {
        use core::arch::asm;
        #[cfg(target_arch = "x86_64")]
        asm!("movq xmm15, {}", in(reg) value, options(nostack));
        #[cfg(target_arch = "x86")]
        asm!("movq xmm7, qword ptr [{}]", in(reg) &value, options(nostack, readonly));
        #[cfg(target_arch = "aarch64")]
        asm!("fmov d31, {}", in(reg) value, out("v31") _, options(nostack));
        #[cfg(target_arch = "riscv64")]
        asm!(".option push", ".option arch, +d", "fmv.d.x f31, {}", ".option pop",
            in(reg) value, options(nostack));
        #[cfg(target_arch = "loongarch64")]
        asm!("movgr2fr.d $f23, {}", in(reg) value, out("$f23") _, options(nostack));
        #[cfg(target_arch = "mips64")]
        asm!("dmtc1 {}, $f23", in(reg) value, options(nostack));
        #[cfg(target_arch = "powerpc64")]
        asm!("mtvsrd 31, {}", in(reg) value, out("f31") _, options(nostack));
        #[cfg(target_arch = "powerpc")]
        asm!("lfd 31, 0({})", in(reg_nonzero) &value, out("f31") _, options(nostack, readonly));
        #[cfg(target_arch = "sparc64")]
        asm!("ldd [{}], %f62", in(reg) &value, options(nostack, readonly));
    }
}

#[inline(always)]
fn fp_marker() -> u64 {
    let value: u64;
    unsafe {
        use core::arch::asm;
        #[cfg(target_arch = "x86_64")]
        asm!("movq {}, xmm15", out(reg) value, options(nostack));
        #[cfg(target_arch = "x86")]
        {
            let mut saved = core::mem::MaybeUninit::<u64>::uninit();
            asm!("movq qword ptr [{}], xmm7", in(reg) saved.as_mut_ptr(), options(nostack));
            value = saved.assume_init();
        }
        #[cfg(target_arch = "aarch64")]
        asm!("fmov {}, d31", out(reg) value, options(nostack));
        #[cfg(target_arch = "riscv64")]
        asm!(".option push", ".option arch, +d", "fmv.x.d {}, f31", ".option pop",
            out(reg) value, options(nostack));
        #[cfg(target_arch = "loongarch64")]
        asm!("movfr2gr.d {}, $f23", out(reg) value, options(nostack));
        #[cfg(target_arch = "mips64")]
        asm!("dmfc1 {}, $f23", out(reg) value, options(nostack));
        #[cfg(target_arch = "powerpc64")]
        asm!("mfvsrd {}, 31", out(reg) value, options(nostack));
        #[cfg(target_arch = "powerpc")]
        {
            let mut saved = core::mem::MaybeUninit::<u64>::uninit();
            asm!("stfd 31, 0({})", in(reg_nonzero) saved.as_mut_ptr(), options(nostack));
            value = saved.assume_init();
        }
        #[cfg(target_arch = "sparc64")]
        {
            let mut saved = core::mem::MaybeUninit::<u64>::uninit();
            asm!("std %f62, [{}]", in(reg) saved.as_mut_ptr(), options(nostack));
            value = saved.assume_init();
        }
    }
    value
}

fn check_fpregs() {
    const PARENT: u64 = 0x3ff0_0000_0000_0001;
    const CHILD: u64 = 0x4000_0000_0000_0002;
    const PATCHED: u64 = 0x4008_0000_0000_0003;
    set_fp_marker(PARENT);
    let pid = syscall::fork();
    check(pid >= 0, "fork floating point target");
    if pid == 0 {
        check(fp_marker() == PARENT, "fork inherits floating point state");
        let control = open_proc(syscall::getpid(), b"/ctl", syscall::OWRITE);
        check(control >= 0, "open own ctl for floating point test");
        set_fp_marker(CHILD);
        check(syscall::write(control, b"stop".as_ptr(), 4) == 4, "stop with live floating point state");
        check(fp_marker() == PATCHED, "debugger update reaches hardware floating point register");
        exec_self(b"exit\0");
    }
    check(ctl(pid, b"waitstop"), "wait for floating point target to stop");
    let fd = open_proc(pid, b"/fpregs", syscall::ORDWR);
    check(fd >= 0 && syscall::seek(fd, FP_OFFSET, 0) == FP_OFFSET, "seek stopped fpregs");
    let mut bytes = [0; 8];
    check(syscall::read(fd, bytes.as_mut_ptr(), 8) == 8 && u64::from_ne_bytes(bytes) == CHILD,
        "fpregs exposes the captured register");
    let patch = PATCHED.to_ne_bytes();
    check(syscall::seek(fd, FP_OFFSET, 0) == FP_OFFSET
        && syscall::write(fd, patch.as_ptr(), patch.len()) == 8, "patch stopped floating point target");
    check(ctl(pid, b"hang") && ctl(pid, b"start") && ctl(pid, b"waitstop"), "stop floating point target after exec");
    check(syscall::seek(fd, FP_OFFSET, 0) == FP_OFFSET
        && syscall::read(fd, bytes.as_mut_ptr(), 8) == 8 && bytes == [0; 8], "exec clears floating point state");
    syscall::close(fd);
    check(ctl(pid, b"start") && syscall::wait(pid as i32) == 0, "resume floating point target after exec");
    check(fp_marker() == PARENT, "floating point state remains private to the process");
}

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    "procsmoke_text_one: mov eax, 1; ret",
    "procsmoke_text_two: mov eax, 2; ret",
);
#[cfg(target_arch = "x86")]
core::arch::global_asm!(
    "procsmoke_text_one: mov eax, 1; xor edx, edx; ret",
    "procsmoke_text_two: mov eax, 2; xor edx, edx; ret",
);
#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".p2align 2", "procsmoke_text_one: mov w0, #1; ret",
    "procsmoke_text_two: mov w0, #2; ret",
);
#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".option push", ".option norvc", ".p2align 2", "procsmoke_text_one: addi a0, zero, 1; ret",
    "procsmoke_text_two: addi a0, zero, 2; ret", ".option pop",
);
#[cfg(target_arch = "loongarch64")]
core::arch::global_asm!(
    ".p2align 2", "procsmoke_text_one: addi.w $a0, $zero, 1; jr $ra",
    "procsmoke_text_two: addi.w $a0, $zero, 2; jr $ra",
);
#[cfg(target_arch = "mips64")]
core::arch::global_asm!(
    ".set push", ".set noreorder", ".p2align 2",
    "procsmoke_text_one: addiu $2, $0, 1; jr $31; nop",
    "procsmoke_text_two: addiu $2, $0, 2; jr $31; nop",
    ".set pop",
);
#[cfg(target_arch = "powerpc64")]
core::arch::global_asm!(
    ".p2align 2", "procsmoke_text_one: li 3, 1; blr",
    "procsmoke_text_two: li 3, 2; blr",
    ".globl procsmoke_text_one, procsmoke_text_two",
);
#[cfg(target_arch = "powerpc")]
core::arch::global_asm!(
    ".p2align 2", "procsmoke_text_one: li 4, 1; li 3, 0; blr",
    "procsmoke_text_two: li 4, 2; li 3, 0; blr",
    ".globl procsmoke_text_one, procsmoke_text_two",
);
#[cfg(target_arch = "sparc64")]
core::arch::global_asm!(
    ".p2align 2", "procsmoke_text_one: mov 1, %o0; retl; nop",
    "procsmoke_text_two: mov 2, %o0; retl; nop",
);

#[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
fn check_powerpc_permissions() {
    check_broken_child(|| unsafe {
        core::arch::asm!("stw 0, 0({text})", text = in(reg_nonzero) procsmoke_text_one as *const (), options(nostack));
    }, b"sys: trap: fault write", false);
    check_broken_child(|| unsafe {
        let instruction = core::hint::black_box(0x4e80_0020u32);
        core::arch::asm!("mtctr {data}", "bctrl", data = in(reg) &instruction, clobber_abi("C"));
    }, b"sys: trap: fault execute", false);
    unsafe extern "C" { fn procsmoke_text_one() -> u64; }
}

#[cfg(target_arch = "sparc64")]
fn check_sparc64_permissions() {
    unsafe extern "C" { fn procsmoke_text_one() -> u64; }
    check_broken_child(|| unsafe {
        core::arch::asm!("st %g0, [{text}]", text = in(reg) procsmoke_text_one as *const (), options(nostack));
    }, b"sys: trap: fault write", false);
    check_broken_child(|| unsafe {
        let instruction = core::hint::black_box(0x0100_0000u32);
        core::arch::asm!("jmp {data}", "nop", data = in(reg) &instruction, options(noreturn));
    }, b"sys: trap: fault execute", false);
    check_broken_child(|| unsafe {
        core::arch::asm!("set 0x50000001, %sp", "save %sp, -176, %sp", "ta 0x6d", options(noreturn));
    }, b"sys: trap: fault write addr=0x50000800", false);
}

fn check_text_execution() {
    extern "C" {
        fn procsmoke_text_one() -> u64;
        fn procsmoke_text_two() -> u64;
    }
    let pid = syscall::fork();
    check(pid >= 0, "fork target for executable patch");
    if pid == 0 {
        check(ctl(syscall::getpid(), b"stop"), "stop before executing patched text");
        check(unsafe { procsmoke_text_one() } == 2, "execute modified text in child");
        syscall::exit(0);
    }
    check(ctl(pid, b"waitstop"), "wait for text patch target");
    let fd = open_proc(pid, b"/mem", syscall::ORDWR);
    let address = procsmoke_text_one as *const () as i64;
    let len = if cfg!(any(target_arch = "x86", target_arch = "x86_64")) { 5 } else { 4 };
    check(fd >= 0 && syscall::seek(fd, address, 0) == address
        && syscall::write(fd, procsmoke_text_two as *const () as *const u8, len) == len as i64,
        "patch executable instruction in a stopped child");
    syscall::close(fd);
    check(ctl(pid, b"start") && syscall::wait(pid as i32) == 0, "patched instruction finishes successfully");
    check(unsafe { procsmoke_text_one() } == 1, "patch does not change the parent executable text");
}

fn check_local_directories() {
    for (path, expected) in [("/proc", b"1".as_slice()), ("/env", b"cputype".as_slice()),
        ("/dev", b"null".as_slice()), ("/boot", b"init".as_slice())] {
        let fd = cmd::open_read(path);
        let mut output = [0; 1024];
        check(fd >= 0, path);
        if syscall::read(fd, output.as_mut_ptr(), 2) >= 0 {
            cmd::outln(path);
            check(false, "local directory does not split a stat record");
        }
        let count = syscall::read(fd, output.as_mut_ptr(), output.len());
        check(count > 0, "read local directory records after short buffer");
        check(syscall::seek(fd, 0, 0) == 0, "rewind local directory");
        let mut directory = cmd::DirReader::new(fd);
        let mut found = false;
        while let Some(name) = directory.next_name() {
            found |= name == expected;
        }
        check(found, "read expected local directory entry");
        syscall::close(fd);
    }
}

fn check_note_groups() {
    use cmd::syscall::RFNOTEG;
    const RECIPIENT_READY: usize = 0x9f52;
    const LEADER_WAIT: usize = 0x9f53;
    const RECIPIENT_WAIT: usize = 0x9f54;

    let sender = syscall::rfork(RFPROC | RFFDG | RFNOTEG);
    check(sender >= 0, "fork note group leader");
    if sender == 0 {
        syscall::alarm(10_000);
        syscall::rendezvous(LEADER_WAIT, 0);
        syscall::exits("note group leader returned from its wait");
    }
    let recipient = syscall::rfork(RFPROC | RFFDG | RFNOTEG);
    check(recipient >= 0, "fork note group recipient");
    if recipient == 0 {
        syscall::alarm(10_000);
        check(syscall::rendezvous(RECIPIENT_READY, 1) == 2, "announce the note recipient");
        syscall::rendezvous(RECIPIENT_WAIT, 0);
        syscall::exits("note group recipient returned from its wait");
    }
    syscall::alarm(15_000);
    check(syscall::rendezvous(RECIPIENT_READY, 2) == 1, "wait for the note recipient");
    let group_file = open_proc(sender, b"/notepg", syscall::OWRITE);
    check(group_file >= 0, "open group note channel");
    let noteid = open_proc(recipient, b"/noteid", syscall::OWRITE);
    let mut number = [0; 24];
    let group = cmd::itoa(sender, &mut number).as_bytes();
    check(noteid >= 0 && syscall::write(noteid, group.as_ptr(), group.len()) == group.len() as i64,
        "join another process note group");
    syscall::close(noteid);
    check(ctl(sender, b"stop") && ctl(sender, b"kill"), "stop and kill note group leader");
    let mut status = [0; 64];
    check(syscall::wait_status(sender as i32, &mut status) == 6 && &status[..6] == b"killed",
        "reap killed note group leader");
    let message = b"group-note";
    check(syscall::write(group_file, message.as_ptr(), message.len()) == message.len() as i64,
        "post group note after leader exits");
    syscall::close(group_file);
    let count = syscall::wait_status(recipient as i32, &mut status);
    if count > 0 && count as usize <= status.len() && &status[..count as usize] != message {
        cmd::outln(core::str::from_utf8(&status[..count as usize]).unwrap_or("invalid note status"));
    }
    check(count == message.len() as i64 && &status[..message.len()] == message,
        "note group member exits on group note");
    syscall::alarm(0);
}

fn check_retired_proc_files() {
    let pid = syscall::fork();
    check(pid >= 0, "fork for retained proc files");
    if pid == 0 {
        syscall::alarm(10_000);
        syscall::rendezvous(0x9f55, 0);
        syscall::exit(1);
    }
    let status = open_proc(pid, b"/status", syscall::OREAD);
    let descriptors = open_proc(pid, b"/fd", syscall::OREAD);
    let wait = open_proc(pid, b"/wait", syscall::OREAD);
    check(status >= 0 && descriptors >= 0 && wait >= 0, "open files for the live process");
    check(ctl(pid, b"kill"), "terminate process with open proc files");
    check(syscall::wait(pid as i32) == 1, "reap process with open proc files");
    for fd in [status, descriptors, wait] {
        let mut output = [0; 192];
        check(syscall::read(fd, output.as_mut_ptr(), output.len()) < 0, "reject read from retired process");
        syscall::close(fd);
    }
}

fn check_waitstop_note() {
    let pid = syscall::fork();
    check(pid >= 0, "fork for waitstop");
    if pid == 0 {
        check(syscall::notify(Some(note_handler)) == 0, "register waitstop note handler");
        syscall::alarm(30);
        check(syscall::sleep_ms(500) == EINTR, "resume note after debugger stop");
        syscall::exit(0);
    }
    check(ctl(pid, b"waitstop"), "waitstop intercepts a pending note");
    check(ctl(pid, b"start"), "resume process with pending note");
    check(syscall::wait(pid as i32) == 0, "wait for note after debugger stop");
}

fn exec_self(mode: &[u8]) -> ! {
    let path = b"/bin/aux/procsmoke\0";
    let argv = [path.as_ptr(), mode.as_ptr(), core::ptr::null()];
    syscall::exec(path.as_ptr(), argv.as_ptr());
    syscall::exits("exec procsmoke failed");
}

fn check_hang() {
    let current = syscall::getpid();
    check(ctl(current, b"hang"), "set hang on parent");
    let pid = syscall::fork();
    check(pid >= 0, "fork for hang");
    if pid == 0 {
        exec_self(b"hang-again\0");
    }
    check(ctl(current, b"nohang"), "clear parent hang bit");
    check(ctl(pid, b"waitstop"), "hang survives fork");
    check(ctl(pid, b"start"), "resume child after first exec");
    check(ctl(pid, b"waitstop"), "hang survives exec");
    check(ctl(pid, b"nohang") && ctl(pid, b"start"), "clear child hang bit");
    check(syscall::wait(pid as i32) == 0, "wait for child after clearing hang");
}

fn check_profile() {
    let pid = syscall::getpid();
    let fd = open_proc(pid, b"/profile", syscall::OREAD);
    let mut total = [0; 4];
    check(fd >= 0, "open process profile");
    check(syscall::read(fd, total.as_mut_ptr(), total.len()) < 0, "profile starts disabled");
    check(ctl(pid, b"profile"), "enable process profile");
    let until = syscall::time(1) + 80;
    while syscall::time(1) < until {
        for _ in 0..10_000 {
            core::hint::spin_loop();
        }
    }
    check(syscall::read(fd, total.as_mut_ptr(), 1) == 1
        && syscall::read(fd, total[1..].as_mut_ptr(), 3) == 3
        && u32::from_ne_bytes(total) > 0, "sample user instructions and read profile by byte offset");
    syscall::close(fd);
}

fn check_trace() {
    let trace = cmd::open_read("/proc/trace");
    check(trace >= 0 && cmd::open_read("/proc/trace") < 0, "one proc trace reader");
    let copy = syscall::dup(trace);
    check(copy >= 0 && syscall::close(trace) == 0, "duplicate trace descriptor");
    check(cmd::open_read("/proc/trace") < 0, "trace reader retained by duplicate");

    let pid = syscall::fork();
    check(pid >= 0, "fork trace child");
    if pid == 0 {
        check(ctl(syscall::getpid(), b"trace 1") && ctl(syscall::getpid(), b"event"), "enable trace and record user event");
        syscall::sleep_ms(20);
        syscall::exit(0);
    }
    check(syscall::wait(pid as i32) == 0, "wait for trace child");

    let mut records = [0; 160];
    check(syscall::read(copy, records.as_mut_ptr(), 15) == 0, "trace only returns full records");
    let count = syscall::read(copy, records.as_mut_ptr(), records.len());
    check(count == 80, "read five trace records");
    let mut previous = 0;
    for (record, event) in records[..count as usize].chunks_exact(16).zip([13, 5, 4, 3, 10]) {
        let timestamp = u64::from_ne_bytes(record[8..].try_into().unwrap());
        check(u32::from_ne_bytes(record[..4].try_into().unwrap()) == pid as u32, "trace process ID");
        check(u32::from_ne_bytes(record[4..8].try_into().unwrap()) == event, "trace event order");
        check(timestamp >= previous, "trace time is monotonic");
        let wall_time = syscall::time(0);
        if wall_time > 0 {
            check((timestamp / 1_000_000_000).abs_diff(wall_time as u64) < 5, "trace uses wall time");
        }
        previous = timestamp;
    }
    check(syscall::read(copy, records.as_mut_ptr(), records.len()) == 0, "trace records consumed once");
    syscall::close(copy);
    let reopened = cmd::open_read("/proc/trace");
    check(reopened >= 0, "reopen trace after last close");
    syscall::close(reopened);
}

fn check_process_memory() {
    static VALUE: AtomicUsize = AtomicUsize::new(0x12345678);
    let address = &VALUE as *const AtomicUsize as i64;
    let mut ends = [-1; 2];
    check(syscall::pipe(&mut ends) == 0, "pipe for process memory child");
    let [reader, writer] = ends;
    let pid = syscall::rfork(RFPROC | RFFDG);
    check(pid >= 0, "fork process memory child");
    if pid == 0 {
        syscall::close(writer);
        let mut ready = 0;
        check(syscall::read(reader, &mut ready, 1) == 1, "wait for debugger write");
        syscall::close(reader);
        check(VALUE.load(Ordering::Relaxed) == 0x87654321, "child sees debugger write");
        syscall::exit(0);
    }
    syscall::close(reader);
    let fd = open_proc(pid, b"/mem", syscall::ORDWR);
    let mut value = 0usize.to_ne_bytes();
    check(fd >= 0, "open child memory");
    check(syscall::seek(fd, address, 0) == address, "seek to child virtual address");
    check(syscall::read(fd, value.as_mut_ptr(), value.len()) == value.len() as i64, "read child memory by virtual address");
    check(usize::from_ne_bytes(value) == 0x12345678, "read expected value from child memory");
    let updated = 0x87654321usize.to_ne_bytes();
    check(syscall::seek(fd, address, 0) == address && syscall::write(fd, updated.as_ptr(), updated.len()) < 0,
        "reject memory write to runnable child");
    check(ctl(pid, b"stop") && syscall::write(fd, updated.as_ptr(), updated.len()) == updated.len() as i64,
        "write stopped child memory");
    syscall::close(fd);
    check(syscall::write(writer, b"x".as_ptr(), 1) == 1, "release process memory child");
    syscall::close(writer);
    check(ctl(pid, b"start") && syscall::wait(pid as i32) == 0, "resume and reap memory child");
    check(VALUE.load(Ordering::Relaxed) == 0x12345678, "child and parent memory are separate");
}

fn check_scheduling_controls() {
    let current = syscall::getpid();
    check(ctl(current, b"fixedpri 21") && ctl(current, b"wired 0") && ctl(current, b"noswap"),
        "configure fixed priority and CPU affinity");
    check(!ctl(current, b"pri invalid") && !ctl(current, b"fixedpri"), "reject malformed priority");
    let mut pipe = [-1; 2];
    check(syscall::pipe(&mut pipe) == 0, "pipe for scheduling order");
    let mut children = [0; 2];
    for (index, slot) in children.iter_mut().enumerate() {
        let pid = syscall::fork();
        check(pid >= 0, "fork for scheduling order");
        if pid == 0 {
            syscall::write_all(pipe[1] as i64, &[b'a' + index as u8]);
            syscall::exit(0);
        }
        *slot = pid;
        let command: &[u8] = if index == 0 { b"fixedpri 5" } else { b"fixedpri 18" };
        check(ctl(pid, command), "set child dispatch priority");
    }
    syscall::close(pipe[1] as i64);
    let mut order = [0; 2];
    for byte in &mut order {
        check(syscall::read(pipe[0] as i64, byte, 1) == 1, "read scheduled child");
    }
    check(order == *b"ba", "dispatch higher priority child first");
    syscall::close(pipe[0] as i64);
    for pid in children {
        check(syscall::wait(pid as i32) == 0, "reap scheduled child");
    }
    check(ctl(current, b"pri 10"), "restore dynamic priority");
    let args = open_proc(current, b"/args", syscall::OREAD);
    let mut output = [0; 128];
    let count = syscall::read(args, output.as_mut_ptr(), output.len());
    check(count > 0 && output[..count as usize].starts_with(b"'/bin/aux/procsmoke'"), "read quoted exec arguments");
    syscall::close(args);
}

extern "C" fn deadline_note(_registers: *mut u8, message: *const u8) {
    if unsafe { core::slice::from_raw_parts(message, 16) } != b"deadline missed\0" {
        syscall::noted(1);
        return;
    }
    DEADLINE_NOTES.fetch_add(1, Ordering::Relaxed);
    syscall::noted(0);
}

fn check_edf_notes_and_extra() {
    let pid = syscall::getpid();
    check(syscall::notify(Some(deadline_note)) == 0, "register EDF deadline note handler");
    check(ctl(pid, b"period 800ms") && ctl(pid, b"deadline 200ms") && ctl(pid, b"cost 20ms")
        && ctl(pid, b"sporadic") && ctl(pid, b"extra") && ctl(pid, b"deadlinenotes"),
        "configure sporadic EDF with extra time and deadline notes");
    let before = syscall::time(1);
    check(ctl(pid, b"admit"), "admit EDF extra-time reservation");
    let mut elapsed = 0;
    while elapsed < 60 {
        core::hint::spin_loop();
        elapsed = syscall::time(1) - before;
    }
    check(elapsed < 800 && DEADLINE_NOTES.load(Ordering::Relaxed) == 0,
        "extra runs after budget exhaustion without a missed-deadline note");
    check(ctl(pid, b"expel"), "expel EDF extra-time reservation");
    check(ctl(pid, b"cost 100ms") && ctl(pid, b"admit"), "admit EDF deadline-note reservation");
    check(syscall::sleep_ms(300) == 0 && DEADLINE_NOTES.load(Ordering::Relaxed) == 1,
        "deliver one deadline note on wake after an unfinished job");
    check(syscall::sleep_ms(60) == 0 && DEADLINE_NOTES.load(Ordering::Relaxed) == 1,
        "do not send duplicate deadline notes for the same release");
    check(ctl(pid, b"expel") && syscall::notify(None) == 0, "clear EDF note-test state");
}

fn check_edf() {
    let pid = syscall::getpid();
    check(!ctl(pid, b"admit") && !ctl(pid, b"period 1ms"), "reject missing or sub-tick EDF parameters");
    check(ctl(pid, b"period 0.2s") && ctl(pid, b"deadline 100ms") && ctl(pid, b"cost 20ms")
        && ctl(pid, b"sporadic") && ctl(pid, b"deadlinenotes"), "configure EDF reservation");
    let before = syscall::time(1);
    check(ctl(pid, b"admit"), "admit EDF reservation");
    check(syscall::sleep_ms(0) == 0 && syscall::time(1) - before >= 200, "yield until the next EDF release");
    let child = syscall::fork();
    check(child >= 0, "fork EDF admission competitor");
    if child == 0 {
        syscall::sleep_ms(10_000);
        syscall::exit(0);
    }
    check(ctl(child, b"stop"), "stop EDF admission competitor");
    check(ctl(child, b"period 200ms") && ctl(child, b"deadline 100ms") && ctl(child, b"cost 90ms")
        && ctl(child, b"extra") && !ctl(child, b"admit"), "reject oversubscribed EDF reservations");
    check(ctl(pid, b"expel") && ctl(child, b"admit"), "release EDF admission capacity");
    check(ctl(child, b"kill") && syscall::wait(child as i32) != 0, "reap EDF admission competitor");
    let before = syscall::time(1);
    check(ctl(pid, b"admit"), "readmit EDF process for budget test");
    let mut elapsed = 0;
    while elapsed < 60 {
        core::hint::spin_loop();
        elapsed = syscall::time(1) - before;
    }
    check(elapsed >= 200, "exhausted EDF budget cannot run before the next release");
    check(ctl(pid, b"expel"), "leave EDF scheduler after budget test");

    let mut pipe = [-1; 2];
    check(syscall::pipe(&mut pipe) == 0, "pipe for EDF dispatch order");
    check(ctl(pid, b"wired 0"), "keep EDF dispatch competitors on the same CPU");
    check(ctl(pid, b"period 500ms") && ctl(pid, b"deadline 250ms") && ctl(pid, b"cost 180ms")
        && ctl(pid, b"admit"), "reserve earlier deadline for EDF test coordinator");
    let mut children = [0; 2];
    for (index, slot) in children.iter_mut().enumerate() {
        let child = syscall::fork();
        check(child >= 0, "fork EDF dispatch competitor");
        if child == 0 {
            syscall::write_all(pipe[1] as i64, &[b'a' + index as u8]);
            syscall::exit(0);
        }
        *slot = child;
        let deadline: &[u8] = if index == 0 { b"deadline 450ms" } else { b"deadline 350ms" };
        check(ctl(child, b"stop") && ctl(child, b"period 500ms") && ctl(child, deadline)
            && ctl(child, b"cost 20ms") && ctl(child, b"admit"), "admit EDF dispatch competitor");
    }
    check(ctl(children[0], b"start") && ctl(children[1], b"start"), "release both EDF competitors");
    check(ctl(pid, b"expel"), "release EDF test coordinator reservation");
    syscall::close(pipe[1] as i64);
    let mut order = [0; 2];
    for byte in &mut order {
        check(syscall::read(pipe[0] as i64, byte, 1) == 1, "read EDF dispatch order");
    }
    syscall::close(pipe[0] as i64);
    check(order == *b"ba", "dispatch earliest deadline first");
    for child in children {
        check(syscall::wait(child as i32) == 0, "reap EDF dispatch competitor");
    }
}

fn check_private_exec() {
    let current = syscall::getpid();
    check(ctl(current, b"private"), "make process private");
    let pid = syscall::fork();
    check(pid >= 0, "fork private process");
    if pid == 0 {
        check(!ctl(syscall::getpid(), b"nohang"), "private survives fork");
        exec_self(b"private-exec\0");
    }
    check(syscall::wait(pid as i32) == 0, "private clears on exec");
}

fn check_detached_children() {
    for _ in 0..270 {
        let pid = syscall::rfork(RFPROC | RFFDG | RFNOWAIT);
        check(pid >= 0, "reclaim detached child");
        if pid == 0 {
            syscall::exit(0);
        }
        syscall::yield_cpu();
        check(syscall::wait(pid as i32) < 0, "detached child has no wait record");
    }
}

fn check_srv_close_on_exit() {
    const ORCLOSE: u32 = 0x40;
    let path = b"/srv/procsmoke-orclose\0";
    let pid = syscall::fork();
    check(pid >= 0, "fork for service cleanup");
    if pid == 0 {
        let fd = syscall::create3(path.as_ptr(), syscall::OWRITE | ORCLOSE, 0o600);
        check(fd >= 0, "create remove-on-close service");
        let null = cmd::open_read("/dev/null");
        let mut number = [0; 24];
        let text = cmd::itoa(null, &mut number).as_bytes();
        check(null >= 0 && syscall::write(fd, text.as_ptr(), text.len()) == text.len() as i64,
            "publish remove-on-close service");
        syscall::exit(0);
    }
    check(syscall::wait(pid as i32) == 0, "wait for service owner");
    check(syscall::open(path.as_ptr(), syscall::OREAD) < 0, "unpublish service at last close on exit");
    let fd = syscall::create3(path.as_ptr(), syscall::OWRITE | ORCLOSE, 0o600);
    check(fd >= 0 && syscall::close(fd) == 0, "reuse removed service name");
}

fn check_open_without_free_fd() -> ! {
    const OTRUNC: u32 = 0x10;
    const ORCLOSE: u32 = 0x40;
    for (existing, new) in [
        (b"/tmp/fd-test-existing\0".as_slice(), b"/tmp/fd-test-new\0".as_slice()),
        (b"/tmp/mnt9p/fd-test-existing\0".as_slice(), b"/tmp/mnt9p/fd-test-new\0".as_slice()),
    ] {
        let fd = syscall::create3(existing.as_ptr(), syscall::OWRITE, 0o600);
        check(fd >= 0, "create descriptor test fixture");
        check(syscall::write(fd, b"x".as_ptr(), 1) == 1 && syscall::close(fd) == 0,
            "seed descriptor test fixture");
        let mut fillers = [-1; 100];
        for slot in &mut fillers {
            *slot = syscall::dup(1);
            if *slot < 0 { break; }
        }
        check(fillers[0] >= 0 && fillers.contains(&-1), "fill the descriptor table");
        check(syscall::create3(new.as_ptr(), syscall::OWRITE, 0o600) < 0,
            "reject create when the descriptor table is full");
        check(syscall::open(existing.as_ptr(), syscall::OWRITE | OTRUNC) < 0,
            "reject truncate when the descriptor table is full");
        check(syscall::open(existing.as_ptr(), syscall::OREAD | ORCLOSE) < 0,
            "reject remove-on-close when the descriptor table is full");
        check(syscall::close(fillers[0]) == 0, "release one descriptor");
        check(syscall::open(new.as_ptr(), syscall::OREAD) < 0, "failed create has no side effect");
        let mut value = [0];
        let fd = syscall::open(existing.as_ptr(), syscall::OREAD);
        check(fd == fillers[0] && syscall::read(fd, value.as_mut_ptr(), 1) == 1 && value == *b"x",
            "failed truncate and remove-on-close preserve the file");
        syscall::close(fd);
        let fd = syscall::create3(new.as_ptr(), syscall::OWRITE, 0o600);
        check(fd == fillers[0] && syscall::close(fd) == 0, "retry create using the released descriptor");
        for fd in fillers[1..].iter().copied().filter(|fd| *fd >= 0) {
            syscall::close(fd);
        }
        check(syscall::remove(existing.as_ptr()) == 0 && syscall::remove(new.as_ptr()) == 0,
            "remove descriptor test fixtures");
    }
    cmd::outln("full-fd-open-ok");
    syscall::exit(0);
}

fn check_mount_cache() -> ! {
    let path = b"/tmp/mnt9p/cache-test\0";
    let fd = syscall::open(path.as_ptr(), syscall::OREAD);
    let mut byte = [0];
    check(fd >= 0 && syscall::read(fd, byte.as_mut_ptr(), 1) == 1 && byte == *b"a", "read original cached file");
    check(syscall::close(fd) == 0, "close cached file");
    let fd = syscall::open(path.as_ptr(), syscall::OREAD);
    check(fd >= 0 && syscall::read(fd, byte.as_mut_ptr(), 1) == 1 && byte == *b"a", "reuse cache across opens");
    let writer = syscall::open(path.as_ptr(), syscall::OWRITE);
    check(writer >= 0 && syscall::write(writer, b"b".as_ptr(), 1) == 1, "write through cached mount");
    check(syscall::close(writer) == 0 && syscall::seek(fd, 0, 0) == 0, "rewind cached reader");
    check(syscall::read(fd, byte.as_mut_ptr(), 1) == 1 && byte == *b"b", "discard cached bytes after writing");
    check(syscall::close(fd) == 0, "close reader after cache invalidation");
    syscall::write_all(1, b"mount-cache-ok\n");
    syscall::exit(0);
}

fn check_mount_errors() -> ! {
    let paths: [&[u8]; 2] = [b"/tmp/mnt9p/error-one\0", b"/tmp/mnt9p/error-two\0"];
    let errors: [&[u8]; 2] = [b"first remote read error\0", b"second remote read error\0"];
    let mut children = [-1; 2];
    for (index, path) in paths.into_iter().enumerate() {
        let child = syscall::fork();
        check(child >= 0, "fork remote error reader");
        if child == 0 {
            let fd = syscall::open(path.as_ptr(), syscall::OREAD);
            let mut byte = [0];
            let mut error = [0; 128];
            check(fd >= 0 && syscall::read(fd, byte.as_mut_ptr(), 1) < 0, "receive server read error");
            check(syscall::errstr(&mut error) == 0 && error.starts_with(errors[index]), "retain this request's remote error");
            syscall::close(fd);
            syscall::exit(0);
        }
        children[index] = child;
    }
    for child in children {
        check(syscall::wait(child as i32) == 0, "reap remote error reader");
    }
    syscall::write_all(1, b"mount-errors-ok\n");
    syscall::exit(0);
}

fn check_mount_io() {
    let mut output = [0; 512];
    let file = cmd::open_read("/tmp/mnt9p/remote");
    check(file >= 0, "open remote file for fstat");
    check(syscall::fstat(file, &mut output[..1]) < 0, "fstat requires a size field");
    check(syscall::fstat(file, &mut output[..2]) == 2, "fstat short buffer returns the record size");
    let size = u16::from_le_bytes(output[..2].try_into().unwrap()) as usize + 2;
    check(syscall::fstat(file, &mut output[..size]) == size as i64, "fstat returns entire record");
    check(cmd::stat_name(&output[..size]) == Some(b"remote"), "fstat preserves server file name");
    check(output[2..4] == [b'M', 0] && output[33..41] == 9u64.to_le_bytes(), "fstat device and length");
    check(output[49..size] == *b"\x05\0alice\x05\0staff\x06\0editor", "fstat preserves remote owner fields");
    syscall::close(file);
    let count = syscall::stat(b"/tmp/mnt9p\0".as_ptr(), output.as_mut_ptr(), output.len());
    check(count > 0 && cmd::stat_name(&output[..count as usize]) == Some(b"mnt9p"), "stat uses mountpoint name");

    let payload = [b'x'; 260];
    let path = b"/tmp/mnt9p/chunked\0";
    let writer = syscall::create3(path.as_ptr(), syscall::OWRITE, 0o600);
    check(writer >= 0 && syscall::write(writer, payload.as_ptr(), payload.len()) == payload.len() as i64,
        "write across 9P iounits in one call");
    syscall::close(writer);
    let reader = syscall::open(path.as_ptr(), syscall::OREAD);
    let mut output = [0; 300];
    check(reader >= 0 && syscall::read(reader, output.as_mut_ptr(), output.len()) == payload.len() as i64,
        "read across 9P iounits to a short reply");
    check(output[..payload.len()] == payload, "9P chunks preserve offsets and content");
    syscall::close(reader);

    let reader = cmd::open_read("/tmp/mnt9p/flush");
    check(reader >= 0, "open file for canceled 9P read");
    check(syscall::notify(Some(note_handler)) == 0, "register 9P alarm handler");
    syscall::alarm(100);
    check(syscall::read(reader, output.as_mut_ptr(), output.len()) == EINTR, "canceled 9P read returns EINTR");
    let expected = b"after-flush\n";
    check(syscall::read(reader, output.as_mut_ptr(), output.len()) == expected.len() as i64
        && &output[..expected.len()] == expected, "9P session and offset survive cancellation");
    syscall::close(reader);

    let reader = cmd::open_read("/tmp/mnt9p/flush-race");
    check(reader >= 0, "open file for 9P flush race");
    syscall::alarm(100);
    let expected = b"completed\n";
    check(syscall::read(reader, output.as_mut_ptr(), output.len()) == expected.len() as i64
        && &output[..expected.len()] == expected, "preserve partially received reply that completes before Rflush");
    check(syscall::read(reader, output.as_mut_ptr(), output.len()) == 0, "9P flush race advances file offset");
    syscall::close(reader);

    let reader = cmd::open_read("/tmp/mnt9p/listing");
    check(reader >= 0, "open remote directory for interrupted read");
    check(syscall::read(reader, output.as_mut_ptr(), 2) < 0, "directory read cannot split a record");
    let count = syscall::read(reader, output.as_mut_ptr(), output.len());
    check(count > 0 && cmd::stat_name(&output[..count as usize]) == Some(b"first"),
        "directory read reports completed entries without waiting for another batch");
    check(output[2..4] == [b'M', 0] && output[48..count as usize] == *b"\x05\0alice\x05\0staff\x06\0editor",
        "directory record preserves remote owner fields");
    syscall::alarm(200);
    check(syscall::read(reader, output.as_mut_ptr(), output.len()) == EINTR, "cancel outstanding directory read");
    let count = syscall::read(reader, output.as_mut_ptr(), output.len());
    check(count > 0 && cmd::stat_name(&output[..count as usize]) == Some(b"second"),
        "continue directory read without repeating entries");
    check(syscall::read(reader, output.as_mut_ptr(), output.len()) == 0, "read remote directory to EOF");
    check(syscall::seek(reader, 1, 0) < 0 && syscall::seek(reader, 0, 0) == 0, "directory seek only supports rewind");
    let count = syscall::read(reader, output.as_mut_ptr(), 70);
    check(count > 0 && cmd::stat_name(&output[..count as usize]) == Some(b"first"), "rewind binary directory");
    syscall::close(reader);

    check(syscall::notify(None) == 0, "unregister 9P alarm handler");
    syscall::write_all(1, b"mount-io-ok\n");
    syscall::exit(0);
}

fn check_mount_mutations() -> ! {
    let source = c"/tmp/mnt9p/clone-cancel".as_ptr().cast();
    let target = c"/tmp/clone-cancel".as_ptr().cast();
    check(syscall::bind(source, target, 0) == 0, "bind a shared remote fid");
    check(syscall::notify(Some(note_handler)) == 0, "register fid operation alarm handler");
    syscall::alarm(200);
    check(syscall::open(target, syscall::OREAD) == EINTR, "interrupt zero-name Twalk");
    let reader = syscall::open(target, syscall::OREAD);
    let mut byte = 0;
    check(reader >= 0 && syscall::read(reader, &mut byte, 1) == 1 && byte == b'c',
        "reopen the shared fid after an interrupted clone");
    syscall::close(reader);
    check(syscall::unmount(core::ptr::null(), target) == 0, "unmount shared remote fid");

    let created = c"/tmp/mnt9p/create-cancel".as_ptr().cast();
    syscall::alarm(200);
    check(syscall::create3(created, syscall::OWRITE, 0o600) == EINTR, "interrupt Tcreate");
    let writer = syscall::create3(created, syscall::OWRITE, 0o600);
    check(writer >= 0, "create file after an interrupted Tcreate");
    syscall::close(writer);
    check(syscall::remove(created) == 0, "remove newly created file");

    let removed = c"/tmp/mnt9p/remove-cancel".as_ptr().cast();
    syscall::alarm(200);
    check(syscall::remove(removed) == EINTR, "interrupt Tremove");
    check(syscall::remove(removed) == 0, "remove file after an interrupted Tremove");

    let transport = syscall::open(c"/srv/smokefactotum".as_ptr().cast(), syscall::ORDWR);
    check(transport >= 0, "open service for mount over a remote directory");
    let target = c"/tmp/mnt9p/mount-target".as_ptr().cast();
    syscall::alarm(200);
    check(syscall::mount(transport, -1, target, 0, core::ptr::null()) == EINTR,
        "interrupt mount target Twalk");
    check(syscall::mount(transport, -1, target, 0, core::ptr::null()) == 0,
        "mount after interrupting target Twalk");
    syscall::close(transport);
    let rpc = cmd::open_read("/tmp/mnt9p/mount-target/rpc");
    check(rpc >= 0, "walk into the nested 9P mount");
    syscall::close(rpc);
    check(syscall::unmount(core::ptr::null(), target) == 0, "unmount the nested 9P mount");
    check(syscall::notify(None) == 0, "unregister fid operation alarm handler");

    let ready = cmd::open_read("/tmp/mnt9p/remove-kill-ready");
    check(ready >= 0, "open Tremove cancellation barrier");
    let child = syscall::fork();
    check(child >= 0, "fork Tremove cancellation victim");
    if child == 0 {
        syscall::remove(c"/tmp/mnt9p/remove-kill".as_ptr().cast());
        check(false, "killed 9P remover must not return to user mode");
        syscall::exit(1);
    }
    check(syscall::read(ready, &mut byte, 1) == 1 && byte == b'r', "wait for the victim's Tremove");
    check(ctl(child, b"kill") && syscall::wait(child as i32) != 0, "kill the blocked 9P remover");
    syscall::close(ready);
    syscall::write_all(1, b"mount-mutations-ok\n");
    syscall::exit(0);
}

fn check_mount_parallel(disconnect: bool) -> ! {
    let paths = if disconnect {
        ["/tmp/drop9p/drop-one", "/tmp/drop9p/drop-two"]
    } else {
        ["/tmp/mnt9p/parallel-one", "/tmp/mnt9p/parallel-two"]
    };
    let run_pair = |paths: [&str; 2], cancel: bool, directory: bool| {
        let files = paths.map(cmd::open_read);
        check(files.iter().all(|fd| *fd >= 0), "open both multiplex test files");
        let mut children = [0; 2];
        for (index, child) in children.iter_mut().enumerate() {
            *child = syscall::fork();
            check(*child >= 0, "fork multiplex reader");
            if *child == 0 {
                if cancel && index == 0 {
                    check(syscall::notify(Some(note_handler)) == 0, "register multiplex alarm handler");
                    syscall::alarm(600);
                }
                let mut bytes = [0; 128];
                let count = syscall::read(files[index], bytes.as_mut_ptr(), bytes.len());
                if disconnect {
                    check(count == IO_ERROR,
                        "disconnected 9P wakes an outstanding reader with an I/O error");
                } else if cancel && index == 0 {
                    check(count == EINTR, "only the interrupted 9P request returns EINTR");
                } else if directory {
                    check(count > 0 && cmd::stat_name(&bytes[..count as usize]) == Some(&[b'1' + index as u8]),
                        "route 9P directory reply to its requesting process");
                } else {
                    check(count == 1 && bytes[0] == b'1' + index as u8, "route 9P reply to its requesting process");
                }
                syscall::exit(0);
            }
        }
        for child in children {
            check(syscall::wait(child as i32) == 0, "reap successful multiplex reader");
        }
        for fd in files {
            syscall::close(fd);
        }
    };
    run_pair(paths, false, false);
    if !disconnect {
        run_pair(["/tmp/mnt9p/dir-one", "/tmp/mnt9p/dir-two"], false, true);
        run_pair(["/tmp/mnt9p/cancel-one", "/tmp/mnt9p/cancel-two"], true, false);
        check_mount_shared_offset();
        check_mount_parallel_writes();
        check_mount_metadata();
        check_mount_path_metadata();
        check_mount_list();
        check_mount_clunk();
        check_mount_open();
        check_mount_killed_request();
    }
    syscall::write_all(1, if disconnect { b"mount-disconnect-ok\n" } else { b"mount-parallel-ok\n" });
    syscall::exit(0)
}

fn check_mount_metadata() {
    let [reader, writer, canceled] = ["/tmp/mnt9p/metadata-one", "/tmp/mnt9p/metadata-two", "/tmp/mnt9p/stat-cancel"]
        .map(cmd::open_read);
    check(reader >= 0 && writer >= 0 && canceled >= 0, "open metadata test files");
    let child = syscall::fork();
    check(child >= 0, "fork 9P metadata reader");
    if child == 0 {
        let mut output = [0; 128];
        let count = syscall::fstat(reader, &mut output);
        check(count > 0 && cmd::stat_name(&output[..count as usize]) == Some(b"metadata-one"),
            "route the delayed fstat response to its requesting process");
        syscall::exit(0);
    }
    let mut changes = [0xff; 49];
    changes[..2].copy_from_slice(&47u16.to_le_bytes());
    changes[21..25].copy_from_slice(&0o640u32.to_le_bytes());
    changes[41..].fill(0);
    check(syscall::fwstat(writer, &changes) == changes.len() as i64,
        "receive fwstat while another process has an fstat pending");
    check(syscall::wait(child as i32) == 0, "reap 9P metadata reader");

    let mut output = [0; 128];
    let count = syscall::fstat(writer, &mut output);
    check(count > 25 && u32::from_le_bytes(output[21..25].try_into().unwrap()) == 0o640,
        "read back the updated mode through fstat");
    check(syscall::notify(Some(note_handler)) == 0, "register metadata alarm handler");
    output.fill(0xa5);
    syscall::alarm(200);
    check(syscall::fstat(canceled, &mut output) == EINTR && output == [0xa5; 128],
        "cancel a delayed fstat without touching its output buffer");
    let count = syscall::fstat(canceled, &mut output);
    check(count > 0 && cmd::stat_name(&output[..count as usize]) == Some(b"stat-cancel"),
        "retry fstat on the same descriptor after cancellation");
    check(syscall::notify(None) == 0, "unregister metadata alarm handler");
    for fd in [reader, writer, canceled] {
        syscall::close(fd);
    }
}

fn check_mount_path_metadata() {
    let reader = b"/tmp/mnt9p/path-one\0";
    let writer = b"/tmp/mnt9p/path-two\0";
    let canceled = b"/tmp/mnt9p/path-cancel\0";
    let child = syscall::fork();
    check(child >= 0, "fork 9P path metadata reader");
    let mut output = [0; 128];
    if child == 0 {
        let count = syscall::stat(reader.as_ptr(), output.as_mut_ptr(), output.len());
        check(count > 0 && cmd::stat_name(&output[..count as usize]) == Some(b"path-one"),
            "route delayed path stat to its requesting process");
        syscall::exit(0);
    }
    let mut changes = [0xff; 49];
    changes[..2].copy_from_slice(&47u16.to_le_bytes());
    changes[21..25].copy_from_slice(&0o620u32.to_le_bytes());
    changes[41..].fill(0);
    check(syscall::wstat(writer.as_ptr(), &changes) == changes.len() as i64,
        "complete path wstat while another process has a path stat pending");
    check(syscall::wait(child as i32) == 0, "reap 9P path metadata reader");
    let count = syscall::stat(writer.as_ptr(), output.as_mut_ptr(), output.len());
    check(count > 25 && u32::from_le_bytes(output[21..25].try_into().unwrap()) == 0o620,
        "read back the updated mode through path stat");
    check(syscall::notify(Some(note_handler)) == 0, "register path metadata alarm handler");
    output.fill(0xa5);
    syscall::alarm(200);
    check(syscall::stat(canceled.as_ptr(), output.as_mut_ptr(), output.len()) == EINTR && output == [0xa5; 128],
        "cancel a delayed path stat without touching its output buffer");
    let count = syscall::stat(canceled.as_ptr(), output.as_mut_ptr(), output.len());
    check(count > 0 && cmd::stat_name(&output[..count as usize]) == Some(b"path-cancel"),
        "retry path stat after cancellation");
    check(syscall::notify(None) == 0, "unregister path metadata alarm handler");
}

fn check_mount_clunk() {
    for kill_closer in [false, true] {
        let [ready, reader] = ["/tmp/mnt9p/clunk-ready", "/tmp/mnt9p/clunk-read"].map(cmd::open_read);
        check(ready >= 0 && reader >= 0, "open clunk barrier files");
        let child = syscall::fork();
        check(child >= 0, "fork 9P closer");
        let mut byte = 0;
        if child == 0 {
            let closing = cmd::open_read("/tmp/mnt9p/clunk-hold");
            check(closing >= 0, "open fid only in its closing process");
            let duplicate = syscall::dup2(closing, 80);
            check(duplicate == 80 && syscall::close(closing) == 0, "close one of two descriptors");
            check(syscall::read(duplicate, &mut byte, 1) == 0, "duplicate still owns the fid");
            check(syscall::close(duplicate) == 0 && !kill_closer, "last close returns after Rclunk");
            syscall::exit(0);
        }
        check(syscall::read(ready, &mut byte, 1) == 1 && byte == b'c', "observe outstanding Tclunk");
        let status = open_proc(child, b"/status", syscall::OREAD);
        let mut record = [0; 176];
        check(status >= 0 && syscall::read(status, record.as_mut_ptr(), record.len()) == 176
            && &record[56..60] == b"Wait", "last close must still be waiting for Rclunk");
        syscall::close(status);
        if kill_closer {
            check(ctl(child, b"kill") && syscall::wait(child as i32) != 0, "kill the blocked 9P closer");
        }
        check(syscall::read(reader, &mut byte, 1) == 1 && byte == b'r',
            "read with a clunk still outstanding on the same connection");
        if !kill_closer {
            check(syscall::wait(child as i32) == 0, "reap 9P closer after Rclunk");
        }
        syscall::close(ready);
        syscall::close(reader);
    }
}

fn check_mount_list() {
    let child = syscall::fork();
    check(child >= 0, "fork 9P LIST reader");
    let mut names = [0xa5; 128];
    if child == 0 {
        let count = syscall::list(b"/tmp/mnt9p/list-one\0".as_ptr(), names.as_mut_ptr(), names.len());
        check(count == 11 && &names[..11] == b"one\nsecond\n", "read separate LIST batches in order");
        syscall::exit(0);
    }
    let count = syscall::list(b"/tmp/mnt9p/list-two\0".as_ptr(), names.as_mut_ptr(), names.len());
    check(count == 11 && &names[..11] == b"two\nsecond\n", "receive LIST while another LIST is pending");
    check(syscall::wait(child as i32) == 0, "reap 9P LIST reader");
    let delayed = b"/tmp/mnt9p/list-cancel\0";
    check(syscall::notify(Some(note_handler)) == 0, "register LIST alarm handler");
    names.fill(0xa5);
    syscall::alarm(200);
    let count = syscall::list(delayed.as_ptr(), names.as_mut_ptr(), names.len());
    check(count == 6 && &names[..6] == b"first\n" && names[6..] == [0xa5; 122],
        "interrupt LIST after one batch without overwriting the rest of the buffer");
    let count = syscall::list(delayed.as_ptr(), names.as_mut_ptr(), names.len());
    check(count == 13 && &names[..13] == b"first\nsecond\n", "reopen LIST after interruption");
    check(syscall::notify(None) == 0, "unregister LIST alarm handler");
}

fn check_mount_open() {
    let child = syscall::fork();
    check(child >= 0, "fork second 9P opener");
    let (path, expected) = if child == 0 { ("/tmp/mnt9p/open-one", b'1') } else { ("/tmp/mnt9p/open-two", b'2') };
    let fd = cmd::open_read(path);
    let mut byte = 0;
    check(fd >= 0 && syscall::read(fd, &mut byte, 1) == 1 && byte == expected,
        "route reordered Ropen to the right process and descriptor");
    syscall::close(fd);
    if child == 0 {
        syscall::exit(0);
    }
    check(syscall::wait(child as i32) == 0, "reap second 9P opener");

    let canceled = b"/tmp/mnt9p/open-cancel\0";
    check(syscall::notify(Some(note_handler)) == 0, "register open alarm handler");
    syscall::alarm(200);
    check(syscall::open(canceled.as_ptr(), syscall::OREAD) == EINTR, "interrupt outstanding Topen");
    let fd = syscall::open(canceled.as_ptr(), syscall::OREAD);
    check(fd >= 0 && syscall::read(fd, &mut byte, 1) == 1 && byte == b'o', "reopen after canceled Topen");
    syscall::close(fd);
    let walk = b"/tmp/mnt9p/walk-cancel\0";
    syscall::alarm(200);
    check(syscall::open(walk.as_ptr(), syscall::OREAD) == EINTR, "interrupt outstanding Twalk");
    let fd = syscall::open(walk.as_ptr(), syscall::OREAD);
    check(fd >= 0 && syscall::read(fd, &mut byte, 1) == 1 && byte == b'w', "open after canceled Twalk");
    syscall::close(fd);
    check(syscall::notify(None) == 0, "unregister open alarm handler");

    let [ready, done] = ["/tmp/mnt9p/open-kill-ready", "/tmp/mnt9p/open-kill-done"].map(cmd::open_read);
    check(ready >= 0 && done >= 0, "open Topen cancellation barriers");
    let child = syscall::fork();
    check(child >= 0, "fork Topen cancellation victim");
    if child == 0 {
        cmd::open_read("/tmp/mnt9p/open-kill");
        check(false, "killed 9P opener must not return to user mode");
        syscall::exit(1);
    }
    check(syscall::read(ready, &mut byte, 1) == 1 && byte == b'r', "wait for the victim's Topen");
    check(ctl(child, b"kill") && syscall::wait(child as i32) != 0, "kill the blocked 9P opener");
    check(syscall::read(done, &mut byte, 1) == 1 && byte == b'd', "keep the mount usable before Rflush");
    syscall::close(ready);
    syscall::close(done);
}

fn check_mount_killed_request() {
    let [victim, ready, done] = ["/tmp/mnt9p/killed", "/tmp/mnt9p/kill-ready", "/tmp/mnt9p/kill-done"]
        .map(cmd::open_read);
    check(victim >= 0 && ready >= 0 && done >= 0, "open 9P cancellation barrier files");
    let child = syscall::fork();
    check(child >= 0, "fork 9P cancellation victim");
    let mut byte = 0;
    if child == 0 {
        syscall::read(victim, &mut byte, 1);
        check(false, "killed 9P reader must not return to user mode");
        syscall::exit(1);
    }
    check(syscall::read(ready, &mut byte, 1) == 1 && byte == b'r', "wait for the victim's 9P request");
    check(ctl(child, b"kill") && syscall::wait(child as i32) != 0, "kill and reap blocked 9P reader");
    check(syscall::read(done, &mut byte, 1) == 1 && byte == b'd', "keep the mount usable after a blocked process dies");
    for fd in [victim, ready, done] {
        syscall::close(fd);
    }
}

fn check_mount_shared_offset() {
    let fd = cmd::open_read("/tmp/mnt9p/shared-offset");
    check(fd >= 0, "open shared 9P description");
    let duplicate = syscall::dup2(fd, 80);
    check(duplicate == 80, "duplicate shared 9P description");
    let mut children = [0; 2];
    for (child, reader) in children.iter_mut().zip([fd, duplicate]) {
        *child = syscall::fork();
        check(*child >= 0, "fork shared 9P reader");
        if *child == 0 {
            let mut byte = 0;
            check(syscall::read(reader, &mut byte, 1) == 1 && matches!(byte, b'1' | b'2'),
                "read one byte from the shared offset");
            syscall::exit(0);
        }
    }
    for child in children {
        check(syscall::wait(child as i32) == 0, "reap shared 9P reader");
    }
    let mut byte = 0;
    check(syscall::read(fd, &mut byte, 1) == 0, "shared 9P description reaches EOF");
    syscall::close(duplicate);
    syscall::close(fd);
}

fn check_mount_parallel_writes() {
    let paths = ["/tmp/mnt9p/write-one", "/tmp/mnt9p/write-two"];
    let files = paths.map(cmd::create_write);
    let messages: [&[u8]; 2] = [b"1", b"22"];
    check(files.iter().all(|fd| *fd >= 0), "create both multiplex write files");
    let mut children = [0; 2];
    for (index, child) in children.iter_mut().enumerate() {
        *child = syscall::fork();
        check(*child >= 0, "fork multiplex writer");
        if *child == 0 {
            let message = messages[index];
            check(syscall::write(files[index], message.as_ptr(), message.len()) == message.len() as i64,
                "route 9P write reply to its requesting process");
            syscall::exit(0);
        }
    }
    for child in children {
        check(syscall::wait(child as i32) == 0, "reap multiplex writer");
    }
    for ((path, writer), message) in paths.into_iter().zip(files).zip(messages) {
        syscall::close(writer);
        let reader = cmd::open_read(path);
        check(reader >= 0, "reopen multiplex write file");
        let mut bytes = [0; 4];
        check(syscall::read(reader, bytes.as_mut_ptr(), bytes.len()) == message.len() as i64
            && &bytes[..message.len()] == message, "read back multiplex write payload");
        syscall::close(reader);
    }
}

fn check_mount_union() -> ! {
    let mut output = [0; 1024];
    let srv = cmd::open_read("/srv");
    check(srv >= 0, "open srv directory");
    let count = syscall::read(srv, output.as_mut_ptr(), output.len());
    check(count > 0 && has_dir_entry(&output[..count as usize], b's', b"smoke9p"), "read binary srv directory");
    syscall::close(srv);

    let union = cmd::open_read("/tmp/mnt9p");
    check(union >= 0, "open local and remote union");
    check(syscall::read(union, output.as_mut_ptr(), 2) < 0, "union cannot split a stat record");
    let count = syscall::read(union, output.as_mut_ptr(), output.len());
    check(count > 0 && cmd::stat_name(&output[..count as usize]) == Some(b"local"), "read first union member");
    let [arm, release] = ["/tmp/mnt9p/union-arm", "/tmp/mnt9p/union-release"].map(cmd::open_read);
    let mut byte = 0;
    check(arm >= 0 && release >= 0 && syscall::read(arm, &mut byte, 1) == 1 && byte == b'a', "arm delayed union read");
    syscall::close(arm);
    let child = syscall::fork();
    check(child >= 0, "fork union reader");
    if child == 0 {
        let count = syscall::read(union, output.as_mut_ptr(), output.len());
        check(count > 0 && has_dir_entry(&output[..count as usize], b'M', b"remote"), "read remote union member");
        syscall::exit(0);
    }
    check(syscall::read(release, &mut byte, 1) == 1 && byte == b'r', "read with a union member outstanding");
    check(syscall::wait(child as i32) == 0, "reap union reader");
    syscall::close(release);
    check(syscall::seek(union, 0, 0) == 0, "rewind union");
    let count = syscall::read(union, output.as_mut_ptr(), output.len());
    check(count > 0 && cmd::stat_name(&output[..count as usize]) == Some(b"local"), "reread first union member");
    syscall::close(union);
    syscall::write_all(1, b"mount-union-ok\n");
    syscall::exit(0)
}

fn has_dir_entry(mut records: &[u8], device: u8, name: &[u8]) -> bool {
    while records.len() >= 2 {
        let length = u16::from_le_bytes([records[0], records[1]]) as usize + 2;
        let Some((record, remaining)) = records.split_at_checked(length) else { return false };
        if cmd::stat_name(record) == Some(name) && record.get(2) == Some(&device) {
            return true;
        }
        records = remaining;
    }
    false
}

fn check_orphan() {
    let mut ends = [-1; 2];
    check(syscall::pipe(&mut ends) == 0, "pipe for orphan");
    let [reader, writer] = ends;
    let pid = syscall::fork();
    check(pid >= 0, "fork orphan's parent");
    if pid == 0 {
        syscall::close(reader);
        let orphan = syscall::fork();
        check(orphan >= 0, "fork future orphan");
        if orphan != 0 {
            syscall::exit(0);
        }
        syscall::sleep_ms(30);
        syscall::write_all(writer, &syscall::getpid().to_le_bytes());
        syscall::exit(0);
    }
    syscall::close(writer);
    check(syscall::wait(pid as i32) == 0, "reap orphan's parent");
    let mut number = [0; 8];
    check(syscall::read(reader, number.as_mut_ptr(), number.len()) == number.len() as i64, "orphan survives parent exit");
    let orphan = i64::from_le_bytes(number);
    check(orphan > 0 && syscall::read(reader, number.as_mut_ptr(), number.len()) == 0, "orphan closes its descriptors");
    syscall::close(reader);
    check(!ctl(orphan, b"waitstop"), "orphan no longer exists in proc");
}

const SEGMENT_PAGE: u64 = if cfg!(target_arch = "sparc64") { 8192 } else { 4096 };
const ENOMEM: i64 = -2;

fn check_external_mount_reads() -> ! {
    let path = c"/tmp/fossil-io/concurrent";
    let first = syscall::open(path.as_ptr().cast(), syscall::OREAD);
    let second = syscall::open(path.as_ptr().cast(), syscall::OREAD);
    check(first >= 0 && second >= 0 && syscall::seek(second, 1, 0) == 1,
        "open independent fids for concurrent 9P reads");
    let reader = syscall::fork();
    check(reader >= 0, "fork the cancelable 9P reader");
    let mut byte = 0;
    if reader == 0 {
        syscall::close(second);
        check(syscall::notify(Some(note_handler)) == 0, "register the 9P reader note handler");
        check(syscall::read(first, &mut byte, 1) == EINTR, "interrupt the outstanding external 9P read");
        check(syscall::read(first, &mut byte, 1) == 1 && byte == b'A',
            "retry the canceled read with the same fid and offset");
        syscall::exit(0);
    }
    syscall::close(first);
    check(syscall::read(second, &mut byte, 1) == 1 && byte == b'B',
        "complete the independent read while the first is outstanding");
    let note = open_proc(reader, b"/note", syscall::OWRITE);
    check(note >= 0 && syscall::write(note, b"alarm".as_ptr(), 5) == 5 && syscall::close(note) == 0,
        "interrupt the external 9P reader");
    check(syscall::close(second) == 0 && syscall::wait(reader as i32) == 0,
        "close the independent fid and reap the external 9P reader");
    cmd::outln("external-9p-flush-ok");
    syscall::exit(0)
}

fn attach_segment(kind: u64, address: u64, size: u64) -> u64 {
    let result = unsafe { syscall::syscall4(syscall::SYS_SEGATTACH, kind, address, size, u64::MAX) };
    check(result != 0 && !(-4095..0).contains(&result), "attach anonymous segment");
    result as usize as u64
}

fn start_pressure_peer() -> (i64, i64) {
    let mut pipe = [-1; 2];
    check(syscall::pipe(&mut pipe) == 0, "create pressure peer transport");
    let [client, peer] = pipe;
    let pid = syscall::fork();
    check(pid >= 0, "fork pressure peer");
    if pid == 0 {
        syscall::close(client);
        let page = attach_segment(3, 0, SEGMENT_PAGE);
        let zero = cmd::open_read("/dev/zero");
        check(zero >= 0, "open pressure peer page source");
        // Keep request and reply storage resident before the other process
        // consumes all frames. Only the /dev/zero destination should fault.
        let mut packet = [0; 256];
        core::hint::black_box(&mut packet);
        check(syscall::write(peer, b"R".as_ptr(), 1) == 1, "signal pressure peer readiness");
        for kind in [100, 104] {
            read_pipe_request(peer, &mut packet[..7]);
            let size = u32::from_le_bytes(packet[..4].try_into().unwrap()) as usize;
            check((7..=packet.len()).contains(&size) && packet[4] == kind, "receive pressure peer request");
            read_pipe_request(peer, &mut packet[7..size]);
            let (reply, data): (u8, &[u8]) = if kind == 100 {
                (101, b"\x00\x04\x00\x00\x06\x009P2000")
            } else {
                check(syscall::read(zero, page as *mut u8, 1) == ENOMEM, "faulting the attach buffer returns ENOMEM");
                (107, b"\x0d\x00out of memory")
            };
            let size = 7 + data.len();
            packet[..4].copy_from_slice(&(size as u32).to_le_bytes());
            packet[4] = reply;
            packet[7..size].copy_from_slice(data);
            check(syscall::write(peer, packet.as_ptr(), size) == size as i64, "reply to pressure peer request");
        }
        check(syscall::read(peer, packet.as_mut_ptr(), 1) == 0, "failed attach relinquishes the pressure transport");
        syscall::exit(0);
    }
    syscall::close(peer);
    let mut ready = 0;
    check(syscall::read(client, &mut ready, 1) == 1 && ready == b'R', "wait for pressure peer");
    (pid, client)
}

fn commit_pressure_pages(zero: i64, base: u64, capacity: u64, mut committed: u64) -> u64 {
    const BATCH: u64 = 64 * 1024;
    while capacity - committed >= BATCH {
        let count = syscall::read(zero, (base + committed) as *mut u8, BATCH as usize);
        if count == ENOMEM {
            // The syscall may have committed part of the buffer before it
            // failed. Walk that range page by page to find the boundary.
            break;
        }
        check(count == BATCH as i64, "fault a batch of pressure pages through a syscall");
        committed += BATCH;
    }
    while committed < capacity {
        let count = syscall::read(zero, (base + committed) as *mut u8, 1);
        if count == ENOMEM {
            return committed;
        }
        check(count == 1, "fault a pressure page through a syscall");
        committed += SEGMENT_PAGE;
    }
    committed
}

fn check_init_recovery_pressure(memory_mib: u64) {
    let zero = cmd::open_read("/dev/zero");
    let note = open_proc(1, b"/note", syscall::OWRITE);
    let old = open_proc(1, b"/status", syscall::OREAD);
    let mut status = [0; 176];
    check(zero >= 0 && note >= 0 && old >= 0
        && syscall::pread(old, &mut status, 0) == status.len() as i64,
        "open the original PID 1 status and note");

    let capacity = memory_mib << 20;
    let base = attach_segment(3, 0, capacity);
    let mut committed = commit_pressure_pages(zero, base, capacity, 0);
    check(committed >= capacity / 2 && committed < capacity, "exhaust frames before PID 1 exits");
    check(syscall::write(note, b"restart-init".as_ptr(), 12) == 12 && syscall::close(note) == 0,
        "terminate PID 1 under page-frame pressure");

    let deadline = syscall::time(1) + 5_000;
    while syscall::pread(old, &mut status, 0) > 0 {
        check(syscall::time(1) < deadline, "wait for the old PID 1 to exit");
        syscall::sleep_ms(10);
    }
    // PID 1's exit releases the pages needed by a fresh init. Consume those
    // pages before the first retry and hold them through three deadlines.
    // A fault-injection build fails one of those attempts at the heap stage.
    let hold_until = syscall::time(1) + 1_700;
    let mut early_replacement = None;
    while syscall::time(1) < hold_until {
        committed = commit_pressure_pages(zero, base, capacity, committed);
        check(committed < capacity, "hold the page-frame pool exhausted");
        let replacement = open_proc(1, b"/status", syscall::OREAD);
        if replacement >= 0 {
            early_replacement = Some(replacement);
            break;
        }
        syscall::sleep_ms(10);
    }

    let replacement = if let Some(replacement) = early_replacement {
        replacement
    } else {
        const RESERVE: u64 = 4 << 20;
        check(unsafe { syscall::syscall2(syscall::SYS_SEGFREE, base + committed - RESERVE, RESERVE) } == 0,
            "return a bounded frame reserve for PID 1");
        let deadline = syscall::time(1) + 5_000;
        loop {
            let replacement = open_proc(1, b"/status", syscall::OREAD);
            if replacement >= 0 {
                break replacement;
            }
            check(syscall::time(1) < deadline, "wait for PID 1 to recover with the frame reserve");
            syscall::sleep_ms(10);
        }
    };
    check(syscall::pread(replacement, &mut status, 0) == status.len() as i64
        && status.starts_with(b"init"), "read the replacement PID 1 status");
    syscall::close(replacement);
    check(syscall::pread(old, &mut status, 0) <= 0, "keep the retired PID 1 descriptor invalid");
    syscall::close(old);
    syscall::close(zero);
    if early_replacement.is_some() {
        cmd::outln("init-recovery-pressure-recovered-early");
        syscall::exit(1);
    }
    cmd::outln("init-recovery-pressure-ok");
}

fn check_frame_pressure(memory_mib: u64) {
    const MOUNT_RESERVE: u64 = 4 << 20;
    let target = c"/tmp/frame-pressure";
    let payload = c"/tmp/frame-pressure/echo";
    let local = c"/tmp/frame-pressure/local";
    let directory = syscall::create3(target.as_ptr().cast(), syscall::OREAD, syscall::DMDIR | 0o700);
    check(directory >= 0 && syscall::close(directory) == 0, "create pressure mountpoint");
    let sentinel = syscall::create3(local.as_ptr().cast(), syscall::OWRITE, 0o600);
    check(sentinel >= 0 && syscall::close(sentinel) == 0, "create local file beneath pressure mountpoint");
    let (server, transport) = start_exportfs(c"/bin");
    export_request(transport, 100, u16::MAX, b"\x00\x04\x00\x00\x06\x009P2000");
    export_response(transport, 101, u16::MAX, "start exportfs before exhausting frames");
    let (peer, failing_transport) = start_pressure_peer();
    let zero = cmd::open_read("/dev/zero");
    check(zero >= 0, "open pressure page source");

    let capacity = memory_mib << 20;
    let base = attach_segment(3, 0, capacity);
    let committed = commit_pressure_pages(zero, base, capacity, 0);
    check(committed >= capacity / 2 && committed < capacity, "exhaust the page-frame pool");

    let child = syscall::fork();
    if child == 0 {
        syscall::exit(1);
    }
    check(child == syscall::EAGAIN, "fork returns EAGAIN under frame pressure");
    let argv = [c"echo".as_ptr().cast(), core::ptr::null()];
    check(syscall::exec(c"/bin/echo".as_ptr().cast(), argv.as_ptr()) == ENOMEM,
        "exec returns ENOMEM and preserves the running image");
    check(syscall::mount(failing_transport, -1, target.as_ptr().cast(), 0, core::ptr::null()) < 0,
        "reject a mount whose peer cannot allocate the attach buffer");
    let mut error = [0; 128];
    check(syscall::errstr(&mut error) == 0 && error.starts_with(b"out of memory\0"),
        "preserve the peer error from a failed attach");
    check(syscall::remove(local.as_ptr().cast()) == 0, "failed attach preserves the local namespace");
    check(syscall::close(failing_transport) == 0 && syscall::wait(peer as i32) == 0,
        "close the failed mount transport and reap its peer");
    cmd::outln("frame-pressure-mount-failure-ok");
    // Allow the 9P server to fault in its request buffers on demand.
    let reserve = committed - MOUNT_RESERVE;
    check(unsafe { syscall::syscall2(syscall::SYS_SEGFREE, base + reserve, MOUNT_RESERVE) } == 0,
        "return 4 MiB of committed frames for the 9P phase");
    let marker = base as *mut u8;
    unsafe { marker.write_volatile(0x31) };
    let child = syscall::fork();
    check(child >= 0, "fork a resident segment larger than the remaining frame pool");
    if child == 0 {
        check(unsafe { marker.read_volatile() } == 0x31, "inherit the resident segment");
        unsafe { marker.write_volatile(0x42) };
        syscall::exit(0);
    }
    check(syscall::wait(child as i32) == 0 && unsafe { marker.read_volatile() } == 0x31,
        "isolate writes to the resident segment under frame pressure");
    let refilled = commit_pressure_pages(zero, base, capacity, reserve);
    check(refilled < capacity, "exhaust the free frames after reaping the fork snapshot");
    unsafe { marker.write_volatile(0x59) };
    check(unsafe { marker.read_volatile() } == 0x59,
        "write to the original page with no free frames after the snapshot exits");
    check(unsafe { syscall::syscall2(syscall::SYS_SEGFREE, base + reserve, refilled - reserve) } == 0,
        "return the frame reserve for the 9P phase");
    check(syscall::close(zero) == 0, "close pressure page source");
    let mounted = syscall::mount(transport, -1, target.as_ptr().cast(), 0, core::ptr::null());
    if mounted < 0 {
        let mut error = [0; 128];
        if syscall::errstr(&mut error) == 0 {
            let length = error.iter().position(|&byte| byte == 0).unwrap_or(error.len());
            syscall::write_all(2, &error[..length]);
            syscall::write_all(2, b"\n");
        }
    }
    check(mounted == 0, "attach local 9P with a 4 MiB frame reserve");
    check(syscall::close(transport) == 0, "retain the transport through the pressure mount");
    let fd = syscall::open(payload.as_ptr().cast(), syscall::OREAD);
    let mut buffer = [0; 4];
    check(fd >= 0 && syscall::read(fd, buffer.as_mut_ptr(), buffer.len()) == 4
        && buffer == *b"\x7fELF"
        && syscall::close(fd) == 0, "read through the mount into an existing page");
    check(syscall::unmount(core::ptr::null(), target.as_ptr().cast()) == 0
        && syscall::wait(server as i32) == 0, "unmount and reap the 9P server under frame pressure");
    check(syscall::remove(target.as_ptr().cast()) == 0, "remove pressure mountpoint");

    let mut number = [0; 20];
    cmd::out_str("frame-pressure-pages ");
    cmd::outln(cmd::utoa(committed / SEGMENT_PAGE, &mut number));
    // Exit with the pressure segment still attached. The next run verifies
    // that the process teardown returns its pages to the allocator.
}

fn check_elf_break() {
    let initial = syscall::brk(0);
    check(initial != 0 && !(-4095..0).contains(&initial), "query the initial ELF break");
    let base = (initial as u64).next_multiple_of(SEGMENT_PAGE);
    let end = base + 2 * SEGMENT_PAGE;
    check(syscall::brk(end as usize) == end as i64, "grow ELF break");
    let first = base as *mut u8;
    let last = (end - 1) as *mut u8;
    check(unsafe { first.read_volatile() == 0 && last.read_volatile() == 0 },
        "fault in zero-filled ELF heap pages");
    THREAD_GATE.store(0, Ordering::Relaxed);
    let stack = unsafe { core::slice::from_raw_parts_mut(first, (end - base) as usize) };
    let thread = syscall::threadcreate(smoke_gated_thread, 0, stack);
    check(thread > 0, "create a thread with a stack in the ELF heap");
    check(syscall::brk((end - 1) as usize) == syscall::EBUSY && syscall::brk(0) == end as i64,
        "reject shrinking into a live thread stack within the same heap page");
    check(syscall::semrelease(&THREAD_GATE, 1) == 1 && syscall::threadwait(thread) == 37,
        "join the thread using the ELF heap");
    unsafe { first.write_volatile(0x46); last.write_volatile(0xa5); }
    let zero = cmd::open_read("/dev/zero");
    check(zero >= 0, "open zero for ELF heap buffer checks");
    let short = base + 17;
    check(syscall::brk(short as usize) == short as i64, "shrink ELF break");
    let before = (short - 1) as *mut u8;
    check(syscall::read(zero, before, 1) == 1, "accept the last byte of the ELF heap");
    check(syscall::read(zero, before, 2) < 0 && syscall::read(zero, short as *mut u8, 1) < 0,
        "reject buffers outside the exact ELF break within a mapped page");
    unsafe { before.write_volatile(b'/'); }
    check(syscall::open(before.cast(), syscall::OREAD) < 0,
        "reject a path whose terminator lies past the ELF break");
    check(syscall::read(zero, last, 1) < 0, "reject a buffer in an unmapped ELF heap page");
    check(syscall::brk(end as usize) == end as i64, "regrow ELF break");
    check(unsafe { first.read_volatile() == 0x46 && last.read_volatile() == 0 },
        "retain the first heap page and discard the unmapped page");

    unsafe { last.write_volatile(0x71); }
    let peer = syscall::rfork(RFPROC | RFMEM);
    check(peer >= 0, "share the ELF heap with an RFMEM peer");
    if peer == 0 {
        check(unsafe { last.read_volatile() } == 0x71, "map the shared heap page in the peer");
        syscall::rendezvous(0xb401, 0);
        syscall::rendezvous(0xb402, 0);
        check(syscall::brk(0) == short as i64 && syscall::read(zero, last, 1) < 0,
            "shrink the break and unmap the discarded page in the peer");
        syscall::rendezvous(0xb403, 0);
        syscall::rendezvous(0xb404, 0);
        check(syscall::brk(0) == end as i64 && unsafe { last.read_volatile() } == 0,
            "fault in a new zero-filled shared heap page in the peer");
        syscall::exit(0);
    }
    syscall::rendezvous(0xb401, 0);
    check(syscall::brk(short as usize) == short as i64, "shrink the ELF heap while it is shared");
    syscall::rendezvous(0xb402, 0);
    syscall::rendezvous(0xb403, 0);
    check(syscall::brk(end as usize) == end as i64, "regrow the shared ELF heap");
    syscall::rendezvous(0xb404, 0);
    check(syscall::wait(peer as i32) == 0, "reap the shared heap peer");
    check(syscall::brk(initial as usize) == initial && syscall::close(zero) == 0,
        "restore the initial ELF break");
}

fn check_fork_cow() {
    SHARED_DATA.store(0x35, Ordering::Release);
    let mut stack = [0x62u8];
    let marker = stack.as_mut_ptr();
    let zero = cmd::open_read("/dev/zero");
    check(zero >= 0, "open a source for a kernel write into a COW page");
    let child = syscall::fork();
    check(child >= 0, "fork with populated data and stack pages");
    if child == 0 {
        check(SHARED_DATA.load(Ordering::Acquire) == 0x35, "inherit initialized data");
        SHARED_DATA.store(0x47, Ordering::Release);
        check(syscall::read(zero, marker, 1) == 1 && unsafe { marker.read_volatile() } == 0,
            "kernel write resolves a private stack page");
        let grandchild = syscall::fork();
        check(grandchild >= 0, "fork a COW child again");
        if grandchild == 0 {
            check(SHARED_DATA.load(Ordering::Acquire) == 0x47, "inherit the child's modified data");
            SHARED_DATA.store(0x19, Ordering::Release);
            syscall::exit(0);
        }
        check(syscall::wait(grandchild as i32) == 0 && SHARED_DATA.load(Ordering::Acquire) == 0x47,
            "isolate the second generation's writes");
        syscall::exit(0);
    }
    check(syscall::wait(child as i32) == 0 && SHARED_DATA.load(Ordering::Acquire) == 0x35
        && unsafe { marker.read_volatile() } == 0x62, "preserve the original data and stack");
    syscall::close(zero);
}

fn check_file_segments(path: *const u8) {
    let fd = syscall::create3(path, syscall::ORDWR, 0o600);
    check(fd >= 0 && syscall::write(fd, b"mapped".as_ptr(), 6) == 6,
        "create backing file and advance its descriptor offset");
    let size = 2 * SEGMENT_PAGE;
    let base = unsafe { syscall::syscall4(syscall::SYS_SEGATTACH, 2, 0, size, fd as u64) };
    check(base != 0 && !(-4095..0).contains(&base) && syscall::close(fd) == 0,
        "attach a private file segment and close its descriptor");
    let bytes = base as *mut u8;
    check(unsafe { bytes.read_volatile() == b'm' && bytes.add(5).read_volatile() == b'd'
        && bytes.add(6).read_volatile() == 0 && bytes.add(size as usize - 1).read_volatile() == 0 },
        "fault from file offset zero and zero-fill through the end of the segment");
    unsafe { bytes.write_volatile(b'p') };
    let fd = syscall::open(path, syscall::OREAD);
    let mut contents = [0; 6];
    check(fd >= 0 && syscall::pread(fd, &mut contents, 0) == 6 && contents == *b"mapped",
        "a private write leaves the backing file intact");
    let shared = unsafe { syscall::syscall4(syscall::SYS_SEGATTACH, 5, 0, SEGMENT_PAGE, fd as u64) };
    check(shared != 0 && !(-4095..0).contains(&shared) && syscall::close(fd) == 0,
        "attach a read-only shared file segment");
    check(unsafe { (shared as *const u8).read_volatile() } == b'm', "read the shared mapping");
    let zero = cmd::open_read("/dev/zero");
    check(zero >= 0 && syscall::read(zero, shared as *mut u8, 1) < 0, "reject writes into the read-only mapping");
    check(unsafe { syscall::syscall4(syscall::SYS_SEGATTACH, 2, 0, size, zero as u64) } < 0,
        "reject a device descriptor as file backing");
    syscall::close(zero);
    let fd = syscall::open(path, syscall::ORDWR);
    check(fd >= 0, "reopen the backing file for shared writes");
    let writable = unsafe { syscall::syscall4(syscall::SYS_SEGATTACH, 5, 0, size, fd as u64) };
    check(writable != 0 && !(-4095..0).contains(&writable), "attach a writable shared mapping");
    let data = writable as *mut u8;
    unsafe { data.write_volatile(b'w') };
    check(unsafe { (shared as *const u8).read_volatile() } == b'w', "share writes between file aliases");
    check(syscall::pread(fd, &mut contents, 0) == 6 && contents == *b"wapped",
        "read dirty mapped data through the file descriptor");
    unsafe { data.add(1).write_volatile(b'i') };
    check(unsafe { syscall::syscall2(syscall::SYS_SEGFLUSH, writable as u64, 2) } == 0,
        "flush a shared file segment");
    let child = syscall::fork();
    check(child >= 0, "fork a shared file segment");
    if child == 0 {
        unsafe { data.add(2).write_volatile(b'n') };
        syscall::exit(0);
    }
    check(syscall::wait(child as i32) == 0, "reap a child with a shared file mapping");
    check(syscall::pread(fd, &mut contents, 0) == 6 && contents == *b"winped",
        "observe shared file writes after the child exits");
    let mapped_input = unsafe { core::slice::from_raw_parts(data, 3) };
    check(syscall::pwrite(fd, mapped_input, 1) == 3, "write from a mapping of the destination file");
    let mapped_output = unsafe { core::slice::from_raw_parts_mut(data, 3) };
    check(syscall::pread(fd, mapped_output, 1) == 3, "read a file into a shared mapping of that file");
    check(syscall::pread(fd, &mut contents, 0) == 6 && contents == *b"winned",
        "preserve bytes across mapped I/O");
    check(syscall::close(fd) == 0, "close the shared mapping's descriptor");
    let fd = syscall::open(path, syscall::ORDWR | 0x10);
    check(fd >= 0 && unsafe { data.read_volatile() } == 0
        && unsafe { (shared as *const u8).read_volatile() } == 0, "invalidate file aliases on truncation");
    check(syscall::pwrite(fd, b"x", SEGMENT_PAGE) == 1 && syscall::close(fd) == 0,
        "write new backing data beyond the first page");
    check(syscall::remove(path) == 0 && syscall::open(path, syscall::OREAD) < 0,
        "unlink the mapped file");
    let replacement = syscall::create3(path, syscall::ORDWR, 0o600);
    check(replacement >= 0 && syscall::pwrite(replacement, b"z", SEGMENT_PAGE) == 1,
        "create a replacement for the unlinked file");
    check(unsafe { data.add(SEGMENT_PAGE as usize).read_volatile() } == b'x',
        "fault in a page from the unlinked file after descriptor close");
    unsafe { data.add(SEGMENT_PAGE as usize).write_volatile(b'y') };
    check(unsafe { syscall::syscall2(syscall::SYS_SEGFLUSH, writable as u64 + SEGMENT_PAGE, 1) } == 0,
        "flush a page of the unlinked file");
    for address in [base, shared, writable] {
        check(unsafe { syscall::syscall1(syscall::SYS_SEGDETACH, address as u64) } == 0, "detach file segment");
    }
    let mut replacement_data = [0];
    check(syscall::pread(replacement, &mut replacement_data, SEGMENT_PAGE) == 1 && replacement_data == *b"z",
        "leave the replacement file intact");
    let replaced = unsafe { syscall::syscall4(syscall::SYS_SEGATTACH, 5, 0, size, replacement as u64) };
    check(replaced != 0 && !(-4095..0).contains(&replaced) && syscall::close(replacement) == 0,
        "attach a shared mapping of the replacement file");
    unsafe { (replaced as *mut u8).add(SEGMENT_PAGE as usize).write_volatile(b'y') };
    check(unsafe { syscall::syscall1(syscall::SYS_SEGDETACH, replaced as u64) } == 0,
        "write back to the replacement file on detach");
}

fn check_swap_pressure(memory_mib: u64) {
    let capacity = (memory_mib + 8) << 20;
    let base = attach_segment(3, 0, capacity);
    let pages = capacity / SEGMENT_PAGE;
    let marker = |index: u64| (index as u32).wrapping_mul(0x1000193) ^ 0xa54e27d2;
    let word = |index: u64| (base + index * SEGMENT_PAGE) as *mut u32;
    for index in 0..pages {
        unsafe { word(index).write_volatile(marker(index)) };
    }

    let sample = [0, 17, pages - 1];
    let child = syscall::fork();
    check(child >= 0, "fork a segment with resident and swapped pages");
    if child == 0 {
        for index in sample {
            check(unsafe { word(index).read_volatile() } == marker(index), "restore a page in the fork snapshot");
            unsafe { word(index).write_volatile(!marker(index)) };
        }
        let path = c"/bin/aux/procsmoke".as_ptr().cast();
        let args = [path, c"exit".as_ptr().cast(), core::ptr::null()];
        syscall::exec(path, args.as_ptr());
        check(false, "exec a new image while the swap snapshot is resident");
        syscall::exit(1);
    }
    check(syscall::wait(child as i32) == 0, "reap the swap snapshot child");

    // Use different early pages so the parent hasn't restored them already.
    let shared = [1, 18, pages - 2];
    let child = syscall::rfork(RFPROC | RFMEM);
    check(child >= 0, "share a segment with resident and swapped pages");
    if child == 0 {
        for index in shared {
            check(unsafe { word(index).read_volatile() } == marker(index), "restore a shared page in the child");
            unsafe { word(index).write_volatile(!marker(index)) };
        }
        syscall::exit(0);
    }
    check(syscall::wait(child as i32) == 0, "reap the shared swap child");
    for index in shared {
        check(unsafe { word(index).read_volatile() } == !marker(index), "observe restored shared pages in the parent");
        unsafe { word(index).write_volatile(marker(index)) };
    }

    for index in (0..pages).rev() {
        let actual = unsafe { word(index).read_volatile() };
        if actual != marker(index) {
            let mut number = [0; 20];
            cmd::out(b"swap marker mismatch at page ");
            cmd::out_str(cmd::utoa(index, &mut number));
            cmd::out(b", expected ");
            cmd::out_str(cmd::utoa(u64::from(marker(index)), &mut number));
            cmd::out(b", got ");
            cmd::outln(cmd::utoa(u64::from(actual), &mut number));
            check(false, "restore the original page marker after swap and fork");
        }
    }
    cmd::outln("swap-pressure-restored");
    check(unsafe { syscall::syscall1(syscall::SYS_SEGDETACH, base) } == 0, "release resident and swapped pages");
}

fn check_segments() {
    let base = attach_segment(3, 0, 2 * SEGMENT_PAGE);
    let page = base as *mut u8;
    check(unsafe { page.read_volatile() } == 0, "read zero-filled anonymous page");
    unsafe { page.write_volatile(0xa5) };
    check(unsafe { syscall::syscall4(syscall::SYS_SEGATTACH, 3, base, SEGMENT_PAGE, u64::MAX) } == -10,
        "reject overlapping segments");
    check(unsafe { syscall::syscall2(syscall::SYS_SEGBRK, base, base + SEGMENT_PAGE) } == 0,
        "shrink fresh attached segment");
    check(unsafe { syscall::syscall2(syscall::SYS_SEGBRK, base, base + 2 * SEGMENT_PAGE) } == 0,
        "grow attached segment");
    let mut pipe = [-1; 2];
    check(syscall::pipe(&mut pipe) == 0, "create segment test pipe");
    let second = (base + SEGMENT_PAGE) as *mut u8;
    check(syscall::write(pipe[1], [0x53].as_ptr(), 1) == 1 && syscall::read(pipe[0], second, 1) == 1,
        "fault in segment page through syscall buffer");
    syscall::close(pipe[0]);
    syscall::close(pipe[1]);
    check(unsafe { second.read_volatile() } == 0x53, "read data copied into attached page");
    let child = syscall::fork();
    check(child >= 0, "fork with private segment");
    if child == 0 {
        check(unsafe { page.read_volatile() } == 0xa5, "inherit private segment contents");
        unsafe { page.write_volatile(0x7d) };
        syscall::exit(0);
    }
    check(syscall::wait(child as i32) == 0 && unsafe { page.read_volatile() } == 0xa5,
        "isolate private segment writes across fork");
    check(unsafe { syscall::syscall2(syscall::SYS_SEGFREE, base, SEGMENT_PAGE) } == 0,
        "free attached page");
    check(unsafe { page.read_volatile() } == 0, "reload freed page as zero");
    check(unsafe { syscall::syscall2(syscall::SYS_SEGBRK, base, base + SEGMENT_PAGE) } == 0,
        "shrink attached segment");
    check(unsafe { syscall::syscall2(syscall::SYS_SEGBRK, base, base + 2 * SEGMENT_PAGE) } == 0
        && unsafe { second.read_volatile() } == 0, "regrow segment with a fresh page");
    check(unsafe { syscall::syscall1(syscall::SYS_SEGDETACH, base) } == 0,
        "detach anonymous segment");
    check(unsafe { syscall::syscall2(syscall::SYS_SEGFLUSH, base, SEGMENT_PAGE) } == -10,
        "reject a detached segment");
    check(attach_segment(3, base, SEGMENT_PAGE) == base && unsafe { page.read_volatile() } == 0,
        "reuse detached segment address without exposing old contents");

    let stack_marker = AtomicUsize::new(3);
    let child = syscall::rfork(RFPROC | RFMEM);
    check(child >= 0, "rfork with shared ELF data and anonymous segment");
    if child == 0 {
        SHARED_DATA.store(2, Ordering::Release);
        stack_marker.store(4, Ordering::Release);
        unsafe { page.write_volatile(0x45) };
        syscall::exit(0);
    }
    check(syscall::wait(child as i32) == 0 && SHARED_DATA.load(Ordering::Acquire) == 2
        && unsafe { page.read_volatile() } == 0x45, "RFMEM shares ELF data and anonymous pages");
    check(stack_marker.load(Ordering::Acquire) == 3, "RFMEM gives each process a private stack");

    let child = syscall::fork();
    check(child >= 0, "fork for segment close-on-exec test");
    if child == 0 {
        let mut address = [0; 17];
        for (index, digit) in address[..16].iter_mut().rev().enumerate() {
            *digit = b"0123456789abcdef"[((base >> (4 * index)) & 15) as usize];
        }
        let path = b"/bin/aux/procsmoke\0";
        let argv = [path.as_ptr(), c"segment-after-exec".as_ptr().cast(), address.as_ptr(), core::ptr::null()];
        syscall::exec(path.as_ptr(), argv.as_ptr());
        syscall::exits("exec segment close-on-exec test failed");
    }
    check(syscall::wait(child as i32) == 0 && unsafe { page.read_volatile() } == 0x45,
        "exec drops the child's attachment and leaves the parent's mapping intact");
}

#[cfg(target_arch = "loongarch64")]
fn check_segment_nx() {
    check_broken_child(|| unsafe {
        let page = attach_segment(3, 0, SEGMENT_PAGE) as *mut u32;
        page.write_volatile(0x4c00_0020);
        core::arch::asm!("jirl $ra, {page}, 0", page = in(reg) page, clobber_abi("C"));
    }, b"sys: trap: fault execute", false);
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "sparc64", target_arch = "powerpc64"))]
fn check_usb_keyboard(path: &str, rounds: u64) {
    let fd = cmd::open_read(path);
    check(fd >= 0, "open xHCI boot keyboard endpoint");
    let mut report = [0u8; 8];
    let read = |report: &mut [u8]| unsafe {
        syscall::syscall3(syscall::SYS_READ, fd as u64, report.as_mut_ptr() as u64, report.len() as u64)
    };
    check(read(&mut report[..7]) < 0, "reject a partial boot keyboard read");
    for _ in 0..rounds {
        check(read(&mut report) == syscall::EAGAIN, "queue a USB transfer");
        cmd::outln("usb-keyboard-ready");
        for expected in [4, 0] {
            let mut received = false;
            for _ in 0..400 {
                let count = read(&mut report);
                if count == 8 && report == [0, 0, expected, 0, 0, 0, 0, 0] {
                    received = true;
                    break;
                }
                check(count == 8 || count == syscall::EAGAIN, "read an xHCI completion");
                syscall::sleep_ms(10);
            }
            check(received, "receive exact USB boot keyboard report");
        }
    }
    cmd::outln("usb-keyboard-ok");
    syscall::close(fd);
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "sparc64", target_arch = "powerpc64"))]
fn check_usb_mouse(path: &str) {
    let fd = cmd::open_read(path);
    check(fd >= 0, "open xHCI boot mouse endpoint");
    let mut report = [0u8; 3];
    let read = |report: &mut [u8]| unsafe {
        syscall::syscall3(syscall::SYS_READ, fd as u64, report.as_mut_ptr() as u64, report.len() as u64)
    };
    check(read(&mut report[..2]) < 0, "reject a partial boot mouse read");
    for expected in [[1, 13, 249], [0, 0, 0]] {
        check(read(&mut report) == syscall::EAGAIN, "queue a USB mouse transfer");
        cmd::outln("usb-mouse-ready");
        let mut received = false;
        for _ in 0..400 {
            let count = read(&mut report);
            if count == 3 && report == expected {
                received = true;
                break;
            }
            check(count == 3 || count == syscall::EAGAIN, "read an xHCI mouse completion");
            syscall::sleep_ms(10);
        }
        check(received, "receive exact USB boot mouse report");
    }
    cmd::outln("usb-mouse-ok");
    syscall::close(fd);
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "sparc64", target_arch = "powerpc64"))]
fn check_usb_serial(path: &str) {
    let mut path_bytes = [0; 256];
    check(path.len() < path_bytes.len(), "USB serial path fits");
    path_bytes[..path.len()].copy_from_slice(path.as_bytes());
    let fd = syscall::open(path_bytes.as_ptr(), syscall::ORDWR);
    check(fd >= 0, "open USB serial channel");
    let read = |buffer: &mut [u8]| unsafe {
        syscall::syscall3(syscall::SYS_READ, fd as u64, buffer.as_mut_ptr() as u64, buffer.len() as u64)
    };
    let mut byte = [0];
    check(read(&mut byte) == syscall::EAGAIN, "queue USB serial read");
    for round in 0..136 {
        let output = core::array::from_fn::<u8, 113, _>(|index| (round + index * 13) as u8);
        check(syscall::write(fd, output.as_ptr(), output.len()) == output.len() as i64,
            "write USB serial payload");
        let mut input = [0; 113];
        let mut offset = 0;
        for _ in 0..600 {
            let limit = (offset + 13).min(input.len());
            let received = read(&mut input[offset..limit]);
            if received == syscall::EAGAIN {
                syscall::sleep_ms(5);
                continue;
            }
            check(received > 0 && received as usize <= limit - offset, "read USB serial payload");
            offset += received as usize;
            if offset == input.len() {
                break;
            }
        }
        check(offset == input.len() && input.iter().zip(output).all(|(got, sent)| *got == sent ^ 0xa5),
            "receive exact USB serial payload without packet headers");
    }
    check(read(&mut byte) == syscall::EAGAIN, "queue USB serial read before disconnect");
    cmd::outln("usb-serial-unplug-ready");
    for _ in 0..600 {
        let received = read(&mut byte);
        if received == syscall::ENOENT {
            check(syscall::write(fd, byte.as_ptr(), byte.len()) == syscall::ENOENT,
                "report a missing USB serial channel on write after detach");
            cmd::outln("usb-serial-ok");
            syscall::close(fd);
            return;
        }
        check(received == syscall::EAGAIN, "report a missing USB serial channel after detach");
        syscall::sleep_ms(10);
    }
    check(false, "observe USB serial detach with a read pending");
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "sparc64", target_arch = "powerpc64"))]
fn check_usb_disk(path: &str, mode: &str, other_lun: Option<&str>) {
    const LENGTH: u64 = 2 << 20;
    fn seed(offset: u64) -> u8 {
        (offset * 13 + (offset >> 9) * 17) as u8
    }
    let fd = cmd::open_read(path);
    if mode == "missing" {
        check(fd < 0, "do not expose a LUN absent after reconnect");
        cmd::outln("usb-lun-removed-ok");
        return;
    }
    check(fd >= 0, "open USB disk");
    let mut data = [0; 4096];
    check(syscall::pread(fd, &mut data[..1000], 509) == 1000, "read across sector boundary");
    let media_pattern = if mode == "ro" { 0x69 } else { 0 };
    check(data[..1000].iter().enumerate().all(|(index, byte)| *byte == seed(509 + index as u64) ^ media_pattern),
        "check USB read contents");
    check(syscall::pread(fd, &mut data[..16], LENGTH - 7) == 7, "clip USB read at media end");
    check(syscall::pread(fd, &mut data[..16], LENGTH) == 0, "USB EOF");
    if mode == "reconnected" {
        check(syscall::pread(fd, &mut data[..512], 8 * 512) == 512, "read after USB reconnect");
        check(data[..512].iter().all(|byte| *byte == 8 ^ 0xa5), "reconnected USB disk retained data");
        syscall::close(fd);
        cmd::outln("usb-disk-reconnect-ok");
        return;
    }
    if mode == "unplug" {
        let other_fd = other_lun.map(cmd::open_read);
        check(other_fd.is_none_or(|fd| fd >= 0), "open second LUN before unplug");
        cmd::outln("usb-disk-unplug-ready");
        for _ in 0..300 {
            if syscall::pread(fd, &mut data[..1], 0) < 0 {
                if let Some(other_fd) = other_fd {
                    check(syscall::pread(other_fd, &mut data[..1], 0) < 0, "invalidate second LUN fd");
                    syscall::close(other_fd);
                }
                cmd::outln("usb-disk-unplug-ok");
                syscall::close(fd);
                return;
            }
            syscall::sleep_ms(10);
        }
        check(false, "stale USB disk fd must fail on disconnect");
    }
    syscall::close(fd);
    let mut path_bytes = [0; 256];
    check(path.len() < path_bytes.len(), "USB media path fits");
    path_bytes[..path.len()].copy_from_slice(path.as_bytes());
    let fd = syscall::open(path_bytes.as_ptr(), syscall::ORDWR);
    if mode == "ro" {
        check(fd < 0, "reject writable open on protected USB media");
        cmd::outln("usb-disk-ro-ok");
        return;
    }
    check(fd >= 0, "open writable USB disk");
    check(syscall::pwrite(fd, &data[..512], 1) < 0, "reject unaligned USB write offset");
    check(syscall::pwrite(fd, &data[..511], 0) < 0, "reject partial USB write block");
    check(syscall::pwrite(fd, &data[..512], LENGTH) < 0, "reject USB write past EOF");
    for sector in 8..144u64 {
        data[..512].fill(sector as u8 ^ 0xa5);
        check(syscall::pwrite(fd, &data[..512], sector * 512) == 512, "USB block write");
        data[..512].fill(0);
        check(syscall::pread(fd, &mut data[..512], sector * 512) == 512, "USB block readback");
        check(data[..512].iter().all(|byte| *byte == sector as u8 ^ 0xa5), "USB readback contents");
    }
    for (index, byte) in data.iter_mut().enumerate() {
        *byte = seed(index as u64) ^ 0x5a;
    }
    check(syscall::pwrite(fd, &data, 200 * 512) == data.len() as i64, "USB multi-sector DMA write");
    data.fill(0);
    check(syscall::pread(fd, &mut data, 200 * 512) == 4096, "USB multi-sector DMA read");
    check(data.iter().enumerate().all(|(index, byte)| *byte == seed(index as u64) ^ 0x5a),
        "check multi-sector USB readback");
    syscall::close(fd);
    cmd::outln("usb-disk-rw-ok");
}

#[cfg(target_arch = "x86_64")]
fn check_ac97(write: bool) {
    let mode = if write { syscall::OWRITE } else { syscall::OREAD };
    let audio = syscall::open(c"/dev/audio".as_ptr().cast(), mode);
    check(audio >= 0, "open PCM audio");
    let mut samples = [0u8; 16384];
    if write {
        check(syscall::write(audio, samples.as_ptr(), 3) < 0, "reject partial playback frame");
        for (index, frame) in samples.chunks_exact_mut(4).enumerate() {
            let left = if index % 64 < 32 { 8192i16 } else { -8192i16 };
            frame[..2].copy_from_slice(&left.to_le_bytes());
            frame[2..].copy_from_slice(&(-left).to_le_bytes());
        }
    } else {
        check(syscall::read(audio, samples.as_mut_ptr(), 3) < 0, "reject partial capture frame");
    }
    for size in [16384, 4100, 16384] {
        let count = if write {
            syscall::write(audio, samples.as_ptr(), size)
        } else {
            syscall::read(audio, samples.as_mut_ptr(), size)
        };
        check(count == size as i64, "complete AC97 DMA request");
        if !write {
            check(samples[..size].chunks_exact(4).all(|frame| frame == [0x34, 0x12, 0xcd, 0xab]),
                "capture host PCM pattern exactly");
        }
    }
    check(syscall::close(audio) == 0, "close PCM audio");
    cmd::outln(if write { "ac97-playback-ok" } else { "ac97-capture-ok" });
}

#[cfg(target_arch = "sparc64")]
fn check_ata() {
    let disks = [b"#S/sd0/raw\0", b"#S/sd1/raw\0", b"#S/sd2/raw\0"]
        .map(|path| syscall::open(path.as_ptr(), syscall::ORDWR));
    check(disks.iter().all(|&disk| disk >= 0), "open Sabre ATA disks on both channels");
    for (unit, offset, seed) in [(0, 512, 0x35u8), (1, 512, 0x91), (2, 512, 0x58), (0, 1 << 37, 0xc4)] {
        let disk = disks[unit];
        let mut sector = [0; 512];
        let pattern = |index| seed.wrapping_add(index as u8);
        check(syscall::seek(disk, offset, 0) == offset && syscall::read(disk, sector.as_mut_ptr(), sector.len()) == 512
            && sector.iter().copied().eq((0..512).map(pattern)), "read ATA sector in disk byte order");
        sector.iter_mut().for_each(|byte| *byte ^= 0xa5);
        check(syscall::seek(disk, offset, 0) == offset && syscall::write(disk, sector.as_ptr(), sector.len()) == 512,
            "write and flush ATA sector");
        sector.fill(0);
        check(syscall::seek(disk, offset, 0) == offset && syscall::read(disk, sector.as_mut_ptr(), sector.len()) == 512
            && sector.iter().copied().eq((0..512).map(|index| pattern(index) ^ 0xa5)), "reread written ATA sector");
    }
    for disk in disks {
        check(syscall::close(disk) == 0, "close Sabre ATA disk");
    }
}

#[cfg(any(target_arch = "x86", target_arch = "mips64", target_arch = "x86_64", target_arch = "aarch64",
    target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
const SMP_CPU_LIMIT: usize = u8::MAX as usize + 1;

#[cfg(any(target_arch = "x86", target_arch = "mips64", target_arch = "x86_64", target_arch = "aarch64",
    target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
fn wire_current_cpu(cpu: usize) -> bool {
    let mut digits = [0; 20];
    let digits = cmd::utoa(cpu as u64, &mut digits).as_bytes();
    let mut command = *b"wired    ";
    command[6..6 + digits.len()].copy_from_slice(digits);
    ctl(syscall::getpid(), &command[..6 + digits.len()])
}

#[cfg(any(target_arch = "x86", target_arch = "mips64", target_arch = "x86_64", target_arch = "aarch64",
    target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
fn check_shared_segment_shootdown(target: usize) {
    check((1..SMP_CPU_LIMIT).contains(&target), "invalid TLB test CPU");
    check(ctl(syscall::getpid(), b"wired 0"), "wire freeing process to CPU 0");
    let base = attach_segment(5, 0, 3 * SEGMENT_PAGE);
    let control = unsafe { AtomicUsize::from_ptr((base + 2 * SEGMENT_PAGE) as *mut usize) };
    let page = base as *mut u8;
    unsafe { page.write_volatile(0x72) };
    control.store(0, Ordering::Release);
    let mut pipe = [-1; 2];
    check(syscall::pipe(&mut pipe) == 0, "create remote TLB test pipe");
    let child = syscall::fork();
    check(child >= 0, "fork with shared segment");
    if child == 0 {
        syscall::close(pipe[0]);
        check(wire_current_cpu(target) && current_cpu() == target, "wire TLB reader to remote CPU");
        check(unsafe { page.read_volatile() } == 0x72, "warm the remote TLB with shared data");
        syscall::write_all(pipe[1], &[1]);
        while control.load(Ordering::Acquire) == 0 {
            core::hint::spin_loop();
        }
        check(unsafe { page.read_volatile() } == 0, "remote CPU reloads the freed shared page");
        syscall::exit(0);
    }
    syscall::close(pipe[1]);
    let mut ready = 0;
    check(syscall::read(pipe[0], &mut ready, 1) == 1 && ready == 1, "remote TLB reader is ready");
    syscall::close(pipe[0]);
    check(unsafe { syscall::syscall2(syscall::SYS_SEGFREE, base, SEGMENT_PAGE) } == 0,
        "free shared page after remote invalidation");
    control.store(1, Ordering::Release);
    check(syscall::wait(child as i32) == 0, "reap remote TLB reader");
    check(unsafe { page.read_volatile() } == 0, "both processes see the replacement page");
}

#[cfg(target_arch = "mips64")]
fn current_cpu() -> usize {
    let id;
    unsafe {
        core::arch::asm!(
            ".set push", ".set noat", "rdhwr {id}, $0", ".set pop",
            id = out(reg) id,
            options(nomem, nostack),
        );
    }
    id
}

#[cfg(target_arch = "x86_64")]
fn current_cpu() -> usize {
    let id: u32;
    unsafe {
        core::arch::asm!("rdtscp", out("eax") _, out("edx") _, out("ecx") id,
            options(nomem, nostack));
    }
    id as usize
}

#[cfg(target_arch = "aarch64")]
fn current_cpu() -> usize {
    let id;
    unsafe {
        core::arch::asm!("mrs {id}, tpidrro_el0", id = out(reg) id, options(nomem, nostack));
    }
    id
}

#[cfg(any(target_arch = "x86", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
fn current_cpu() -> usize {
    let fd = syscall::open(c"/dev/smpstat".as_ptr().cast(), syscall::OREAD);
    check(fd >= 0, "open scheduler status");
    let mut buf = [0u8; 32];
    let count = syscall::read(fd, buf.as_mut_ptr(), buf.len());
    syscall::close(fd);
    check(count > 0, "read scheduler status");
    core::str::from_utf8(&buf[..count as usize]).ok()
        .and_then(|text| text.split_once('\n'))
        .and_then(|(line, _)| line.strip_prefix("cpu "))
        .and_then(|id| id.trim().parse().ok())
        .unwrap_or_else(|| syscall::exits("invalid scheduler CPU status"))
}

#[cfg(any(target_arch = "x86", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
fn check_smp_control() -> ! {
    check(ctl(syscall::getpid(), b"wired 0"), "wire process controller to CPU 0");
    let base = attach_segment(5, 0, SEGMENT_PAGE);
    let progress = unsafe { AtomicUsize::from_ptr(base as *mut usize) };
    progress.store(0, Ordering::Relaxed);
    let child = syscall::fork();
    check(child >= 0, "fork remote process control target");
    if child == 0 {
        check(ctl(syscall::getpid(), b"wired 1") && current_cpu() == 1,
            "run the process control target on CPU 1");
        loop {
            progress.fetch_add(1, Ordering::Relaxed);
            core::hint::spin_loop();
        }
    }
    let wait_for_progress = |previous| {
        let deadline = syscall::time(1) + 2_000;
        while progress.load(Ordering::Relaxed) == previous {
            check(syscall::time(1) < deadline, "remote process makes progress");
            syscall::sleep_ms(1);
        }
    };
    wait_for_progress(0);
    check(ctl(child, b"stop"), "stop a CPU-bound process on a remote CPU");
    let stopped = progress.load(Ordering::Relaxed);
    syscall::sleep_ms(30);
    check(progress.load(Ordering::Relaxed) == stopped, "remote process remained stopped");
    check(ctl(child, b"start"), "restart remote process");
    wait_for_progress(stopped);
    check(ctl(child, b"kill") && syscall::wait(child as i32) > 0, "kill and reap remote process");
    cmd::outln("smp-control-ok");
    syscall::exit(0)
}

#[cfg(any(target_arch = "x86", target_arch = "mips64", target_arch = "x86_64", target_arch = "aarch64",
    target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
fn check_smp(cpus: usize) -> ! {
    check((1..=SMP_CPU_LIMIT).contains(&cpus), "invalid SMP test CPU count");
    let mut pipe = [-1; 2];
    check(syscall::pipe(&mut pipe) == 0, "create SMP results pipe");
    // Leave room for the shell and other processes even at the maximum CPU count.
    const BATCH_SIZE: usize = 32;
    let mut children = [0; BATCH_SIZE];
    for start in (0..cpus).step_by(BATCH_SIZE) {
        let end = (start + BATCH_SIZE).min(cpus);
        let batch = &mut children[..end - start];
        for (cpu, slot) in (start..end).zip(batch.iter_mut()) {
            let pid = syscall::fork();
            check(pid >= 0, "fork SMP worker");
            if pid == 0 {
                let before = syscall::time(1);
                check(wire_current_cpu(cpu), "wire SMP worker");
                check(current_cpu() == cpu, "execute user code on requested CPU");
                check(syscall::sleep_ms(20) == 0 && syscall::time(1) >= before + 20,
                    "keep monotonic time after migration");
                check(current_cpu() == cpu, "stay wired after blocking");
                check(syscall::write(i64::from(pipe[1]), &[cpu as u8] as *const u8, 1) == 1,
                    "report SMP worker result");
                syscall::exit(0);
            }
            *slot = pid;
        }
        let mut seen = [false; BATCH_SIZE];
        for pid in batch {
            // Wait before reading so an unsuccessful worker cannot hang the test.
            check(syscall::wait(*pid as i32) == 0, "reap SMP worker");
            let mut id = 0;
            check(syscall::read(i64::from(pipe[0]), &mut id, 1) == 1, "receive SMP worker result");
            let cpu = usize::from(id);
            check((start..end).contains(&cpu) && !seen[cpu - start], "all CPUs execute user code");
            seen[cpu - start] = true;
        }
    }
    syscall::close(i64::from(pipe[1]));
    syscall::close(i64::from(pipe[0]));
    cmd::outln("smp-smoke-ok");
    syscall::exit(0)
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64",
    target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
fn wait_smp_thread_phase(progress: &AtomicUsize, phase: usize) {
    let deadline = syscall::time(1) + 5_000;
    while progress.load(Ordering::Acquire) < phase {
        check(syscall::time(1) < deadline, "SMP thread rendezvous timed out");
        core::hint::spin_loop();
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64",
    target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
extern "C" fn smp_thread_entry(argument: usize) {
    let cpu = argument & (SEGMENT_PAGE as usize - 1);
    let page = (argument - cpu) as *const u8;
    let progress = unsafe { AtomicUsize::from_ptr(page.add(SEGMENT_PAGE as usize).cast_mut().cast()) };
    check(wire_current_cpu(cpu) && current_cpu() == cpu, "wire shared-address-space thread");
    set_fp_marker(0x3ff0_0000_0000_0031);
    check(unsafe { page.read_volatile() } == 0x72, "warm remote thread's TLB");
    progress.store(1, Ordering::Release);
    wait_smp_thread_phase(progress, 2);
    check(unsafe { page.read_volatile() } == 0, "thread reloads freed page from shared root");

    let private = attach_segment(3, 0, 2 * SEGMENT_PAGE);
    let first = private as *mut u8;
    let second = (private + SEGMENT_PAGE) as *mut u8;
    unsafe { first.write_volatile(0x53); second.write_volatile(0x29); }
    let published = unsafe { AtomicUsize::from_ptr((progress as *const AtomicUsize).add(1).cast_mut().cast()) };
    published.store(private as usize, Ordering::Relaxed);
    progress.store(3, Ordering::Release);
    wait_smp_thread_phase(progress, 4);
    unsafe { first.write_volatile(0x76); }
    progress.store(5, Ordering::Release);
    wait_smp_thread_phase(progress, 6);
    check(unsafe { first.read_volatile() == 0 && second.read_volatile() == 0 },
        "thread sees segment shrink, regrowth, and page release from its peer");
    check(unsafe { syscall::syscall1(syscall::SYS_SEGDETACH, private) } == 0, "detach segment from the remote thread");
    check(syscall::sleep_ms(20) == 0 && current_cpu() == cpu, "resume blocked thread on its wired CPU");
    check(fp_marker() == 0x3ff0_0000_0000_0031, "remote thread retains floating-point registers");
    syscall::threadexit(37);
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64",
    target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
fn check_smp_threads(cpu: usize) -> ! {
    check((1..SMP_CPU_LIMIT).contains(&cpu), "invalid SMP thread target");
    check(ctl(syscall::getpid(), b"wired 0") && current_cpu() == 0, "wire thread group leader");
    let base = attach_segment(5, 0, 2 * SEGMENT_PAGE);
    let progress = unsafe { AtomicUsize::from_ptr((base + SEGMENT_PAGE) as *mut usize) };
    unsafe { (base as *mut u8).write_volatile(0x72) };
    let child = syscall::fork();
    check(child >= 0, "fork the shared page invalidator");
    if child == 0 {
        check(ctl(syscall::getpid(), b"wired 0"), "wire the shared page invalidator");
        wait_smp_thread_phase(progress, 1);
        check(unsafe { syscall::syscall2(syscall::SYS_SEGFREE, base, SEGMENT_PAGE) } == 0,
            "free the page mapped by another process and its running thread");
        progress.store(2, Ordering::Release);
        syscall::exit(0);
    }
    let stack = unsafe { &mut (*core::ptr::addr_of_mut!(SMOKE_THREAD_STACK)).0 };
    set_fp_marker(0x3ff0_0000_0000_002a);
    let tid = syscall::threadcreate(smp_thread_entry, base as usize | cpu, stack);
    check(tid > 0, "create shared-address-space SMP thread");
    check(syscall::wait(child as i32) == 0, "reap the shared page invalidator");
    wait_smp_thread_phase(progress, 3);
    let code = smp_thread_entry as *const () as u64;
    check(unsafe { syscall::syscall2(syscall::SYS_SEGFLUSH, code, 1) } == 0,
        "synchronize instructions while a remote thread uses the shared address space");
    let published = unsafe { AtomicUsize::from_ptr((base + SEGMENT_PAGE + core::mem::size_of::<usize>() as u64) as *mut usize) };
    let private = published.load(Ordering::Relaxed) as u64;
    let first = private as *mut u8;
    check(unsafe { first.read_volatile() } == 0x53, "see the segment attached by the remote thread");
    let snapshot = syscall::fork();
    check(snapshot >= 0, "fork while another CPU is using a private segment");
    if snapshot == 0 {
        wait_smp_thread_phase(progress, 5);
        check(unsafe { first.read_volatile() } == 0x53, "remote thread's COW write preserves the snapshot");
        unsafe { first.write_volatile(0xc4); }
        syscall::exit(0);
    }
    progress.store(4, Ordering::Release);
    check(syscall::wait(snapshot as i32) == 0 && unsafe { first.read_volatile() } == 0x76,
        "preserve the thread's write after the snapshot modifies its own copy");
    check(unsafe { syscall::syscall2(syscall::SYS_SEGBRK, private, private + SEGMENT_PAGE) } == 0
        && unsafe { syscall::syscall2(syscall::SYS_SEGBRK, private, private + 2 * SEGMENT_PAGE) } == 0
        && unsafe { syscall::syscall2(syscall::SYS_SEGFREE, private, SEGMENT_PAGE) } == 0,
        "change a live thread group's segment from its leader");
    progress.store(6, Ordering::Release);
    check(syscall::threadwait(tid) == 37, "join remote thread and receive its status");
    check(unsafe { syscall::syscall2(syscall::SYS_SEGFLUSH, private, SEGMENT_PAGE) } < 0,
        "remove the remote thread's detached segment from the leader");
    check(fp_marker() == 0x3ff0_0000_0000_002a, "leader retains a distinct floating-point context");
    cmd::outln("threads-smp-ok");
    syscall::exit(0)
}

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    match cmd::arg(argc as usize, argv as *const *const u8, 1) {
        Some("console-colors") => {
            cmd::out(b"\x1b[0m\x1b[2J\x1b[H\x1b[31;46mMMMM\x1b[0;104m    \x1b[m");
            cmd::out(b"\x1b[2;1H\x1b[48;5;27m    \x1b[m\x1b[3;1H\x1b[48;2;18;");
            cmd::out(b"52;86m    \x1b[m\x1b[4;1H\x1b[38:2::17:34:51;7m    \x1b[0m");
            cmd::out(b"\x1b[5;1H\x1b(0\x1b[38;2;118;185;92mlq\x1b[16bk\x1b(B\x1b[m");
            cmd::out(b"\x1b[3;1H\x1b[6;1H");
            syscall::exit(0);
        }
        Some("random") => match cmd::arg(argc as usize, argv as *const *const u8, 2) {
            Some("ready") => check_random(true),
            Some("unseeded") => check_random(false),
            _ => syscall::exits("usage: procsmoke random ready|unseeded"),
        },
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "sparc64", target_arch = "powerpc64"))]
        Some("usb-keyboard") => {
            let path = cmd::arg(argc as usize, argv as *const *const u8, 2).expect("USB HID path");
            let rounds = cmd::arg(argc as usize, argv as *const *const u8, 3)
                .and_then(cmd::parse_u64).unwrap_or(1);
            check_usb_keyboard(path, rounds);
            syscall::exit(0);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "sparc64", target_arch = "powerpc64"))]
        Some("usb-mouse") => {
            let path = cmd::arg(argc as usize, argv as *const *const u8, 2).expect("USB HID path");
            check_usb_mouse(path);
            syscall::exit(0);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "sparc64", target_arch = "powerpc64"))]
        Some("usb-serial") => {
            let path = cmd::arg(argc as usize, argv as *const *const u8, 2).expect("USB serial path");
            check_usb_serial(path);
            syscall::exit(0);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "sparc64", target_arch = "powerpc64"))]
        Some("usb-disk") => {
            let path = cmd::arg(argc as usize, argv as *const *const u8, 2).expect("USB media path");
            let mode = cmd::arg(argc as usize, argv as *const *const u8, 3).expect("USB media mode");
            let other_lun = cmd::arg(argc as usize, argv as *const *const u8, 4);
            check_usb_disk(path, mode, other_lun);
            syscall::exit(0);
        }
        #[cfg(target_arch = "x86_64")]
        Some("ac97-playback") => {
            check_ac97(true);
            syscall::exit(0);
        }
        #[cfg(target_arch = "x86_64")]
        Some("ac97-capture") => {
            check_ac97(false);
            syscall::exit(0);
        }
        Some(mode @ ("frame-pressure" | "init-recovery-pressure")) => {
            let memory_mib = cmd::arg(argc as usize, argv as *const *const u8, 2)
                .and_then(cmd::parse_u64).unwrap_or(0);
            check(matches!(memory_mib, 256 | 512), "frame pressure requires 256 or 512 MiB");
            if mode == "init-recovery-pressure" {
                check_init_recovery_pressure(memory_mib);
            } else {
                check_frame_pressure(memory_mib);
            }
            syscall::exit(0);
        }
        Some("external-mount-reads") => check_external_mount_reads(),
        Some("segments") => {
            check_segments();
            cmd::outln("segments-smoke-ok");
            syscall::exit(0);
        }
        Some("elf-break") => {
            check_elf_break();
            cmd::outln("elf-break-ok");
            syscall::exit(0);
        }
        Some("fork-cow") => {
            check_fork_cow();
            cmd::outln("fork-cow-ok");
            syscall::exit(0);
        }
        Some("file-segments") => {
            let path = if argc == 3 {
                unsafe { *(argv as *const *const u8).add(2) }
            } else {
                c"/tmp/procsmoke-segfile".as_ptr().cast()
            };
            check_file_segments(path);
            cmd::outln("file-segments-ok");
            syscall::exit(0);
        }
        Some("swap-pressure") => {
            let memory_mib = cmd::arg(argc as usize, argv as *const *const u8, 2)
                .and_then(cmd::parse_u64).unwrap_or(0);
            check((64..=512).contains(&memory_mib), "swap pressure requires 64 to 512 MiB");
            check_swap_pressure(memory_mib);
            cmd::outln("swap-pressure-ok");
            syscall::exit(0);
        }
        #[cfg(target_arch = "loongarch64")]
        Some("segment-nx") => {
            check_segment_nx();
            cmd::outln("segment-nx-smoke-ok");
            syscall::exit(0);
        }
        Some("segment-after-exec") => {
            let base = cmd::arg(argc as usize, argv as *const *const u8, 2)
                .and_then(|address| u64::from_str_radix(address, 16).ok())
                .unwrap_or_else(|| syscall::exits("missing segment test address"));
            check(unsafe { syscall::syscall2(syscall::SYS_SEGFLUSH, base, SEGMENT_PAGE) } == -10,
                "exec removes close-on-exec segment metadata");
            check(attach_segment(3, base, SEGMENT_PAGE) == base
                && unsafe { (base as *const u8).read_volatile() } == 0,
                "exec allows the previous segment address to be reused without exposing old contents");
            syscall::exit(0);
        }
        #[cfg(any(target_arch = "x86", target_arch = "mips64", target_arch = "x86_64", target_arch = "aarch64",
            target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
        Some("segments-smp") => {
            let target = cmd::arg(argc as usize, argv as *const *const u8, 2)
                .map(|arg| arg.parse().unwrap_or(0)).unwrap_or(1);
            check_shared_segment_shootdown(target);
            cmd::outln("segments-smp-smoke-ok");
            syscall::exit(0);
        }
        #[cfg(any(target_arch = "x86", target_arch = "mips64", target_arch = "x86_64", target_arch = "aarch64",
            target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
        Some("smp") => check_smp(cmd::arg(argc as usize, argv as *const *const u8, 2)
            .and_then(|arg| arg.parse().ok()).unwrap_or(0)),
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64",
            target_arch = "riscv64", target_arch = "loongarch64", target_arch = "mips64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
        Some("threads-smp") => check_smp_threads(cmd::arg(argc as usize, argv as *const *const u8, 2)
            .and_then(|arg| arg.parse().ok()).unwrap_or(0)),
        #[cfg(any(target_arch = "x86", target_arch = "aarch64", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "sparc64"))]
        Some("smp-control") => check_smp_control(),
        #[cfg(target_arch = "x86_64")]
        Some("tlb") => {
            check(ctl(syscall::getpid(), b"wired 0"), "wire the TLB test to CPU 0");
            let path = b"/tmp/native/native-smoke\0";
            let args = [path.as_ptr(), b"tlbs\0".as_ptr(), core::ptr::null()];
            syscall::exec(path.as_ptr(), args.as_ptr());
            syscall::exits("exec native TLB test failed");
        }
        Some("hang-again") => exec_self(b"hang-done\0"),
        Some("hang-done") => exec_self(b"exit\0"),
        Some("exit") => syscall::exit(0),
        #[cfg(target_arch = "powerpc")]
        Some("ppc32") => {
            check_bad_syscall_buffers();
            check_powerpc_permissions();
            check_async_notes();
            check_text_execution();
            check_fpregs();
            cmd::outln("ppc32 process checks passed");
            syscall::exit(0);
        }
        #[cfg(target_arch = "powerpc64")]
        Some("power64") => {
            check_bad_syscall_buffers();
            check_powerpc_permissions();
            check_async_notes();
            check_text_execution();
            check_fpregs();
            cmd::outln("power64 process checks passed");
            syscall::exit(0);
        }
        #[cfg(target_arch = "sparc64")]
        Some("sparc64") => {
            check_bad_syscall_buffers();
            check_sparc64_permissions();
            check_async_notes();
            check_text_execution();
            check_fpregs();
            cmd::outln("sparc64 process checks passed");
            syscall::exit(0);
        }
        Some("errstr") => check_errstr(),
        Some("passwords") => check_passwords(),
        Some("clock") => check_clock(),
        Some("pci") => {
            let args = argv as *const *const u8;
            let address = cmd::arg(argc as usize, args, 2);
            let class = cmd::arg(argc as usize, args, 3);
            check_pci(address.unwrap_or("0.0.0"), class.unwrap_or("06.00.00"), address.is_some());
            cmd::outln("pci-smoke-ok");
            syscall::exit(0);
        }
        Some("fs-image-tail") if argc == 3 => check_image_tail(unsafe { *(argv as *const *const u8).add(2) }),
        Some("fat32-write") if argc == 3 => check_fat32_write(unsafe { *(argv as *const *const u8).add(2) }),
        Some("sd-io") if argc == 5 || argc == 6 => {
            let start = cmd::arg(argc as usize, argv as *const *const u8, 4)
                .and_then(|arg| arg.parse::<u64>().ok()).unwrap_or(0);
            let sector = if argc == 6 {
                cmd::arg(argc as usize, argv as *const *const u8, 5)
                    .and_then(|arg| arg.parse::<usize>().ok()).unwrap_or(0)
            } else { 512 };
            let paths = argv as *const *const u8;
            check_sd_io(unsafe { *paths.add(2) }, unsafe { *paths.add(3) }, start, sector);
        }
        #[cfg(target_arch = "sparc64")]
        Some("ata") => {
            check_ata();
            cmd::outln("ata-smoke-ok");
            syscall::exit(0);
        }
        Some("rendezvous") => check_rendezvous(),
        Some("threads") => check_threads(),
        Some("affinity") => {
            let pid = syscall::getpid();
            check(ctl(pid, b"wired 0"), "bind to the boot CPU");
            check(!ctl(pid, b"wired 2147483647"), "reject an out-of-range CPU");
            check(ctl(pid, b"wired -1"), "clear the CPU binding");
            cmd::outln("affinity-smoke-ok");
            syscall::exit(0);
        }
        Some("ipc-runtime") => check_ipc_runtime(),
        Some("semaphore") => check_semaphore(),
        Some("bad-exec") if argc == 3 => check_bad_exec(unsafe { *(argv as *const *const u8).add(2) }),
        Some("pipe") => check_pipes(),
        Some("pipe-mount") => check_pipe_mount(),
        Some("pipe-mux-budget") => check_pipe_mux_budget(),
        Some("exportfs") => check_exportfs(),
        Some("exportfs-pipe-io") => check_exportfs_pipe_io(),
        Some("exportfs-mount") => check_exportfs_mount(),
        Some("private-exportfs-mount") => check_private_exportfs_mount(),
        Some("ramfs-mount") => check_ramfs_mount(),
        Some("ramfs-dependencies") => check_ramfs_dependencies(),
        Some("ramfs-persistent") if argc == 3 || argc == 4 => {
            let argv = argv as *const *const u8;
            check_ramfs_supervised(unsafe { *argv.add(2) }, argc == 4)
        }
        Some("network-budget") => check_network_budget(),
        Some("network-pending") => check_network_pending(),
        Some("network-connect-cancel") => check_tcp_connect_cancel(),
        Some("note-groups") => {
            check_note_groups();
            cmd::outln("note-groups-ok");
            syscall::exit(0);
        }
        Some("retired-proc-files") => {
            check_retired_proc_files();
            cmd::outln("retired-proc-files-ok");
            syscall::exit(0);
        }
        Some("readlink") if argc == 4 => {
            let argv = argv as *const *const u8;
            let path = unsafe { *argv.add(2) };
            let expected = cmd::arg(argc as usize, argv, 3).unwrap().as_bytes();
            let mut target = [0; 128];
            let count = syscall::readlink(path, &mut target);
            check(count >= 0 && target.get(..count as usize) == Some(expected),
                "read back the exact symlink target");
            cmd::outln("readlink-smoke-ok");
            syscall::exit(0);
        }
        Some("private-exec") => {
            check(ctl(syscall::getpid(), b"nohang"), "open own ctl after exec");
            syscall::exit(0);
        }
        Some("close-on-exec") => {
            let [flagged, created, ordinary] = [2, 3, 4].map(|index| {
                cmd::arg(argc as usize, argv as *const *const u8, index)
                    .and_then(|arg| arg.parse::<i64>().ok()).unwrap_or(-1)
            });
            check(flagged >= 0 && created >= 0 && ordinary >= 0
                && syscall::close(flagged) < 0 && syscall::close(created) < 0
                && syscall::close(ordinary) == 0 && syscall::close(70) == 0 && syscall::close(71) == 0,
                "exec closes marked originals and preserves their duplicates");
            let envp = unsafe { (argv as *const *const u8).add(argc as usize + 1) };
            let environment = unsafe { *envp };
            check(!environment.is_null() && unsafe { core::ffi::CStr::from_ptr(environment.cast()) } == c"PROCSMOKE=exec-stack"
                && unsafe { (*envp.add(1)).is_null() }, "environment vector follows the argument vector");
            let aux = unsafe { core::slice::from_raw_parts(envp.add(2).cast::<usize>(), 6) };
            let page_size = if cfg!(target_arch = "sparc64") { 8192 } else { 4096 };
            check(aux[..3] == [6, page_size, 9] && aux[3] != 0 && aux[4..] == [0, 0],
                "auxiliary vector follows the environment vector");
            syscall::exit(0);
        }
        Some("descriptor-exec") => {
            check_close_on_exec();
            cmd::outln("descriptor-exec-smoke-ok");
            syscall::exit(0);
        }
        Some("proc-descriptors") => {
            check_proc_descriptors();
            cmd::outln("proc-descriptors-smoke-ok");
            syscall::exit(0);
        }
        Some("mount-cache") => check_mount_cache(),
        Some("full-fd-open") => check_open_without_free_fd(),
        Some("mount-errors") => check_mount_errors(),
        Some("mount-io") => check_mount_io(),
        Some("mount-mutations") => check_mount_mutations(),
        Some("mount-parallel") => check_mount_parallel(false),
        Some("mount-disconnect") => check_mount_parallel(true),
        Some("mount-union") => check_mount_union(),
        Some("crash-snapshot") => {
            check_broken_child(unmapped_load, b"sys: trap: fault read addr=", true);
            cmd::outln("crash snapshot verified");
            syscall::exit(0);
        }
        _ => {}
    }
    check_descriptors(0);
    check_descriptors(RFFDG);
    check_descriptors(RFCFDG);
    check_close_on_exec();
    check_await();
    check_proc_wait();
    check_registers();
    check_fpregs();
    check_text_execution();
    check_local_directories();
    check_saved_note();
    check_fault_notes();
    check_bad_syscall_buffers();
    check_async_notes();
    check_note_groups();
    check_waitstop_note();
    check_hang();
    check_profile();
    check_trace();
    check_process_memory();
    check_scheduling_controls();
    check_edf();
    check_edf_notes_and_extra();
    check_orphan();
    check_srv_close_on_exit();
    check_detached_children();
    check_private_exec();
    syscall::write_all(1, b"proc-smoke-ok\n");
    syscall::exit(0)
}
