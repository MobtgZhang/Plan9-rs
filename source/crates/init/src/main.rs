//! Plan 9 init — user-mode bootstrap process. It runs entirely in ring 3,
//! only talks to the kernel via syscall, and execs `/rc/bin/rc`, respawning
//! it after exit. A failed login exec starts the rescue shell on the console.

#![no_std]
#![no_main]

use plan9_init::syscall::{
    close, dup2, exec, exit, fork, getpid, open, puts, sleep_ms, time, wait, wait_nonblock,
    write, EAGAIN, EINTR, ENOMEM, OREAD,
};

const TEMPORARY_FAILURE: i32 = 75;
const SERVICE_CHECK_MS: i64 = 10_000;

fn print(s: &str) {
    let (_, buf) = cstr(s);
    puts(buf.as_ptr());
}

fn cstr(s: &str) -> (usize, [u8; 256]) {
    let bytes = s.as_bytes();
    let mut buf = [0u8; 256];
    let n = if bytes.len() < 255 { bytes.len() } else { 255 };
    buf[..n].copy_from_slice(&bytes[..n]);
    buf[n] = 0;
    (n, buf)
}

fn write_str(fd: i64, s: &str) {
    // Copy the string into a user-stack buffer before passing it to the
    // kernel.  Static string literals live in the ELF image at a low linker
    // address, but the image is mapped at USER_BASE; passing `s.as_ptr()`
    // directly would make the kernel read unrelated kernel memory.
    let (n, buf) = cstr(s);
    write(fd, buf.as_ptr(), n);
}

fn main() -> ! {
    print("\n[init] Plan 9 from Outer Space — Rust kernel\n");
    print("[init] pid=");
    let mut pid_buf = [0u8; 16];
    let p = format_u64(getpid() as u64, &mut pid_buf);
    print(p);
    print("\n");

    // Service scripts run with their own console input. Reconcile the
    // runlevels while an inherited login can still be active.
    run_openrc("boot");
    run_openrc("default");
    let mut monitor = ServiceMonitor { pid: None, deadline: time(1).saturating_add(SERVICE_CHECK_MS) };

    // A replacement init inherits the still-running login shell. Let it
    // finish before forking another process that reads from the console.
    loop {
        if wait_for_login(0, &mut monitor) < 0 {
            break;
        }
    }

    const FIRST_RETRY_MS: u64 = 250;
    const MAX_RETRY_MS: u64 = 8_000;
    const HEALTHY_RUN_MS: i64 = 10_000;
    let mut retry_ms = FIRST_RETRY_MS;
    loop {
        let started = time(1);
        let pid = fork();
        if pid == 0 {
            let (_, login) = cstr("/rc/bin/rc");
            let (_, login_flag) = cstr("-l");
            let argv = [login.as_ptr(), login_flag.as_ptr(), core::ptr::null()];
            exec(login.as_ptr(), argv.as_ptr(), 2);

            print("[init] login shell exec failed; starting rescue shell\n");
            let (_, rescue) = cstr("/bin/rc");
            let argv = [rescue.as_ptr(), core::ptr::null()];
            exec(rescue.as_ptr(), argv.as_ptr(), 1);
            print("[init] rescue shell exec failed\n");
            exit(127);
        }
        if pid > 0 {
            let status = wait_for_login(pid as i32, &mut monitor);
            if status >= 0 {
                print("[init] rc exited with status ");
                let mut b = [0u8; 20];
                print(format_u64(status as u64, &mut b));
                print("\n");
            } else {
                print("[init] wait for rc failed\n");
            }
        } else {
            print("[init] fork failed\n");
        }
        monitor.check();
        if started >= 0 && time(1).saturating_sub(started) >= HEALTHY_RUN_MS {
            retry_ms = FIRST_RETRY_MS;
        } else {
            sleep_ms(retry_ms);
            retry_ms = (retry_ms * 2).min(MAX_RETRY_MS);
        }
    }
}

fn wait_for_login(pid: i32, monitor: &mut ServiceMonitor) -> i64 {
    loop {
        let status = wait_nonblock(pid);
        if !matches!(status, EAGAIN | EINTR) {
            return status;
        }
        monitor.check();
        sleep_ms(250);
    }
}

struct ServiceMonitor {
    pid: Option<i32>,
    deadline: i64,
}

impl ServiceMonitor {
    fn check(&mut self) {
        if let Some(pid) = self.pid {
            if matches!(wait_nonblock(pid), EAGAIN | EINTR) {
                return;
            }
            self.pid = None;
        }
        let now = time(1);
        if now >= self.deadline {
            let pid = spawn_openrc("monitor");
            self.pid = (pid > 0).then_some(pid as i32);
            self.deadline = now.saturating_add(SERVICE_CHECK_MS);
        }
    }
}

fn run_openrc(level: &str) {
    // The previous init may have left an OpenRC child holding the service
    // lock, and recovery may start just as memory pressure subsides.
    for delay in [250, 500, 1000, 2000, 4000, 0] {
        let status = run_openrc_once(level);
        if status == 0 {
            return;
        }
        if (status != i64::from(TEMPORARY_FAILURE) && !matches!(status, ENOMEM | EAGAIN)) || delay == 0 {
            break;
        }
        sleep_ms(delay);
    }
    print("[init] openrc ");
    print(level);
    print(" failed\n");
}

fn run_openrc_once(level: &str) -> i64 {
    let pid = spawn_openrc(level);
    if pid < 0 {
        return pid;
    }
    loop {
        let status = wait(pid as i32);
        if status != EINTR {
            return status;
        }
    }
}

fn spawn_openrc(level: &str) -> i64 {
    let pid = fork();
    if pid == 0 {
        let (_, null) = cstr("/dev/null");
        let fd = open(null.as_ptr(), OREAD);
        let input = if fd > 0 { dup2(fd, 0) } else { fd };
        if fd > 0 {
            close(fd);
        }
        if input < 0 {
            exit(if matches!(input, ENOMEM | EAGAIN) { TEMPORARY_FAILURE } else { 127 });
        }
        let (_, path) = cstr("/bin/openrc");
        let (_, level) = cstr(level);
        let argv = [path.as_ptr(), level.as_ptr(), core::ptr::null()];
        let result = exec(path.as_ptr(), argv.as_ptr(), 2);
        exit(if matches!(result, ENOMEM | EAGAIN) { TEMPORARY_FAILURE } else { 127 });
    }
    pid
}

fn format_u64(mut v: u64, buf: &mut [u8]) -> &str {
    if v == 0 {
        buf[0] = b'0';
        return unsafe { core::str::from_utf8_unchecked(&buf[..1]) };
    }
    let mut n = 0usize;
    let mut tmp = [0u8; 20];
    while v > 0 {
        tmp[n] = b'0' + (v % 10) as u8;
        v /= 10;
        n += 1;
    }
    for i in 0..n {
        buf[i] = tmp[n - 1 - i];
    }
    unsafe { core::str::from_utf8_unchecked(&buf[..n]) }
}

/// Simple serial writer for formatting panic messages.
struct PanicWriter;
impl core::fmt::Write for PanicWriter {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        write_str(1, s);
        Ok(())
    }
}

/// Report the error and let the kernel restart PID 1.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    write_str(1, "[user panic] ");
    if let Some(loc) = info.location() {
        write_str(1, loc.file());
        write_str(1, ":");
        let mut b = [0u8; 16];
        let s = format_u64(loc.line() as u64, &mut b);
        write_str(1, s);
    } else {
        write_str(1, "unknown");
    }
    write_str(1, " ");
    let mut out = PanicWriter;
    let _ = core::fmt::write(&mut out, format_args!("{}", info.message()));
    write_str(1, "\n");
    exit(1)
}

/// Binary entry point.
#[no_mangle]
pub extern "C" fn _start() -> ! {
    main()
}
