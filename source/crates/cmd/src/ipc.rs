//! Binding of the IPC runtime to the Plan9-rs user syscall ABI.

use cmd::syscall;
pub use plan9_ipc::{exchange, thread_sleep_ms, Rendez, RendezvousError};

pub fn init() {
    plan9_ipc::install_kernel_backend(plan9_ipc::KernelBackend {
        rendezvous: |tag, value| match syscall::rendezvous(tag, value) {
            usize::MAX => Err(RendezvousError::Interrupted),
            exchanged => Ok(exchanged),
        },
        semaphore_wait: |counter, timeout| {
            let result = match timeout {
                Some(ms) => syscall::tsemacquire(counter, ms.try_into().map_err(|_| RendezvousError::InvalidArg)?),
                None => syscall::semacquire(counter, true),
            };
            match result {
                1 => Ok(()),
                0 => Err(RendezvousError::Timeout),
                error => Err(syscall_error(error)),
            }
        },
        semaphore_release: |counter| status(syscall::semrelease(counter, 1)),
        sleep: |ms| status(if ms == 0 { syscall::yield_cpu() } else { syscall::sleep_ms(ms) }),
    });
}

fn status(result: i64) -> Result<(), RendezvousError> {
    if result >= 0 { Ok(()) } else { Err(syscall_error(result)) }
}

fn syscall_error(error: i64) -> RendezvousError {
    match error {
        syscall::EINTR => RendezvousError::Interrupted,
        other => RendezvousError::System(other),
    }
}
