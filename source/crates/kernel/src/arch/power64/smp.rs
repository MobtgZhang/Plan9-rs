use core::sync::atomic::{AtomicU8, Ordering};
use plan9_arch::power64::{cpu, timer};
use plan9_bootfs::handoff::PseriesCpus;

use crate::smp::{CPUS_ONLINE, CPU_COUNT};

const MAX_CPUS: usize = cpu::MAX_CPUS;
const STACK_SIZE: usize = 128 * 1024;
const OFFLINE: u8 = 0;
const STARTING: u8 = 1;
const ONLINE: u8 = 2;

#[repr(align(16))]
struct Stack([u8; STACK_SIZE]);

#[repr(C)]
#[derive(Clone, Copy)]
struct BootRecord {
    stack: u64,
    trap_top: u64,
    cpu: u64,
}

static mut STACKS: [Stack; MAX_CPUS - 1] = [const { Stack([0; STACK_SIZE]) }; MAX_CPUS - 1];
static mut RECORDS: [BootRecord; MAX_CPUS - 1] =
    [BootRecord { stack: 0, trap_top: 0, cpu: 0 }; MAX_CPUS - 1];
static STATE: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(OFFLINE) }; MAX_CPUS];

pub(super) fn current_cpu() -> usize {
    cpu::cpu_id()
}

pub(super) fn is_online(id: usize) -> bool {
    STATE.get(id).is_some_and(|state| state.load(Ordering::Acquire) == ONLINE)
}

pub(crate) fn idle(now: u64) {
    while timer::ms_since_boot() == now {
        core::hint::spin_loop();
    }
}

pub(crate) fn stack_range(id: usize) -> core::ops::Range<usize> {
    let start = unsafe { (&raw const STACKS[id - 1].0) as usize };
    start..start + STACK_SIZE
}

/// RTAS reports a stopped processor as 0 and the boot processor as 2.
fn stopped_state(token: u32, server: u32) -> Option<u32> {
    let mut packet = [token, 1, 2, server, u32::MAX, u32::MAX];
    (unsafe { plan9_arch::power64::qemu_rtas(packet.as_mut_ptr()) } && packet[4] == 0)
        .then_some(packet[5])
}

pub(crate) fn start_scheduling(cpus: Option<&PseriesCpus>) {
    cpu::disable_interrupts();
    crate::smp::enter_kernel();
    STATE[0].store(ONLINE, Ordering::Release);
    let Some(cpus) = cpus else { return };

    let mut stopped = [0; MAX_CPUS - 1];
    let mut count = 0;
    for &server in cpus.servers() {
        if stopped_state(cpus.stopped_state, server) == Some(0) {
            if let Some(slot) = stopped.get_mut(count) {
                *slot = server;
                count += 1;
            }
        }
    }
    CPU_COUNT.store(count + 1, Ordering::Release);
    for (index, &server) in stopped[..count].iter().enumerate() {
        let id = index + 1;
        STATE[id].store(STARTING, Ordering::Release);
        if !start_cpu(cpus.start, server, id) {
            STATE[id].store(OFFLINE, Ordering::Release);
        }
    }

    let start = timer::ms_since_boot();
    while STATE[1..count + 1].iter().any(|state| state.load(Ordering::Acquire) == STARTING)
        && timer::ms_since_boot().wrapping_sub(start) < 2_000
    {
        core::hint::spin_loop();
    }
    let mut online = 1;
    for (id, state) in STATE.iter().enumerate().take(count + 1).skip(1) {
        let _ = state.compare_exchange(STARTING, OFFLINE, Ordering::AcqRel, Ordering::Acquire);
        let started = is_online(id);
        online += usize::from(started);
        crate::serial::put_bytes(b"[smp] cpu ");
        crate::serial::put_hex_u32(id as u32);
        crate::serial::put_bytes(if started { b" online\n" } else { b" startup failed\n" });
    }
    CPUS_ONLINE.store(online, Ordering::Release);
}

fn start_cpu(token: u32, server: u32, id: usize) -> bool {
    unsafe extern "C" { static power64_secondary_entry: u8; }
    let trap_top = crate::power64::trap_stack_top(stack_range(id).end);
    let record = unsafe { &raw mut RECORDS[id - 1] };
    let entry = &raw const power64_secondary_entry as u32;
    unsafe {
        record.write(BootRecord { stack: trap_top as u64, trap_top: trap_top as u64, cpu: id as u64 });
    }
    cpu::sync();
    let mut packet = [token, 3, 1, server, entry, record as u32, u32::MAX];
    unsafe { plan9_arch::power64::qemu_rtas(packet.as_mut_ptr()) && packet[6] == 0 }
}

#[no_mangle]
unsafe extern "C" fn power64_secondary(id: usize, trap_top: u64) -> ! {
    cpu::set_cpu_id(id);
    cpu::write_spr::<272>(trap_top);
    cpu::enable_fpu();
    timer::init_timer();
    if STATE[id].compare_exchange(STARTING, ONLINE, Ordering::AcqRel, Ordering::Acquire).is_err() {
        crate::entry::hlt_loop();
    }
    crate::smp::enter_kernel();
    crate::syscall::resume_next(None)
}
