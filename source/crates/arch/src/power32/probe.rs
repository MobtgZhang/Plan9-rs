//! Reversible PowerPC 7447A supervisor, translation and syscall probe.

use core::mem::MaybeUninit;
use core::ops::Range;

use super::mmu::{HashTable, PageAccess};

include!("../../../power32-syscall.rs");

const PAGE_SIZE: u32 = 4096;
const USER_TEXT: u32 = 0x2000_0000;
const USER_DATA: u32 = 0x3000_0000;
const USER_TEXT_VSID: u32 = 0x027100;
const USER_DATA_VSID: u32 = USER_TEXT_VSID + 1;
const SUPERVISOR_VSID: u32 = USER_DATA_VSID + 1;
const TEST_SYSCALL: usize = 21;

core::arch::global_asm!(
    include_str!("probe.S"),
    user_text = const USER_TEXT,
    user_data = const USER_DATA,
    user_guard = const USER_DATA + PAGE_SIZE,
    user_text_vsid = const USER_TEXT_VSID,
    user_data_vsid = const USER_DATA_VSID,
    supervisor_vsid = const SUPERVISOR_VSID,
    test_syscall = const TEST_SYSCALL,
    user_call = sym user_call,
);

#[repr(C, align(4096))]
struct UserPage([u8; PAGE_SIZE as usize]);

static mut TABLE: MaybeUninit<HashTable> = MaybeUninit::uninit();
static mut USER_PAGE: UserPage = UserPage([0; PAGE_SIZE as usize]);

#[link_section = ".text.ppc32_probe_user.runtime"]
extern "C" fn user_call() -> i32 {
    // SAFETY: the probe maps the 4 KiB user stack for the argument block and
    // handles this one call in its local exception vector.
    let result =
        unsafe { power32_syscall(TEST_SYSCALL, [0x1234_5678_9abc_def0, 0, 0, 0, 0, 0x1234]) };
    i32::from(result != -0x1234_5678)
}

/// Verify a decrementer interrupt, `sc` return and page permissions.
///
/// # Safety
/// The caller must be in supervisor mode with one active CPU. The probe
/// temporarily replaces the low exception vectors and address translations.
/// Its linker-defined image must occupy its identity-mapped physical range.
pub unsafe fn run(frequency: u32, image: Range<u64>) -> Result<(), i32> {
    unsafe extern "C" {
        fn ppc32_platform_run(tick_interval: u32, table: *const HashTable, data: u32) -> i32;
        static ppc32_probe_user: u8;
    }
    let Ok(image_start) = u32::try_from(image.start) else {
        return Err(-1);
    };
    let text_address = (&raw const ppc32_probe_user) as u32;
    let data_address = (&raw mut USER_PAGE) as u32;
    let table = (&raw mut TABLE).cast::<HashTable>();
    let table_address = table as u32;
    for (address, size) in [
        (text_address, PAGE_SIZE as usize),
        (data_address, PAGE_SIZE as usize),
        (table_address, size_of::<HashTable>()),
    ] {
        if u64::from(address) < image.start || u64::from(address) + size as u64 > image.end {
            return Err(-1);
        }
    }
    // SAFETY: the probe exclusively owns aligned static storage. Zeroed HPT
    // entries are invalid and the table stays alive until firmware state is restored.
    let table = unsafe {
        table.write_bytes(0, 1);
        &mut *table
    };
    if !table.insert(
        USER_TEXT_VSID,
        USER_TEXT,
        text_address,
        PageAccess::UserReadOnly,
    ) || !table.insert(
        USER_DATA_VSID,
        USER_DATA,
        data_address,
        PageAccess::UserReadWrite,
    ) || !table.insert(
        SUPERVISOR_VSID,
        image_start,
        image_start,
        PageAccess::Supervisor,
    ) {
        return Err(-1);
    }
    // SAFETY: the caller established the probe's execution mode and image layout.
    match unsafe { ppc32_platform_run(frequency.div_ceil(1000), table, data_address) } {
        0 => Ok(()),
        error => Err(error),
    }
}
