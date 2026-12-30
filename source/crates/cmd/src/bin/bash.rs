#![no_std]
#![no_main]

extern crate alloc;

#[path = "../rc.rs"]
mod rc;

use linked_list_allocator::LockedHeap;

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();

// Saving history can hold both the session's entries and the merged file.
const HEAP_SIZE: usize = 1024 * 1024;
static mut HEAP: [u8; HEAP_SIZE] = [0; HEAP_SIZE];

#[no_mangle]
pub extern "C" fn cmd_main(argc: u64, argv: u64) -> ! {
    unsafe {
        ALLOCATOR.lock().init(core::ptr::addr_of_mut!(HEAP).cast(), HEAP_SIZE);
    }
    cmd::syscall::exit(rc::main(argc as usize, argv as *const *const u8, true))
}
