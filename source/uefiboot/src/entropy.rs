use plan9_bootfs::handoff::{usable_rng_seed, RNG_SEED_SIZE};

use super::{bs_call, EfiGuid, EFI_SUCCESS, SLOT_LOCATE_PROTOCOL};

const RNG_GUID: EfiGuid = EfiGuid::new(
    0x3152bca5,
    0xeade,
    0x433d,
    [0x86, 0x2e, 0xc0, 0x1c, 0xdc, 0x29, 0x1f, 0x44],
);
const TCG2_GUID: EfiGuid = EfiGuid::new(
    0x607f766c,
    0x7455,
    0x42be,
    [0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f],
);
const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_CC_GET_RANDOM: u32 = 0x017b;

pub struct Seed(pub [u8; RNG_SEED_SIZE]);

impl Seed {
    pub fn new() -> Self {
        Self([0; RNG_SEED_SIZE])
    }
}

impl Drop for Seed {
    fn drop(&mut self) {
        clear(&mut self.0);
    }
}

fn clear(bytes: &mut [u8]) {
    for byte in bytes {
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
}

#[repr(C)]
struct RngProtocol {
    get_info: usize,
    get_rng: efi_fn!(fn(*const RngProtocol, *const EfiGuid, usize, *mut u8) -> usize),
}

#[repr(C)]
struct Tcg2Protocol {
    get_capability: usize,
    get_event_log: usize,
    hash_log_extend_event: usize,
    submit_command: efi_fn!(fn(*const Tcg2Protocol, u32, *mut u8, u32, *mut u8) -> usize),
}

fn locate<T>(guid: &EfiGuid) -> Option<core::ptr::NonNull<T>> {
    let locate: efi_fn!(fn(*const EfiGuid, *const u8, *mut *mut T) -> usize) =
        bs_call(SLOT_LOCATE_PROTOCOL);
    let mut protocol = core::ptr::null_mut();
    if locate(guid, core::ptr::null(), &mut protocol) == EFI_SUCCESS {
        core::ptr::NonNull::new(protocol)
    } else {
        None
    }
}

pub fn collect(seed: &mut Seed) -> Option<&'static str> {
    if let Some(protocol) = locate::<RngProtocol>(&RNG_GUID) {
        let get_rng = unsafe { protocol.as_ref().get_rng };
        if get_rng(
            protocol.as_ptr(),
            core::ptr::null(),
            seed.0.len(),
            seed.0.as_mut_ptr(),
        ) == EFI_SUCCESS
            && usable_rng_seed(&seed.0)
        {
            return Some("EFI RNG");
        }
    }

    // TPM2 is available through the firmware on systems with a discrete TPM
    // or firmware TPM, including platforms with no EFI RNG protocol.
    clear(&mut seed.0);
    if tpm_random(seed) && usable_rng_seed(&seed.0) {
        return Some("TPM2");
    }
    clear(&mut seed.0);
    None
}

fn tpm_random(seed: &mut Seed) -> bool {
    let Some(protocol) = locate::<Tcg2Protocol>(&TCG2_GUID) else {
        return false;
    };
    let submit = unsafe { protocol.as_ref().submit_command };
    let stall: efi_fn!(fn(usize) -> usize) = bs_call(super::SLOT_STALL);
    let mut filled = 0;
    let mut retries = 0;
    while filled < seed.0.len() {
        let mut command = [0u8; 12];
        command[..2].copy_from_slice(&TPM_ST_NO_SESSIONS.to_be_bytes());
        let size = command.len() as u32;
        command[2..6].copy_from_slice(&size.to_be_bytes());
        command[6..10].copy_from_slice(&TPM_CC_GET_RANDOM.to_be_bytes());
        let remaining = seed.0.len() - filled;
        command[10..].copy_from_slice(&(remaining as u16).to_be_bytes());

        let mut response = [0; 12 + RNG_SEED_SIZE];
        let status = submit(
            protocol.as_ptr(),
            size,
            command.as_mut_ptr(),
            response.len() as u32,
            response.as_mut_ptr(),
        );
        let reply = if status == EFI_SUCCESS {
            parse_tpm_response(&response, &mut seed.0[filled..])
        } else {
            Reply::Invalid
        };
        clear(&mut response);
        match reply {
            Reply::Data(count) => {
                filled += count;
                retries = 0;
            }
            Reply::Retry if retries < 8 => {
                retries += 1;
                stall(10_000);
            }
            Reply::Retry | Reply::Invalid => return false,
        }
    }
    true
}

enum Reply {
    Data(usize),
    Retry,
    Invalid,
}

fn parse_tpm_response(response: &[u8; 12 + RNG_SEED_SIZE], output: &mut [u8]) -> Reply {
    let tag = u16::from_be_bytes([response[0], response[1]]);
    let size = u32::from_be_bytes(response[2..6].try_into().unwrap()) as usize;
    let result = u32::from_be_bytes(response[6..10].try_into().unwrap());
    if tag != TPM_ST_NO_SESSIONS || !(10..=response.len()).contains(&size) {
        return Reply::Invalid;
    }
    // TPM_RC_YIELDED, TPM_RC_TESTING, TPM_RC_RETRY
    if size == 10 && matches!(result, 0x908 | 0x90a | 0x922) {
        return Reply::Retry;
    }
    let count = u16::from_be_bytes([response[10], response[11]]) as usize;
    if result != 0 || count == 0 || count > output.len() || size != 12 + count {
        return Reply::Invalid;
    }
    output[..count].copy_from_slice(&response[12..size]);
    Reply::Data(count)
}
