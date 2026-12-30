use plan9_bootfs::handoff::{usable_rng_seed, RNG_SEED_SIZE as SEED_SIZE};
use plan9_drivers::{network::DmaPage, pci, virtio::rng};
use plan9_security::Csprng;
use zeroize::{Zeroize, Zeroizing};

use crate::dev::Error;

const RESEED_BYTES: usize = 1024 * 1024;

struct State {
    generator: Option<Csprng>,
    firmware: bool,
    virtio: bool,
    hardware: Option<&'static str>,
    until_reseed: usize,
}

static STATE: spin::Mutex<State> = spin::Mutex::new(State {
    generator: None,
    firmware: false,
    virtio: false,
    hardware: None,
    until_reseed: RESEED_BYTES,
});

impl State {
    fn mix(&mut self, seed: &[u8; SEED_SIZE]) -> bool {
        if !usable_rng_seed(seed) {
            return false;
        }
        match self.generator.as_mut() {
            Some(generator) => generator.mix_entropy(seed),
            None => self.generator = Some(Csprng::new(seed)),
        }
        self.until_reseed = RESEED_BYTES;
        true
    }

    fn reseed_hardware(&mut self) -> bool {
        let mut seed = Zeroizing::new([0; SEED_SIZE]);
        if let Some(source) = hardware_seed(&mut seed) {
            if self.mix(&seed) {
                self.hardware = Some(source);
                return true;
            }
        }
        false
    }
}

pub fn init_firmware(seed: &mut [u8; SEED_SIZE]) -> bool {
    let mut state = STATE.lock();
    let accepted = !state.firmware && state.mix(seed);
    state.firmware |= accepted;
    seed.zeroize();
    accepted
}

pub(crate) fn init_devices() {
    init_pci();
    let mut state = STATE.lock();
    if state.reseed_hardware() {
        crate::serial::put_bytes(b"[kernel] hardware RNG initialized\n");
    }
    if state.generator.is_none() {
        crate::serial::put_bytes(b"[kernel] secure RNG unseeded; /dev/random unavailable\n");
    }
}

pub(crate) fn status() -> alloc::string::String {
    let (ready, firmware, virtio, hardware) = {
        let state = STATE.lock();
        (
            state.generator.is_some(),
            state.firmware,
            state.virtio,
            state.hardware,
        )
    };
    alloc::format!(
        "{}\nfirmware {}\nvirtio {}\nhardware {}\n",
        if ready { "ready" } else { "unseeded" },
        if firmware { "seeded" } else { "-" },
        if virtio { "seeded" } else { "-" },
        hardware.unwrap_or("-"),
    )
}

fn init_pci() {
    for device in crate::dev::pci_iter().filter(|dev| rng::matches(dev.vendor_id, dev.device_id)) {
        let Some(bars) = crate::devpci::bar_resources(&device) else {
            continue;
        };
        let Some(frame) = crate::frame_alloc::frame_alloc_zeroed() else {
            break;
        };
        #[cfg(target_arch = "sparc64")]
        let [bus] = match crate::sparc64::sabre::map_dma(&[frame]) {
            Some(addresses) => addresses,
            None => {
                let _ = crate::vm::free_frame(frame);
                break;
            }
        };
        #[cfg(target_arch = "powerpc64")]
        let Some([bus]) = crate::power64::pci::map_owned_dma([frame]) else {
            break;
        };
        #[cfg(not(any(target_arch = "sparc64", target_arch = "powerpc64")))]
        let bus = frame.as_u64();
        let page = DmaPage {
            cpu: pci::dma_address(frame.as_u64()),
            bus,
        };
        let mut entropy = Zeroizing::new([0; SEED_SIZE]);
        let result = unsafe {
            rng::seed(
                (device.bus, device.dev, device.func),
                page,
                cfg!(any(target_arch = "sparc64", target_arch = "powerpc64")),
                |base, length| crate::devpci::virtio_mmio(&bars, base, length),
                &mut entropy,
            )
        };
        if result == Err(rng::SeedError::ResetTimeout) {
            crate::serial::put_bytes(b"[kernel] virtio RNG reset timed out; DMA frame reserved\n");
            continue;
        }
        #[cfg(target_arch = "sparc64")]
        crate::sparc64::sabre::unmap_dma(&[bus]);
        #[cfg(target_arch = "powerpc64")]
        let released = crate::power64::pci::unmap_dma(&[bus]);
        #[cfg(not(target_arch = "powerpc64"))]
        let released = true;
        if released {
            let _ = crate::vm::free_frame(frame);
        }
        if let Err(error) = result {
            let message: &[u8] = match error {
                rng::SeedError::Transport => b"[kernel] virtio RNG transport unavailable\n",
                rng::SeedError::Queue => b"[kernel] virtio RNG queue unavailable\n",
                rng::SeedError::Entropy => b"[kernel] virtio RNG entropy request failed\n",
                rng::SeedError::ResetTimeout => unreachable!(),
            };
            crate::serial::put_bytes(message);
            continue;
        }
        let mut state = STATE.lock();
        if state.mix(&entropy) {
            state.virtio = true;
            crate::serial::put_bytes(b"[kernel] virtio RNG initialized\n");
            break;
        }
    }
}

pub fn fill(output: &mut [u8]) -> Result<(), Error> {
    if output.is_empty() {
        return Ok(());
    }
    let mut state = STATE.lock();
    if state.generator.is_none() || state.until_reseed == 0 {
        // If a refresh fails, keep the existing generator and retry at the
        // next interval. An unseeded system must always fail the read.
        state.until_reseed = RESEED_BYTES;
        state.reseed_hardware();
    }
    state.generator.as_mut().ok_or(Error::Eio)?.fill(output);
    state.until_reseed = state.until_reseed.saturating_sub(output.len());
    Ok(())
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn hardware_seed(seed: &mut [u8; SEED_SIZE]) -> Option<&'static str> {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::{__cpuid, __cpuid_count, _rdrand32_step, _rdseed32_step};
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{__cpuid, __cpuid_count, _rdrand32_step, _rdseed32_step};

    let max_leaf = __cpuid(0).eax;
    let mut collect = |next: unsafe fn(&mut u32) -> i32, retries| {
        let complete = seed.chunks_exact_mut(4).all(|word| {
            let mut value = Zeroizing::new(0);
            for _ in 0..retries {
                if unsafe { next(&mut value) } == 1 {
                    word.copy_from_slice(&value.to_le_bytes());
                    return true;
                }
                core::hint::spin_loop();
            }
            false
        });
        complete && usable_rng_seed(seed)
    };

    if max_leaf >= 7 && __cpuid_count(7, 0).ebx & (1 << 18) != 0 && collect(_rdseed32_step, 100) {
        Some("RDSEED")
    } else if max_leaf >= 1 && __cpuid(1).ecx & (1 << 30) != 0 && collect(_rdrand32_step, 10) {
        Some("RDRAND")
    } else {
        None
    }
}

#[cfg(target_arch = "aarch64")]
fn hardware_seed(seed: &mut [u8; SEED_SIZE]) -> Option<&'static str> {
    let features: u64;
    unsafe {
        core::arch::asm!("mrs {features}, ID_AA64ISAR0_EL1", features = out(reg) features,
            options(nomem, nostack, preserves_flags));
    }
    if features >> 60 == 0 {
        return None;
    }

    fn collect<const RESEED: bool>(seed: &mut [u8; SEED_SIZE]) -> bool {
        seed.chunks_exact_mut(8).all(|word| {
            for _ in 0..10 {
                let mut value = Zeroizing::new(0u64);
                let success: u32;
                unsafe {
                    core::arch::asm!(
                        "mrs {value}, S3_3_C2_C4_{register}",
                        "cset {success:w}, ne",
                        register = const RESEED as u8,
                        value = out(reg) *value,
                        success = out(reg) success,
                        options(nomem, nostack),
                    );
                }
                if success != 0 {
                    word.copy_from_slice(&value.to_le_bytes());
                    return true;
                }
                core::hint::spin_loop();
            }
            false
        })
    }

    if collect::<true>(seed) && usable_rng_seed(seed) {
        Some("RNDRRS")
    } else if collect::<false>(seed) && usable_rng_seed(seed) {
        Some("RNDR")
    } else {
        None
    }
}

#[cfg(target_arch = "powerpc64")]
fn hardware_seed(seed: &mut [u8; SEED_SIZE]) -> Option<&'static str> {
    for word in seed.chunks_exact_mut(8) {
        let value = Zeroizing::new(plan9_arch::power64::random_word().ok()?);
        word.copy_from_slice(&value.to_le_bytes());
    }
    Some("H_RANDOM")
}

#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "powerpc64",
    target_arch = "x86",
    target_arch = "x86_64"
)))]
fn hardware_seed(_seed: &mut [u8; SEED_SIZE]) -> Option<&'static str> {
    None
}
