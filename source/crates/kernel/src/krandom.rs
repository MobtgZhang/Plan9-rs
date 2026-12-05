use plan9_security::Csprng;
use zeroize::{Zeroize, Zeroizing};

use crate::dev::Error;

const SEED_SIZE: usize = plan9_bootfs::handoff::RNG_SEED_SIZE;
static GENERATOR: spin::Mutex<Option<Csprng>> = spin::Mutex::new(None);

pub fn init(seed: &mut [u8; SEED_SIZE]) -> bool {
    let mut generator = GENERATOR.lock();
    let accepted = generator.is_none() && seed.iter().any(|byte| *byte != 0);
    if accepted {
        *generator = Some(Csprng::new(seed));
    }
    seed.zeroize();
    accepted
}

pub fn fill(output: &mut [u8]) -> Result<(), Error> {
    if output.is_empty() {
        return Ok(());
    }
    let mut generator = GENERATOR.lock();
    if generator.is_none() {
        let mut seed = Zeroizing::new([0; SEED_SIZE]);
        hardware_seed(&mut seed)?;
        *generator = Some(Csprng::new(&seed));
    }
    generator.as_mut().ok_or(Error::Eio)?.fill(output);
    Ok(())
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
fn hardware_seed(seed: &mut [u8; SEED_SIZE]) -> Result<(), Error> {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::{__cpuid, _rdrand32_step};
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::{__cpuid, _rdrand32_step};

    if __cpuid(1).ecx & (1 << 30) == 0 {
        return Err(Error::Enotsup);
    }
    for word in seed.chunks_exact_mut(4) {
        let mut value = 0;
        if !(0..10).any(|_| unsafe { _rdrand32_step(&mut value) } == 1) {
            return Err(Error::Eio);
        }
        word.copy_from_slice(&value.to_ne_bytes());
    }
    Ok(())
}

#[cfg(target_arch = "aarch64")]
fn hardware_seed(seed: &mut [u8; SEED_SIZE]) -> Result<(), Error> {
    let features: u64;
    unsafe {
        core::arch::asm!("mrs {features}, ID_AA64ISAR0_EL1", features = out(reg) features, options(nomem, nostack, preserves_flags));
    }
    if features >> 60 == 0 {
        return Err(Error::Enotsup);
    }
    for word in seed.chunks_exact_mut(8) {
        let mut value: u64 = 0;
        if !(0..10).any(|_| {
            let success: u32;
            unsafe {
                core::arch::asm!(
                    "mrs {value}, S3_3_C2_C4_0",
                    "cset {success:w}, ne",
                    value = out(reg) value,
                    success = out(reg) success,
                    options(nomem, nostack),
                );
            }
            success != 0
        }) {
            return Err(Error::Eio);
        }
        word.copy_from_slice(&value.to_ne_bytes());
    }
    Ok(())
}

#[cfg(target_arch = "powerpc64")]
fn hardware_seed(seed: &mut [u8; SEED_SIZE]) -> Result<(), Error> {
    const H_FUNCTION: i64 = -2;
    for word in seed.chunks_exact_mut(8) {
        let value = plan9_arch::power64::random_word().map_err(|status| match status {
            H_FUNCTION => Error::Enotsup,
            _ => Error::Eio,
        })?;
        word.copy_from_slice(&value.to_ne_bytes());
    }
    Ok(())
}

#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "powerpc64",
    target_arch = "x86",
    target_arch = "x86_64"
)))]
fn hardware_seed(_seed: &mut [u8; SEED_SIZE]) -> Result<(), Error> {
    Err(Error::Enotsup)
}
