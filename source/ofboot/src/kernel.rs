use core::arch::asm;
use core::ops::Range;

#[link_section = ".kernel_payload"]
static KERNEL: [u8; include_bytes!(env!("PLAN9_OF_KERNEL")).len()] = *include_bytes!(env!("PLAN9_OF_KERNEL"));
const LIMITS: Range<u64> = 0x0100_0000..0x0400_0000;
#[cfg(target_arch = "powerpc64")]
const MACHINE: u8 = 21;
#[cfg(target_arch = "sparc64")]
const MACHINE: u8 = 43;

pub(crate) fn segments() -> Option<(u64, impl Iterator<Item = Segment>)> {
    let header = KERNEL.get(..64)?;
    if header[..7] != *b"\x7fELF\x02\x02\x01" || header[16..20] != [0, 2, 0, MACHINE]
        || (MACHINE == 21 && header[48..52] != [0, 0, 0, 2]) || header[52..56] != [0, 64, 0, 56]
    {
        return None;
    }

    let entry = word(header, 24);
    let offset = usize::try_from(word(header, 32)).ok()?;
    let count = u16::from_be_bytes([header[56], header[57]]) as usize;
    let headers = KERNEL.get(offset..offset.checked_add(count * 56)?)?;
    let programs = || headers.chunks_exact(56).filter(|program| program[..4] == [0, 0, 0, 1]);
    let mut last_end = LIMITS.start;
    let mut executable_entry = false;
    for program in programs() {
        let segment = Segment::parse(program)?;
        if segment.memory.start < last_end || segment.memory.end > LIMITS.end { return None; }
        last_end = segment.memory.end;
        executable_entry |= segment.executable && (segment.memory.start..segment.memory.start + segment.data.len() as u64).contains(&entry);
    }
    executable_entry.then(|| (entry, programs().map(|program| Segment::parse(program).unwrap())))
}

pub(crate) struct Segment {
    pub(crate) memory: Range<u64>,
    data: &'static [u8],
    executable: bool,
}

impl Segment {
    fn parse(program: &[u8]) -> Option<Self> {
        let offset = usize::try_from(word(program, 8)).ok()?;
        let address = word(program, 16);
        let file_len = usize::try_from(word(program, 32)).ok()?;
        let mem_len = word(program, 40);
        if word(program, 24) != address || file_len as u64 > mem_len || mem_len == 0
            || !matches!(program[7], 5 | 6)
        {
            return None;
        }
        Some(Self {
            memory: address..address.checked_add(mem_len)?,
            data: KERNEL.get(offset..offset.checked_add(file_len)?)?,
            executable: program[7] == 5,
        })
    }

    #[cfg(target_arch = "powerpc64")]
    pub(crate) unsafe fn load(&self) {
        let destination = self.memory.start as *mut u8;
        destination.copy_from_nonoverlapping(self.data.as_ptr(), self.data.len());
        destination.add(self.data.len()).write_bytes(0, (self.memory.end - self.memory.start) as usize - self.data.len());
        if self.executable {
            let instructions = (self.memory.start..self.memory.start + self.data.len() as u64).step_by(4);
            for address in instructions.clone() {
                asm!("dcbst 0, {address}", address = in(reg) address, options(nostack));
            }
            asm!("sync", options(nostack));
            for address in instructions {
                asm!("icbi 0, {address}", address = in(reg) address, options(nostack));
            }
            asm!("sync", "isync", options(nostack));
        }
    }

    #[cfg(target_arch = "sparc64")]
    pub(crate) unsafe fn load(&self) {
        for (address, byte) in self.memory.clone().zip(self.data.iter().copied().chain(core::iter::repeat(0))) {
            asm!("stba {byte}, [{address}] 0x14", byte = in(reg) u64::from(byte),
                address = in(reg) address, options(nostack, preserves_flags));
        }
        asm!("membar #Sync", options(nostack, preserves_flags));
    }
}

fn word(bytes: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes(bytes[offset..offset + 8].try_into().unwrap())
}
