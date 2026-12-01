//! Unix wall time anchored to the firmware clock at kernel startup.

use crate::plan9_arch::hal::io;
use crate::plan9_arch::hal::timer;

const NS_PER_SECOND: i64 = 1_000_000_000;
static CLOCK: crate::Spinlock<Option<Clock>> = crate::Spinlock::new(None);

struct Clock {
    anchor: Reading,
    last_tick: u64,
    last_unix_ns: i64,
    trim_ns: i64,
    trim_period_ns: u64,
}

#[derive(Clone, Copy)]
pub(crate) struct Reading {
    pub unix_ns: i64,
    pub tick: u64,
    pub frequency: u64,
    pub monotonic_ns: u64,
}

pub(crate) enum Adjustment {
    Set(i64),
    Trim { delta_ns: i64, seconds: u32 },
    Frequency(u64),
}

impl Clock {
    fn new(unix_ns: i64, tick: u64, frequency: u64) -> Self {
        Self {
            anchor: Reading { unix_ns, tick, frequency, monotonic_ns: 0 },
            last_tick: tick,
            last_unix_ns: unix_ns,
            trim_ns: 0,
            trim_period_ns: 0,
        }
    }

    fn elapsed_ns(&self, tick: u64) -> u64 {
        let ticks = tick - self.anchor.tick;
        let ns = u128::from(ticks) * NS_PER_SECOND as u128 / u128::from(self.anchor.frequency);
        u64::try_from(ns).unwrap_or(u64::MAX)
    }

    fn trim_applied_ns(&self, elapsed_ns: u64) -> i64 {
        if self.trim_period_ns == 0 {
            return 0;
        }
        let elapsed = elapsed_ns.min(self.trim_period_ns);
        (i128::from(self.trim_ns) * i128::from(elapsed) / i128::from(self.trim_period_ns)) as i64
    }

    fn sample(&mut self, tick: u64) -> Reading {
        let tick = self.last_tick.max(tick);
        let elapsed_ns = self.elapsed_ns(tick);
        let unix_ns = i128::from(self.anchor.unix_ns) + i128::from(elapsed_ns)
            + i128::from(self.trim_applied_ns(elapsed_ns));
        self.last_tick = tick;
        self.last_unix_ns = unix_ns.clamp(i128::from(self.last_unix_ns), i128::from(i64::MAX)) as i64;
        Reading {
            unix_ns: self.last_unix_ns,
            tick,
            frequency: self.anchor.frequency,
            monotonic_ns: self.anchor.monotonic_ns.saturating_add(elapsed_ns),
        }
    }

    fn adjust(&mut self, tick: u64, change: Adjustment) {
        let reading = self.sample(tick);
        let elapsed_ns = self.elapsed_ns(reading.tick);
        self.trim_ns -= self.trim_applied_ns(elapsed_ns);
        self.trim_period_ns = self.trim_period_ns.saturating_sub(elapsed_ns);
        self.anchor = reading;
        match change {
            Adjustment::Set(ns) => {
                self.anchor.unix_ns = ns;
                self.last_unix_ns = ns;
                self.trim_ns = 0;
                self.trim_period_ns = 0;
            }
            Adjustment::Trim { delta_ns, seconds } => {
                self.trim_ns = delta_ns;
                self.trim_period_ns = u64::from(seconds.max(1)) * NS_PER_SECOND as u64;
            }
            Adjustment::Frequency(frequency) => self.anchor.frequency = frequency,
        }
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn counter() -> (u64, u64) {
    (timer::counter(), timer::frequency().max(1))
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn counter() -> (u64, u64) {
    (timer::ms_since_boot(), 1000)
}

pub(crate) fn set_boot_clock(unix_ns: i64) {
    let (tick, frequency) = counter();
    *CLOCK.lock() = Some(Clock::new(unix_ns, tick, frequency));
}

fn with_clock<T>(operation: impl FnOnce(&mut Clock, u64) -> T) -> Option<T> {
    let mut clock = CLOCK.lock();
    if clock.is_none() {
        let unix_ns = fallback_unix_ns()?;
        let (tick, frequency) = counter();
        *clock = Some(Clock::new(unix_ns, tick, frequency));
    }
    Some(operation(clock.as_mut()?, counter().0))
}

pub(crate) fn read_clock() -> Option<Reading> {
    with_clock(Clock::sample)
}

pub(crate) fn adjust_clock(change: Adjustment) -> Option<()> {
    with_clock(|clock, tick| clock.adjust(tick, change))
}

// ---------------------------------------------------------------------------
// Register indices
// ---------------------------------------------------------------------------

const REG_SEC: u8 = 0x00;
const REG_MIN: u8 = 0x02;
const REG_HOUR: u8 = 0x04;
const REG_WDAY: u8 = 0x06; // 1..=7, unused
const REG_MDAY: u8 = 0x07;
const REG_MON: u8 = 0x08; // 1..=12
const REG_YEAR: u8 = 0x09;
const REG_STATUS_A: u8 = 0x0A;
const REG_STATUS_B: u8 = 0x0B;
const REG_CENTURY: u8 = 0x32;

const STATUS_B_BINARY: u8 = 0x04;
const STATUS_B_24H: u8 = 0x02;

const PORT_INDEX: u16 = 0x70;
const PORT_DATA: u16 = 0x71;

fn rtc_read(reg: u8) -> u8 {
    // Bit 7 of the index port disables NMI while reading; keep the
    // convention (0x80) used by Plan 9 and restore it afterwards.
    io::outb(PORT_INDEX, 0x80 | reg);
    let v = io::inb(PORT_DATA);
    io::outb(PORT_INDEX, 0x70); // re-enable NMI, last index = 0x70 (status A)
    v
}

/// Wait for the update-in-progress flag to clear so a read cannot straddle
/// the RTC's internal update.
fn rtc_update_in_progress() -> bool {
    io::outb(PORT_INDEX, 0x80 | REG_STATUS_A);
    let a = io::inb(PORT_DATA);
    io::outb(PORT_INDEX, 0x70);
    a & 0x80 != 0
}

fn bcd_to_bin(v: u8) -> u8 {
    (v & 0x0F) + ((v >> 4) * 10)
}

/// Read one consistent snapshot of the clock.
struct RtcTime {
    year: u32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
}

fn read_time() -> Option<RtcTime> {
    // Two reads with a stable check: keep re-reading until the values
    // settle (equivalent to waiting for UIP to be low).
    let mut prev = [0u8; 6];
    let mut cur = [0u8; 6];
    for _ in 0..100 {
        while rtc_update_in_progress() {}
        let regs = [REG_SEC, REG_MIN, REG_HOUR, REG_MDAY, REG_MON, REG_YEAR];
        for (i, r) in regs.iter().enumerate() {
            cur[i] = rtc_read(*r);
        }
        if cur == prev && cur[0] != 0xFF {
            break;
        }
        prev = cur;
    }

    let status_b = rtc_read(REG_STATUS_B);
    let bcd = status_b & STATUS_B_BINARY == 0;
    let hour_12h = status_b & STATUS_B_24H == 0;
    let pm = hour_12h && cur[2] & 0x80 != 0;
    if hour_12h {
        cur[2] &= 0x7f;
    }

    let mut vals = [0u32; 6];
    for i in 0..6 {
        vals[i] = if bcd { bcd_to_bin(cur[i]) as u32 } else { cur[i] as u32 };
    }

    // Hour: bit 7 marks PM in 12-hour mode.
    let mut hour = vals[2];
    if hour_12h {
        if pm && hour < 12 {
            hour += 12;
        } else if !pm && hour == 12 {
            hour = 0;
        }
    }

    // Century byte is optional; assume 20xx when it reads implausible.
    let century_raw = rtc_read(REG_CENTURY);
    let century = if bcd { bcd_to_bin(century_raw) as u32 } else { century_raw as u32 };
    let century = if century >= 19 && century <= 21 { century } else { 20 };

    let year = century * 100 + vals[5];
    Some(RtcTime {
        year,
        month: vals[4],
        day: vals[3],
        hour,
        min: vals[1],
        sec: vals[0],
    })
}

/// Convert a civil date to days since the Unix epoch (1970-01-01),
/// Howard Anton's day-number algorithm.
fn days_from_civil(y: u32, m: u32, d: u32) -> i64 {
    let y = y as i64 - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400; // [0, 399]
    let mp = (m as i64 + 9) % 12; // Mar=0 .. Feb=11
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn now_unix() -> Option<i64> {
    now_unix_ns().map(|ns| ns.div_euclid(NS_PER_SECOND))
}

pub(crate) fn now_unix_ns() -> Option<i64> {
    read_clock().map(|reading| reading.unix_ns)
}

fn fallback_unix_ns() -> Option<i64> {
    #[cfg(target_arch = "mips64")]
    {
        let registers = plan9_arch::mips64::mmu::mmio_phys_to_virt(0x1008_1000) as *const u32;
        let nanoseconds = unsafe {
            let low = registers.read_volatile();
            let high = registers.add(1).read_volatile();
            (u64::from(high) << 32) | u64::from(low)
        };
        i64::try_from(nanoseconds).ok()
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "mips64")))]
    {
        // No CMOS RTC on MMIO-only boards: derive a wall clock from the
        // generic timer (boot epoch, 2026-01-01) so `date` and file
        // timestamps stay monotonic and plausible.
        let boot_epoch = 1_767_225_600 * NS_PER_SECOND;
        Some(boot_epoch.saturating_add((timer::ms_since_boot() as i64).saturating_mul(1_000_000)))
    }
    #[cfg(target_arch = "x86_64")]
    {
        let t = read_time()?;
        if !(1..=12).contains(&t.month) || !(1..=31).contains(&t.day) || t.year < 2000 {
            return None;
        }
        let days = days_from_civil(t.year, t.month, t.day);
        let seconds = days * 86_400 + i64::from(t.hour) * 3600 + i64::from(t.min) * 60 + i64::from(t.sec);
        seconds.checked_mul(NS_PER_SECOND)
    }
}
