use plan9_common::sync::Spinlock;

use crate::dev::Error;

const SYSTEM: Usage = Usage { transports: 64, requests: 384, bytes: 3 * 1024 * 1024 };
const OWNER: Usage = Usage { transports: 16, requests: 96, bytes: 768 * 1024 };

#[derive(Clone, Copy, Default)]
struct Usage {
    transports: usize,
    requests: usize,
    bytes: usize,
}

impl Usage {
    const EMPTY: Self = Self { transports: 0, requests: 0, bytes: 0 };

    fn fits(self, charge: Self, limit: Self) -> bool {
        self.transports + charge.transports <= limit.transports
            && self.requests + charge.requests <= limit.requests
            && self.bytes + charge.bytes <= limit.bytes
    }

    fn add(&mut self, charge: Self) {
        self.transports += charge.transports;
        self.requests += charge.requests;
        self.bytes += charge.bytes;
    }

    fn release(&mut self, charge: Self) {
        self.transports -= charge.transports;
        self.requests -= charge.requests;
        self.bytes -= charge.bytes;
    }
}

struct Account {
    uid: u32,
    usage: Usage,
}

struct Budget {
    total: Usage,
    owners: [Option<Account>; SYSTEM.transports],
}

static BUDGET: Spinlock<Budget> = Spinlock::new(Budget {
    total: Usage::EMPTY,
    owners: [const { None }; SYSTEM.transports],
});

pub(super) struct Charge {
    slot: usize,
    usage: Usage,
}

impl Charge {
    pub(super) fn transport(uid: u32, reserved_bytes: usize) -> Result<Self, Error> {
        let mut budget = BUDGET.lock();
        let slot = budget.owners.iter().position(|entry| entry.as_ref().is_some_and(|owner| owner.uid == uid))
            .or_else(|| budget.owners.iter().position(Option::is_none))
            .ok_or(Error::Eagain)?;
        let usage = Usage { transports: 1, bytes: reserved_bytes, ..Usage::EMPTY };
        budget.charge(slot, uid, usage)
    }

    pub(super) fn request(&self, reply_bytes: usize) -> Result<Self, Error> {
        self.charge(Usage { requests: 1, bytes: reply_bytes, ..Usage::EMPTY })
    }

    pub(super) fn frame(&self, bytes: usize) -> Result<Self, Error> {
        self.charge(Usage { bytes, ..Usage::EMPTY })
    }

    fn charge(&self, usage: Usage) -> Result<Self, Error> {
        let mut budget = BUDGET.lock();
        let uid = budget.owners[self.slot].as_ref().expect("live 9P owner").uid;
        budget.charge(self.slot, uid, usage)
    }
}

impl Budget {
    fn charge(&mut self, slot: usize, uid: u32, usage: Usage) -> Result<Charge, Error> {
        let current = self.owners[slot].as_ref().map_or(Usage::EMPTY, |owner| owner.usage);
        if !current.fits(usage, OWNER) || !self.total.fits(usage, SYSTEM) {
            return Err(Error::Eagain);
        }
        self.total.add(usage);
        self.owners[slot].get_or_insert(Account { uid, usage: Usage::EMPTY }).usage.add(usage);
        Ok(Charge { slot, usage })
    }
}

impl Drop for Charge {
    fn drop(&mut self) {
        let mut budget = BUDGET.lock();
        budget.total.release(self.usage);
        let owner = budget.owners[self.slot].as_mut().expect("live 9P owner");
        owner.usage.release(self.usage);
        if owner.usage.transports == 0 && owner.usage.requests == 0 && owner.usage.bytes == 0 {
            budget.owners[self.slot] = None;
        }
    }
}
