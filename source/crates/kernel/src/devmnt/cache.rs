use alloc::{collections::VecDeque, sync::Arc, vec::Vec};

use super::{MountState, Qid, TCREATE, TOPEN, TREMOVE, TWRITE, TWSTAT};

const MAX_BYTES: usize = 128 * 1024;
const MAX_RANGES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct CacheKey {
    pub scope: u32,
    pub qid: Qid,
}

struct Range {
    key: CacheKey,
    offset: u64,
    bytes: Vec<u8>,
}

impl Range {
    fn slice(&self, key: CacheKey, offset: u64, count: usize) -> Option<&[u8]> {
        if self.key != key {
            return None;
        }
        let start = usize::try_from(offset.checked_sub(self.offset)?).ok()?;
        self.bytes.get(start..start.checked_add(count)?)
    }
}

#[derive(Default)]
pub(super) struct ReadCache {
    generation: u64,
    mutations: usize,
    disabled: bool,
    size: usize,
    ranges: VecDeque<Range>,
}

impl ReadCache {
    pub(super) fn generation(&self) -> Option<u64> {
        (!self.disabled && self.mutations == 0).then_some(self.generation)
    }

    pub(super) fn read(&mut self, key: CacheKey, offset: u64, count: usize) -> Option<Vec<u8>> {
        self.generation()?;
        let index = self.ranges.iter().rposition(|range| range.slice(key, offset, count).is_some())?;
        let range = self.ranges.remove(index)?;
        let bytes = range.slice(key, offset, count)?.to_vec();
        self.ranges.push_back(range);
        Some(bytes)
    }

    pub(super) fn remember(&mut self, generation: Option<u64>, key: CacheKey, offset: u64, bytes: &[u8]) {
        if generation.is_none() || generation != self.generation()
            || bytes.is_empty() || bytes.len() > MAX_BYTES
        {
            return;
        }
        while self.ranges.len() >= MAX_RANGES || self.size + bytes.len() > MAX_BYTES {
            let expired = self.ranges.pop_front().expect("cache size matches stored ranges");
            self.size -= expired.bytes.len();
        }
        self.ranges.push_back(Range { key, offset, bytes: bytes.to_vec() });
        self.size += bytes.len();
    }
}

pub(super) struct CacheMutation(Option<Arc<MountState>>);

impl CacheMutation {
    pub(super) fn for_request(state: &Arc<MountState>, kind: u8, body: &[u8]) -> Option<Self> {
        let modifies = matches!(kind, TCREATE | TREMOVE | TWRITE | TWSTAT)
            || (kind == TOPEN && body.get(4).is_some_and(|mode| mode & 0x10 != 0));
        modifies.then(|| Self::new(state))
    }

    pub(super) fn new(state: &Arc<MountState>) -> Self {
        let mut cache = state.cache.lock();
        cache.generation = cache.generation.wrapping_add(1);
        cache.mutations += 1;
        cache.ranges.clear();
        cache.size = 0;
        Self(Some(state.clone()))
    }

    pub(super) fn finish(mut self) {
        if let Some(state) = self.0.take() {
            state.cache.lock().mutations -= 1;
        }
    }
}

impl Drop for CacheMutation {
    fn drop(&mut self) {
        if let Some(state) = self.0.take() {
            let mut cache = state.cache.lock();
            cache.mutations -= 1;
            cache.disabled = true;
        }
    }
}
