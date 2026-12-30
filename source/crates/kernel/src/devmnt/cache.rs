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
        let source = self.ranges[index].slice(key, offset, count)?;
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(source.len()).ok()?;
        bytes.extend_from_slice(source);
        let range = self.ranges.remove(index)?;
        self.ranges.push_back(range);
        Some(bytes)
    }

    pub(super) fn remember(&mut self, generation: Option<u64>, key: CacheKey, offset: u64, bytes: &[u8]) {
        if generation.is_none() || generation != self.generation()
            || bytes.is_empty() || bytes.len() > MAX_BYTES
        {
            return;
        }
        let mut copy = Vec::new();
        if copy.try_reserve_exact(bytes.len()).is_err() {
            return;
        }
        copy.extend_from_slice(bytes);
        if self.ranges.len() < MAX_RANGES && self.size + copy.len() <= MAX_BYTES
            && self.ranges.try_reserve(1).is_err()
        {
            return;
        }
        while self.ranges.len() >= MAX_RANGES || self.size + bytes.len() > MAX_BYTES {
            let expired = self.ranges.pop_front().expect("cache size matches stored ranges");
            self.size -= expired.bytes.len();
        }
        self.ranges.push_back(Range { key, offset, bytes: copy });
        self.size += bytes.len();
    }
}

#[cfg(test)]
#[test_case]
fn mount_cache_heap_failure_preserves_existing_ranges() {
    let key = CacheKey { scope: 1, qid: Qid { type_: 0, vers: 0, path: 1 } };
    let mut cache = ReadCache::default();
    let generation = cache.generation();
    for allocation in 1..=2 {
        crate::heap::fail_allocation_on(allocation, || cache.remember(generation, key, 0, b"data"));
        assert!(cache.ranges.is_empty());
        assert_eq!(cache.size, 0);
    }
    cache.remember(generation, key, 0, b"data");
    let result = crate::heap::fail_allocation_on(1, || cache.read(key, 0, 4));
    assert!(result.is_none());
    assert_eq!(cache.size, 4);
    assert_eq!(cache.read(key, 0, 4).as_deref(), Some(b"data".as_slice()));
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
