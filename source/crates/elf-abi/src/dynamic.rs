//! Bounded eager relocations for the Plan9-rs ELF SDK.

use super::Image;

pub const INTERPRETER: &[u8] = b"/lib/ld-plan9.so.1";
/// This ABI requires an entry point that calls the SDK lifecycle hooks.
pub const INIT_INTERPRETER: &[u8] = b"/lib/ld-plan9-init.so.1";
pub const AT_PLAN9_INIT: usize = 0x6000;
pub const AT_PLAN9_FINI: usize = 0x6001;
pub const MAX_LIFECYCLE_FUNCTIONS: usize = 128;
pub const MAX_LIBRARIES: usize = 4;
pub const MAX_FILE_SIZE: usize = 8 * 1024 * 1024;

pub fn is_eager_interpreter(path: &[u8]) -> bool {
    path == INTERPRETER || path == INIT_INTERPRETER
}

const NULL: u64 = 0;
const NEEDED: u64 = 1;
const PLTRELSZ: u64 = 2;
const PLTGOT: u64 = 3;
const HASH: u64 = 4;
const STRTAB: u64 = 5;
const SYMTAB: u64 = 6;
const RELA: u64 = 7;
const RELASZ: u64 = 8;
const RELAENT: u64 = 9;
const STRSZ: u64 = 10;
const SYMENT: u64 = 11;
const INIT: u64 = 12;
const FINI: u64 = 13;
const SONAME: u64 = 14;
const REL: u64 = 17;
const RELSZ: u64 = 18;
const RELENT: u64 = 19;
const PLTREL: u64 = 20;
const JMPREL: u64 = 23;
const INIT_ARRAY: u64 = 25;
const FINI_ARRAY: u64 = 26;
const INIT_ARRAYSZ: u64 = 27;
const FINI_ARRAYSZ: u64 = 28;
const PREINIT_ARRAY: u64 = 32;
const PREINIT_ARRAYSZ: u64 = 33;
const GNU_HASH: u64 = 0x6fff_fef5;
const VERSYM: u64 = 0x6fff_fff0;
const VERDEF: u64 = 0x6fff_fffc;
const VERDEFNUM: u64 = 0x6fff_fffd;
const VERNEED: u64 = 0x6fff_fffe;
const VERNEEDNUM: u64 = 0x6fff_ffff;
const MIPS_LOCAL_GOTNO: u64 = 0x7000_000a;
const MIPS_SYMTABNO: u64 = 0x7000_0011;
const MIPS_GOTSYM: u64 = 0x7000_0013;
const MAX_SYMBOLS: usize = 4096;
const MAX_PATCHES: usize = 16384;
const MAX_NAME: usize = 1024;

pub struct Dynamic<'a> {
    image: &'a Image,
    file: &'a [u8],
    entries: &'a [u8],
    strings: &'a [u8],
    symbols: &'a [u8],
    hash: Hash<'a>,
    versions: Option<&'a [u8]>,
}

enum Hash<'a> {
    Sysv { buckets: &'a [u8], chains: &'a [u8] },
    Gnu { buckets: &'a [u8], chains: &'a [u8], first: usize },
}

struct Symbol<'a> {
    name: &'a [u8],
    address: Option<u64>,
    version: u16,
    binding: u8,
    kind: u8,
    visibility: u8,
}

impl<'a> Dynamic<'a> {
    pub fn parse(image: &'a Image, file: &'a [u8]) -> Option<Self> {
        let word = image.format.word_size();
        let dynamic = image.dynamic.clone()?;
        if !image.segments.iter().any(|segment|
            segment.file.start <= dynamic.start && dynamic.end <= segment.file.end)
        {
            return None;
        }
        let entries = file.get(dynamic)?;
        if entries.len() % (2 * word) != 0 || entries.len() > 4096 {
            return None;
        }
        let end = entries.chunks_exact(2 * word).position(|entry| image.format.word(entry, 0) == NULL)?;
        let mut object = Self { image, file, entries: &entries[..end * 2 * word],
            strings: &[], symbols: &[], hash: Hash::Sysv { buckets: &[], chains: &[] },
            versions: None };
        for (tag, value) in object.tags() {
            match tag {
                // Search path overrides, text relocations, RELR, and ELF
                // audit/filter objects need distinct runtime semantics.
                15 | 16 | 22 | 29 | 34..=37
                | 0x6fff_fefa..=0x6fff_feff | 0x7fff_fffd | 0x7fff_ffff => return None,
                INIT | FINI | INIT_ARRAY | INIT_ARRAYSZ | FINI_ARRAY | FINI_ARRAYSZ
                | PREINIT_ARRAY | PREINIT_ARRAYSZ
                    if object.tags().filter(|&(other, _)| tag == other).count() != 1 => return None,
                30 if value & !8 != 0 => return None, // DF_BIND_NOW
                0x6fff_fffb if value & !0x0800_0001 != 0 => return None, // NOW | PIE
                _ => {}
            }
        }
        for (array, size) in [(INIT_ARRAY, INIT_ARRAYSZ), (FINI_ARRAY, FINI_ARRAYSZ), (PREINIT_ARRAY, PREINIT_ARRAYSZ)] {
            if object.tag(array).is_some() != object.tag(size).is_some() {
                return None;
            }
        }
        object.strings = object.bytes(object.tag(STRTAB)?, object.tag(STRSZ)?)?;
        let (hash, count) = if let Some(address) = object.tag(GNU_HASH) {
            object.gnu_hash(address)?
        } else {
            object.sysv_hash(object.tag(HASH)?)?
        };
        object.hash = hash;
        let stride = if word == 4 { 16 } else { 24 };
        if object.tag(SYMENT)? != stride as u64 {
            return None;
        }
        object.symbols = object.bytes(object.tag(SYMTAB)?, (count * stride) as u64)?;
        if let Some(versions) = object.tag(VERSYM) {
            object.versions = Some(object.bytes(versions, (count * 2) as u64)?);
        }
        Some(object)
    }

    /// A dependency is resolved as a single component under the process's /lib.
    pub fn needed(&self) -> impl Iterator<Item = Option<&'a [u8]>> + '_ {
        self.tags().filter(|&(tag, _)| tag == NEEDED).map(|(_, offset)| {
            let name = self.string(offset)?;
            (!name.is_empty() && name.len() <= 127 && name != b"." && name != b".."
                && name.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-' | b'_')))
                .then_some(name)
        })
    }

    pub fn soname(&self) -> Option<&'a [u8]> {
        self.string(self.tag(SONAME)?)
    }

    pub fn has_initializers(&self) -> bool {
        self.tags().any(|(tag, value)| {
            matches!(tag, INIT | INIT_ARRAYSZ | PREINIT_ARRAYSZ) && value != 0
        })
    }

    pub fn has_finalizers(&self) -> bool {
        self.tags().any(|(tag, value)| matches!(tag, FINI | FINI_ARRAYSZ) && value != 0)
    }

    fn function_array(&self, tag: u64, size: u64, reverse: bool, mut read: impl FnMut(u64) -> Option<u64>,
        mut emit: impl FnMut(u64) -> Option<()>) -> Option<()>
    {
        let (address, size) = match (self.tag(tag), self.tag(size)) {
            (None, None) | (Some(_), Some(0)) => return Some(()),
            (Some(address), Some(size)) => (address, size),
            _ => return None,
        };
        let word = self.image.format.word_size() as u64;
        if address % word != 0 || size % word != 0 || size / word > MAX_LIFECYCLE_FUNCTIONS as u64 {
            return None;
        }
        self.bytes(address, size)?;
        let address = address.checked_add(self.image.bias)?;
        for offset in (0..size).step_by(word as usize) {
            let offset = if reverse { size - word - offset } else { offset };
            let entry = read(address.checked_add(offset)?)?;
            if entry != 0 {
                emit(entry)?;
            }
        }
        Some(())
    }

    fn tags(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        let format = self.image.format;
        let word = format.word_size();
        self.entries.chunks_exact(2 * word).map(move |entry|
            (format.word(entry, 0), format.word(entry, word)))
    }

    fn tag(&self, name: u64) -> Option<u64> {
        self.tags().find_map(|(tag, value)| (tag == name).then_some(value))
    }

    fn string(&self, offset: u64) -> Option<&'a [u8]> {
        let tail = self.strings.get(usize::try_from(offset).ok()?..)?;
        let end = tail.iter().take(MAX_NAME + 1).position(|&byte| byte == 0)?;
        tail.get(..end)
    }

    fn bytes(&self, address: u64, size: u64) -> Option<&'a [u8]> {
        let size = usize::try_from(size).ok()?;
        self.file_tail(address, size)?.get(..size)
    }

    fn file_tail(&self, address: u64, minimum: usize) -> Option<&'a [u8]> {
        let address = address.checked_add(self.image.bias)?;
        self.image.segments.iter().find_map(|segment| {
            let offset = usize::try_from(address.checked_sub(segment.memory.start)?).ok()?;
            let bytes = self.file.get(segment.file.clone())?.get(offset..)?;
            (bytes.len() >= minimum).then_some(bytes)
        })
    }

    fn sysv_hash(&self, address: u64) -> Option<(Hash<'a>, usize)> {
        let format = self.image.format;
        let header = self.bytes(address, 8)?;
        let buckets = format.integer(header, 0) as usize;
        let count = format.integer(header, 4) as usize;
        if !(1..=MAX_SYMBOLS).contains(&buckets) || !(1..=MAX_SYMBOLS).contains(&count) {
            return None;
        }
        let table = self.bytes(address, (8 + (buckets + count) * 4) as u64)?;
        let (buckets, chains) = table[8..].split_at(buckets * 4);
        Some((Hash::Sysv { buckets, chains }, count))
    }

    fn gnu_hash(&self, address: u64) -> Option<(Hash<'a>, usize)> {
        let format = self.image.format;
        let table = self.file_tail(address, 16)?;
        let header = &table[..16];
        let bucket_count = format.integer(header, 0) as usize;
        let first = format.integer(header, 4) as usize;
        let bloom_words = format.integer(header, 8) as usize;
        if !(1..=MAX_SYMBOLS).contains(&bucket_count) || !(1..=MAX_SYMBOLS).contains(&first)
            || !bloom_words.is_power_of_two() || bloom_words > MAX_SYMBOLS
            || format.integer(header, 12) >= 32
        {
            return None;
        }

        // The filter is optional for lookup. The bucket and chain metadata
        // still bounds every symbol index without consulting section headers.
        let bucket_start = 16 + bloom_words * format.word_size();
        let chain_start = bucket_start + bucket_count * 4;
        let buckets = table.get(bucket_start..chain_start)?;
        let chains = table.get(chain_start..)?;
        let mut last = None;
        for bucket in buckets.chunks_exact(4) {
            let index = format.integer(bucket, 0) as usize;
            if index != 0 {
                if !(first..MAX_SYMBOLS).contains(&index) {
                    return None;
                }
                last = Some(last.map_or(index, |old: usize| old.max(index)));
            }
        }
        let count = if let Some(last) = last {
            let start = (last - first) * 4;
            let mut entries = chains.get(start..)?.chunks_exact(4).take(MAX_SYMBOLS - last);
            last + entries.position(|entry| format.integer(entry, 0) & 1 != 0)? + 1
        } else {
            first
        };
        let chains = chains.get(..(count - first) * 4)?;
        Some((Hash::Gnu { buckets, chains, first }, count))
    }

    fn exported_address(&self, index: usize, name: &[u8], version: Option<(&[u8], &[u8])>) -> Option<u64> {
        let symbol = self.symbol(index)?;
        if symbol.name != name || !matches!(symbol.binding, 1 | 2)
            || !matches!(symbol.kind, 0..=2) || !matches!(symbol.visibility, 0 | 3)
        {
            return None;
        }
        let version_matches = match version {
            Some((_, required)) => self.defined_version(symbol.version & 0x7fff) == Some(required),
            None => symbol.version & 0x8000 == 0,
        };
        version_matches.then_some(symbol.address).flatten()
    }

    fn symbol(&self, index: usize) -> Option<Symbol<'a>> {
        let format = self.image.format;
        let stride = if format.elf32 { 16 } else { 24 };
        let start = index.checked_mul(stride)?;
        let entry = self.symbols.get(start..start.checked_add(stride)?)?;
        let (value, info, other, section) = if format.elf32 {
            (format.word(entry, 4), entry[12], entry[13], format.half(entry, 14))
        } else {
            (format.word(entry, 8), entry[4], entry[5], format.half(entry, 6))
        };
        let address = if section == 0 { None } else {
            let address = value.checked_add(self.image.bias)?;
            if section >= 0xff00 || !self.image.segments.iter().any(|segment| segment.memory.contains(&address)) {
                return None;
            }
            Some(address)
        };
        Some(Symbol {
            name: self.string(u64::from(format.integer(entry, 0)))?,
            address,
            version: self.versions.map_or(0, |data| format.half(data, index * 2)),
            binding: info >> 4,
            kind: info & 15,
            visibility: other & 3,
        })
    }

    fn required_version(&self, index: u16) -> Option<(&'a [u8], &'a [u8])> {
        let format = self.image.format;
        let mut address = self.tag(VERNEED)?;
        for _ in 0..self.tag(VERNEEDNUM)?.min(64) {
            let need = self.bytes(address, 16)?;
            if format.half(need, 0) != 1 {
                return None;
            }
            let library = self.string(u64::from(format.integer(need, 4)))?;
            let mut aux = address.checked_add(u64::from(format.integer(need, 8)))?;
            for _ in 0..format.half(need, 2).min(64) {
                let entry = self.bytes(aux, 16)?;
                if format.half(entry, 6) & 0x7fff == index {
                    return Some((library, self.string(u64::from(format.integer(entry, 8)))?));
                }
                let Some(next) = add_next(aux, format.integer(entry, 12)) else { break };
                aux = next;
            }
            address = add_next(address, format.integer(need, 12))?;
        }
        None
    }

    fn defined_version(&self, index: u16) -> Option<&'a [u8]> {
        let format = self.image.format;
        let mut address = self.tag(VERDEF)?;
        for _ in 0..self.tag(VERDEFNUM)?.min(64) {
            let definition = self.bytes(address, 20)?;
            if format.half(definition, 0) != 1 {
                return None;
            }
            if format.half(definition, 4) & 0x7fff == index {
                let aux = address.checked_add(u64::from(format.integer(definition, 12)))?;
                return self.string(u64::from(format.integer(self.bytes(aux, 8)?, 0)));
            }
            address = add_next(address, format.integer(definition, 16))?;
        }
        None
    }

    fn lookup(&self, name: &[u8], version: Option<(&[u8], &[u8])>) -> Option<u64> {
        if version.is_some_and(|(library, _)| self.soname() != Some(library)) {
            return None;
        }
        let format = self.image.format;
        match self.hash {
            Hash::Sysv { buckets, chains } => {
                let count = chains.len() / 4;
                let bucket = hash_name(name) as usize % (buckets.len() / 4);
                let mut index = format.integer(buckets, bucket * 4) as usize;
                for _ in 0..count {
                    if index == 0 || index >= count {
                        break;
                    }
                    if let Some(address) = self.exported_address(index, name, version) {
                        return Some(address);
                    }
                    index = format.integer(chains, index * 4) as usize;
                }
            }
            Hash::Gnu { buckets, chains, first } => {
                let hash = name.iter().fold(5381u32, |hash, &byte|
                    hash.wrapping_mul(33).wrapping_add(u32::from(byte)));
                let bucket = hash as usize % (buckets.len() / 4);
                let index = format.integer(buckets, bucket * 4) as usize;
                let start = index.checked_sub(first)? * 4;
                for (offset, entry) in chains.get(start..)?.chunks_exact(4).enumerate() {
                    let value = format.integer(entry, 0);
                    if (value | 1) == (hash | 1) {
                        if let Some(address) = self.exported_address(index + offset, name, version) {
                            return Some(address);
                        }
                    }
                    if value & 1 != 0 {
                        break;
                    }
                }
            }
        }
        None
    }

    fn resolve(&self, index: usize, scope: &[Dynamic<'_>]) -> Option<u64> {
        let symbol = self.symbol(index)?;
        if !matches!(symbol.kind, 0..=2) {
            return None;
        }
        if symbol.binding == 0 || symbol.visibility != 0 {
            return symbol.address;
        }
        let version = match (symbol.version & 0x7fff, symbol.address) {
            (0 | 1, _) => None,
            (index, None) => Some(self.required_version(index)?),
            (_, Some(address)) => return Some(address),
        };
        scope.iter().find_map(|object| object.lookup(symbol.name, version))
            .or(symbol.address)
            .or((symbol.binding == 2).then_some(0))
    }

    fn writable_word(&self, relative: u64) -> Option<(u64, u64)> {
        let address = relative.checked_add(self.image.bias)?;
        let word = self.image.format.word_size() as u64;
        let end = address.checked_add(word)?;
        if address % word != 0 || !self.image.segments.iter().any(|segment|
            segment.writable && segment.memory.start <= address && end <= segment.memory.end)
        {
            return None;
        }
        let addend = self.bytes(relative, word)
            .map_or(0, |bytes| self.image.format.word(bytes, 0));
        Some((address, addend))
    }

    fn patch(&self, relative: u64, value: u64, mut write: impl FnMut(u64, &[u8]) -> Option<()>) -> Option<()> {
        let (address, _) = self.writable_word(relative)?;
        let format = self.image.format;
        match (format.elf32, format.little_endian) {
            (true, true) => write(address, &(value as u32).to_le_bytes()),
            (true, false) => write(address, &(value as u32).to_be_bytes()),
            (false, true) => write(address, &value.to_le_bytes()),
            (false, false) => write(address, &value.to_be_bytes()),
        }
    }

    fn relocate_table(&self, scope: &[Dynamic<'_>], table: Table,
        mut write: impl FnMut(u64, &[u8]) -> Option<()>) -> Option<()>
    {
        let format = self.image.format;
        let word = format.word_size();
        let stride = (if table.rela { 3 } else { 2 }) * word;
        let size = usize::try_from(table.size).ok()?;
        if size % stride != 0 || size / stride > MAX_PATCHES {
            return None;
        }
        for entry in self.bytes(table.address, table.size)?.chunks_exact(stride) {
            let relative = format.word(entry, 0);
            let info = format.word(entry, word);
            let (index, kind) = if format.elf32 {
                ((info >> 8) as usize, info as u8 as u32)
            } else if format.machine == 8 {
                // N64 uses a native-endian symbol followed by four byte fields.
                (format.integer(entry, word) as usize, u32::from_be_bytes(entry[12..16].try_into().ok()?))
            } else {
                ((info >> 32) as usize, info as u32)
            };
            if kind == 0 {
                continue;
            }
            let (_, implicit) = self.writable_word(relative)?;
            let addend = if table.rela { format.word(entry, 2 * word) } else { implicit };
            let base = match relocation(format.machine, kind)? {
                Relocation::Relative if index == 0 => self.image.bias,
                Relocation::Address if index != 0 => self.resolve(index, scope)?,
                Relocation::Slot if index != 0 => {
                    self.patch(relative, self.resolve(index, scope)?, &mut write)?;
                    continue;
                }
                Relocation::Mips if index == 0 => self.image.bias,
                Relocation::Mips => self.resolve(index, scope)?,
                _ => return None,
            };
            self.patch(relative, base.wrapping_add(addend), &mut write)?;
        }
        Some(())
    }

    fn relocate(&self, scope: &[Dynamic<'_>], mut write: impl FnMut(u64, &[u8]) -> Option<()>) -> Option<()> {
        let word = self.image.format.word_size() as u64;
        for (address, size, entry, rela) in [(RELA, RELASZ, RELAENT, true), (REL, RELSZ, RELENT, false)] {
            if let Some(address) = self.tag(address) {
                if self.tag(entry)? != word * if rela { 3 } else { 2 } {
                    return None;
                }
                self.relocate_table(scope, Table { address, size: self.tag(size)?, rela }, &mut write)?;
            } else if self.tag(size).is_some_and(|size| size != 0) {
                return None;
            }
        }
        if let Some(address) = self.tag(JMPREL) {
            let rela = match self.tag(PLTREL)? {
                RELA => true,
                REL => false,
                _ => return None,
            };
            self.relocate_table(scope, Table { address, size: self.tag(PLTRELSZ)?, rela }, &mut write)?;
        }
        if self.image.format.machine == 8 {
            if let Some(got) = self.tag(PLTGOT) {
                let local = self.tag(MIPS_LOCAL_GOTNO)?;
                let first = self.tag(MIPS_GOTSYM)?;
                let symbols = self.tag(MIPS_SYMTABNO)?;
                if !(2..=MAX_PATCHES as u64).contains(&local) || first > symbols || symbols > MAX_SYMBOLS as u64 {
                    return None;
                }
                for index in 2..local {
                    let address = got.checked_add(index * word)?;
                    let (_, value) = self.writable_word(address)?;
                    self.patch(address, value.wrapping_add(self.image.bias), &mut write)?;
                }
                for index in first..symbols {
                    let address = got.checked_add((local + index - first) * word)?;
                    self.patch(address, self.resolve(index as usize, scope)?, &mut write)?;
                }
            }
        }
        Some(())
    }
}

pub fn relocate(objects: &[Dynamic<'_>], mut write: impl FnMut(u64, &[u8]) -> Option<()>) -> Option<()> {
    for object in objects {
        object.relocate(objects, &mut write)?;
    }
    Some(())
}

/// Read relocated lifecycle functions. Initialization starts with the main
/// executable's preinit array, then visits dependencies before their callers.
/// Finalization visits those objects in reverse order.
pub fn lifecycle(objects: &[Dynamic<'_>], mut read: impl FnMut(u64) -> Option<u64>,
    mut init: impl FnMut(u64) -> Option<()>, mut fini: impl FnMut(u64) -> Option<()>) -> Option<()>
{
    const OBJECTS: usize = MAX_LIBRARIES + 1;
    fn visit(index: usize, objects: &[Dynamic<'_>], visited: &mut [bool; OBJECTS],
        order: &mut [usize; OBJECTS], count: &mut usize) -> Option<()>
    {
        if core::mem::replace(&mut visited[index], true) {
            return Some(());
        }
        let object = &objects[index];
        for name in object.needed() {
            let name = name?;
            let dependency = objects.iter().enumerate().skip(1)
                .find_map(|(index, object)| (object.soname() == Some(name)).then_some(index))?;
            visit(dependency, objects, visited, order, count)?;
        }
        if index != 0 && object.tag(PREINIT_ARRAYSZ).unwrap_or(0) != 0 {
            return None;
        }
        order[*count] = index;
        *count += 1;
        Some(())
    }

    if objects.is_empty() || objects.len() > OBJECTS {
        return None;
    }
    let mut order = [0; OBJECTS];
    let mut object_count = 0;
    visit(0, objects, &mut [false; OBJECTS], &mut order, &mut object_count)?;
    let order = &order[..object_count];

    let valid_entry = |address, count: &mut usize| {
        *count += 1;
        (*count <= MAX_LIFECYCLE_FUNCTIONS && objects.iter().any(|object|
            object.image.segments.iter().any(|segment| segment.executable && segment.memory.contains(&address))))
            .then_some(())
    };
    let mut init_count = 0;
    let mut emit_init = |address| {
        valid_entry(address, &mut init_count)?;
        init(address)
    };
    objects[0].function_array(PREINIT_ARRAY, PREINIT_ARRAYSZ, false, &mut read, &mut emit_init)?;
    for &index in order {
        let object = &objects[index];
        if let Some(address) = object.tag(INIT).filter(|&address| address != 0) {
            emit_init(address.checked_add(object.image.bias)?)?;
        }
        object.function_array(INIT_ARRAY, INIT_ARRAYSZ, false, &mut read, &mut emit_init)?;
    }
    let mut fini_count = 0;
    let mut emit_fini = |address| {
        valid_entry(address, &mut fini_count)?;
        fini(address)
    };
    for &index in order.iter().rev() {
        let object = &objects[index];
        object.function_array(FINI_ARRAY, FINI_ARRAYSZ, true, &mut read, &mut emit_fini)?;
        if let Some(address) = object.tag(FINI).filter(|&address| address != 0) {
            emit_fini(address.checked_add(object.image.bias)?)?;
        }
    }
    Some(())
}

struct Table {
    address: u64,
    size: u64,
    rela: bool,
}

enum Relocation { Relative, Address, Slot, Mips }

fn relocation(machine: u16, kind: u32) -> Option<Relocation> {
    use Relocation::*;
    Some(match (machine, kind) {
        (3 | 62, 8) | (183, 1027) | (243 | 258, 3) | (20 | 21 | 43, 22) => Relative,
        (3 | 62 | 20, 1) | (183, 257) | (243 | 258, 2) | (21, 38) | (43, 32) => Address,
        (3 | 62, 6 | 7) | (20 | 21, 20 | 21) | (183, 1025 | 1026)
        | (243 | 258, 5) | (43, 20) => Slot,
        (8, 0x0000_1203) => Mips,
        _ => return None,
    })
}

fn add_next(address: u64, next: u32) -> Option<u64> {
    (next != 0).then_some(())?;
    address.checked_add(u64::from(next))
}

fn hash_name(name: &[u8]) -> u32 {
    let mut hash = 0u32;
    for &byte in name {
        hash = (hash << 4).wrapping_add(u32::from(byte));
        let high = hash & 0xf000_0000;
        hash ^= high >> 24;
        hash &= !high;
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image::{Format, LoadSegment};

    #[test]
    fn gnu_only_lookup_checks_bounds_and_endianness() {
        for little_endian in [false, true] {
            let mut bytes = [0u8; 160];
            let put = |target: &mut [u8], value: u32| {
                let encoded = if little_endian { value.to_le_bytes() } else { value.to_be_bytes() };
                target.copy_from_slice(&encoded);
            };
            let tags = [(STRTAB, 64), (STRSZ, 5), (SYMTAB, 72), (SYMENT, 16), (GNU_HASH, 128)];
            for (pair, (tag, value)) in bytes.chunks_exact_mut(8).zip(tags) {
                put(&mut pair[..4], tag as u32);
                put(&mut pair[4..], value);
            }
            bytes[64..69].copy_from_slice(b"\0yes\0");
            let symbol = &mut bytes[88..104];
            put(&mut symbol[..4], 1);
            put(&mut symbol[4..8], 112);
            symbol[12] = 0x12; // STB_GLOBAL | STT_FUNC
            symbol[if little_endian { 14 } else { 15 }] = 1;
            let hash = 5381u32.wrapping_mul(33).wrapping_add(u32::from(b'y'))
                .wrapping_mul(33).wrapping_add(u32::from(b'e'))
                .wrapping_mul(33).wrapping_add(u32::from(b's'));
            let table = [1, 1, 1, 5, 0, 1, hash | 1];
            for (word, value) in bytes[128..156].chunks_exact_mut(4).zip(table) {
                put(word, value);
            }

            let mut image = Image::fixed(0, alloc::vec![LoadSegment {
                file: 0..156,
                memory: 0..156,
                writable: false,
                executable: true,
            }]);
            image.format = Format::new(true, little_endian, 3, 4096, 1);
            image.dynamic = Some(0..48);

            let object = Dynamic::parse(&image, &bytes).unwrap();
            assert_eq!(object.lookup(b"yes", None), Some(112));
            assert_eq!(object.lookup(b"no", None), None);
            assert_eq!(object.lookup(b"yes", Some((b"lib", b"missing"))), None);

            image.segments[0].file.end = 155;
            assert!(Dynamic::parse(&image, &bytes).is_none());
            image.segments[0].file.end = 156;
            put(&mut bytes[152..156], hash & !1);
            assert!(Dynamic::parse(&image, &bytes).is_none());
            put(&mut bytes[148..152], MAX_SYMBOLS as u32);
            put(&mut bytes[152..156], hash | 1);
            assert!(Dynamic::parse(&image, &bytes).is_none());
        }
    }
}
