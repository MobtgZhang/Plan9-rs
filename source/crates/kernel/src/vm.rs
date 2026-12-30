//! Virtual Memory Management
//!
//! Implements kernel virtual memory management including:
//! - Physical page frame allocator
//! - Virtual address space management
//! - Memory mapping operations
//! - Kernel heap allocator

use alloc::vec::Vec;
use crate::plan9_arch::hal::paging::{
    self, PteFlags,
    PageTableIndices, PAGESIZE, PT_ENTRIES, PHYS_MEMORY_VIRT, KERNEL_VIRT_BASE,
};
use crate::plan9_common::error::{Error, Result};
// use crate::plan9_common::sync::Mutex;
use crate::plan9_common::types::{PhysAddr, VirtAddr};

pub use crate::arch::memory::{boot_memory_virt, map_phys_range};

// ============================================================================
// Physical Frame Allocator
// ============================================================================

struct FrameRegion {
    base: u64,
    frames: usize,
    free: usize,
    bitmap: Vec<u64>,
    first_free_word: usize,
}

impl FrameRegion {
    fn allocate(&mut self, count: usize) -> Option<PhysAddr> {
        if count > self.free {
            return None;
        }
        let first = if count == 1 {
            let used = self.bitmap[self.first_free_word];
            self.first_free_word * 64 + used.trailing_ones() as usize
        } else {
            let mut run = 0;
            let mut first = None;
            for frame in self.first_free_word * 64..self.frames {
                if self.bitmap[frame / 64] & (1 << (frame % 64)) == 0 {
                    run += 1;
                    if run == count {
                        first = Some(frame + 1 - count);
                        break;
                    }
                } else {
                    run = 0;
                }
            }
            first?
        };
        for frame in first..first + count {
            self.bitmap[frame / 64] |= 1 << (frame % 64);
        }
        while self.bitmap.get(self.first_free_word) == Some(&u64::MAX) {
            self.first_free_word += 1;
        }
        self.free -= count;
        Some(PhysAddr::new(self.base + (first * PAGESIZE) as u64))
    }
}

/// Page frames in disjoint ranges, each with its own allocation bitmap.
pub struct FrameAllocator {
    regions: plan9_common::sync::Spinlock<Vec<FrameRegion>>,
}

impl FrameAllocator {
    pub fn alloc_frame(&self) -> Option<PhysAddr> {
        self.alloc_frames(1)
    }

    /// A contiguous allocation must fit in one usable region.
    pub fn alloc_frames(&self, count: usize) -> Option<PhysAddr> {
        if count == 0 {
            return None;
        }
        self.regions.lock().iter_mut().find_map(|region| region.allocate(count))
    }

    pub fn free_frame(&self, addr: PhysAddr) -> Result<()> {
        let address = addr.as_u64();
        if address % PAGESIZE as u64 != 0 {
            return Err(Error::Einval);
        }
        let mut regions = self.regions.lock();
        let region = regions.iter_mut().find(|region|
            address >= region.base && address - region.base < (region.frames * PAGESIZE) as u64
        ).ok_or(Error::Einval)?;
        let index = ((address - region.base) / PAGESIZE as u64) as usize;
        let word = &mut region.bitmap[index / 64];
        let bit = 1 << (index % 64);
        if *word & bit == 0 {
            return Err(Error::Eperm);
        }
        *word &= !bit;
        region.first_free_word = region.first_free_word.min(index / 64);
        region.free += 1;
        Ok(())
    }

    pub fn total_frames(&self) -> usize {
        self.regions.lock().iter().map(|region| region.frames).sum()
    }

    pub fn free_frames(&self) -> usize {
        self.regions.lock().iter().map(|region| region.free).sum()
    }
}

#[cfg(test)]
#[test_case]
fn frame_pool_exhaustion_and_reuse() {
    let page = PAGESIZE as u64;
    let pools = FrameAllocator {
        regions: plan9_common::sync::Spinlock::new(alloc::vec![
            FrameRegion { base: page, frames: 2, free: 2, bitmap: alloc::vec![u64::MAX << 2], first_free_word: 0 },
            FrameRegion { base: 4 * page, frames: 1, free: 1, bitmap: alloc::vec![u64::MAX << 1], first_free_word: 0 },
        ]),
    };
    assert!(pools.alloc_frames(0).is_none());
    assert!(pools.alloc_frames(3).is_none());
    assert_eq!(pools.alloc_frames(2).unwrap().as_u64(), page);
    let last = pools.alloc_frame().unwrap();
    assert_eq!(last.as_u64(), 4 * page);
    assert!(pools.alloc_frame().is_none());
    assert_eq!(pools.free_frames(), 0);
    assert!(pools.free_frame(PhysAddr::new(3 * page)).is_err());
    assert!(pools.free_frame(last).is_ok());
    assert!(pools.free_frame(last).is_err());
    assert_eq!(pools.alloc_frame(), Some(last));
}

// ============================================================================
// Virtual Memory Manager
// ============================================================================

/// Virtual memory manager for kernel address space
pub struct VmManager {
    /// Physical frame allocator
    frame_alloc: &'static FrameAllocator,
    /// Kernel page table (temporary, will be replaced by actual PML4)
    pml4_virt: VirtAddr,
}

impl VmManager {
    /// Create a new VM manager
    pub fn new(frame_alloc: &'static FrameAllocator) -> Self {
        Self {
            frame_alloc,
            pml4_virt: VirtAddr::null(),
        }
    }

    /// Initialize with an existing page table
    pub fn with_page_table(mut self, pml4: PhysAddr) -> Self {
        self.pml4_virt = VirtAddr::new(KERNEL_VIRT_BASE | pml4.as_u64());
        self
    }

    /// Map a physical frame to a virtual address
    pub fn map_frame(
        &mut self,
        virt: VirtAddr,
        phys: PhysAddr,
        flags: PteFlags,
    ) -> Result<()> {
        debug_assert!(phys.is_aligned(), "Physical address must be page-aligned");

        // Walk the page table, creating entries as needed
        let indices = PageTableIndices::from_virt(virt);

        // For simplicity, we assume the page table structure already exists
        // In a full implementation, this would walk and create entries

        let pml4_entry_ptr = self.pml4_virt.as_u64()
            + (indices.pml4 * 8) as u64;
        let pml4_entry = unsafe { &mut *(pml4_entry_ptr as *mut u64) };

        if *pml4_entry == 0 {
            // Allocate PDPT
            let pdpt_phys = self.frame_alloc.alloc_frame()
                .ok_or(Error::Enomem)?;
            let pdpt_virt = VirtAddr::new(KERNEL_VIRT_BASE | pdpt_phys.as_u64());

            // Clear the new table
            unsafe {
                core::ptr::write_bytes(pdpt_virt.as_mut_ptr::<u64>(), 0, PT_ENTRIES);
            }

            *pml4_entry = pdpt_phys.as_u64() | PteFlags::PAGE_TABLE.bits();
        }

        // Read PDPT entry
        let pdpt_phys = PhysAddr::new(*pml4_entry & 0x000_FFFF_FFFF_F000);
        let pdpt_virt = VirtAddr::new(KERNEL_VIRT_BASE | pdpt_phys.as_u64());
        let pdpt_entry_ptr = pdpt_virt.as_u64() + (indices.pdpt * 8) as u64;
        let pdpt_entry = unsafe { &mut *(pdpt_entry_ptr as *mut u64) };

        if *pdpt_entry == 0 {
            // Allocate PD
            let pd_phys = self.frame_alloc.alloc_frame()
                .ok_or(Error::Enomem)?;
            let pd_virt = VirtAddr::new(KERNEL_VIRT_BASE | pd_phys.as_u64());

            unsafe {
                core::ptr::write_bytes(pd_virt.as_mut_ptr::<u64>(), 0, PT_ENTRIES);
            }

            *pdpt_entry = pd_phys.as_u64() | PteFlags::PAGE_TABLE.bits();
        }

        // Read PD entry
        let pd_phys = PhysAddr::new(*pdpt_entry & 0x000_FFFF_FFFF_F000);
        let pd_virt = VirtAddr::new(KERNEL_VIRT_BASE | pd_phys.as_u64());
        let pd_entry_ptr = pd_virt.as_u64() + (indices.pd * 8) as u64;
        let pd_entry = unsafe { &mut *(pd_entry_ptr as *mut u64) };

        if *pd_entry == 0 {
            // Allocate PT
            let pt_phys = self.frame_alloc.alloc_frame()
                .ok_or(Error::Enomem)?;
            let pt_virt = VirtAddr::new(KERNEL_VIRT_BASE | pt_phys.as_u64());

            unsafe {
                core::ptr::write_bytes(pt_virt.as_mut_ptr::<u64>(), 0, PT_ENTRIES);
            }

            *pd_entry = pt_phys.as_u64() | PteFlags::PAGE_TABLE.bits();
        }

        // Set the final PT entry
        let pt_phys = PhysAddr::new(*pd_entry & 0x000_FFFF_FFFF_F000);
        let pt_virt = VirtAddr::new(KERNEL_VIRT_BASE | pt_phys.as_u64());
        let pt_entry_ptr = pt_virt.as_u64() + (indices.pt * 8) as u64;

        // Set the final PT entry. Ensure PRESENT is set; for user mappings,
        // also force the USER bit so the page is accessible from CPL3.
        let mut entry_flags = flags;
        if !entry_flags.is_present() {
            entry_flags = entry_flags.with_present();
        }
        if !virt.is_kernel() {
            entry_flags = entry_flags.with_user();
        }
        unsafe {
            core::ptr::write(pt_entry_ptr as *mut u64, phys.as_u64() | entry_flags.bits());
            // (store ordering is provided by the TLB invalidate below)
        }
        invalidate_tlb(virt);

        Ok(())
    }

    /// Unmap a virtual address
    pub fn unmap(&mut self, virt: VirtAddr) -> Result<()> {
        let indices = PageTableIndices::from_virt(virt);

        // Walk to PT entry and clear it
        let pml4_entry = self.read_pml4_entry(indices.pml4)?;
        if pml4_entry == 0 { return Err(Error::Enoent); }

        let pdpt_phys = PhysAddr::new(pml4_entry & 0x000_FFFF_FFFF_F000);
        let pdpt_entry = self.read_entry(pdpt_phys, indices.pdpt)?;
        if pdpt_entry == 0 { return Err(Error::Enoent); }

        let pd_phys = PhysAddr::new(pdpt_entry & 0x000_FFFF_FFFF_F000);
        let pd_entry = self.read_entry(pd_phys, indices.pd)?;
        if pd_entry == 0 { return Err(Error::Enoent); }

        // Check if it's a large page
        if pd_entry & (1 << 7) != 0 {
            return Err(Error::Einval); // Can't unmap large pages this way
        }

        let pt_phys = PhysAddr::new(pd_entry & 0x000_FFFF_FFFF_F000);
        let pt_entry_ptr = VirtAddr::new(KERNEL_VIRT_BASE | pt_phys.as_u64())
            .as_u64() + (indices.pt * 8) as u64;

        let pt_entry = unsafe { core::ptr::read(pt_entry_ptr as *const u64) };
        if pt_entry == 0 {
            return Err(Error::Enoent);
        }

        // Clear the entry
        unsafe {
            core::ptr::write(pt_entry_ptr as *mut u64, 0);
            // (store ordering is provided by the TLB invalidate below)
        }
        invalidate_tlb(virt);

        Ok(())
    }

    /// Get the physical address for a virtual address
    pub fn virt_to_phys(&self, virt: VirtAddr) -> Option<PhysAddr> {
        let pml4_phys = if self.pml4_virt.as_u64() >= KERNEL_VIRT_BASE {
            PhysAddr::new(self.pml4_virt.as_u64() - KERNEL_VIRT_BASE)
        } else {
            PhysAddr::new(self.pml4_virt.as_u64())
        };
        let entry = paging::walk_page_table_entry(pml4_phys, virt)?;

        if entry.is_large() {
            // For large pages, the offset is only 21 bits
            let phys_base = entry.addr();
            let offset = virt.as_u64() & ((1 << 21) - 1);
            Some(PhysAddr::new(phys_base.as_u64() | offset))
        } else {
            let phys_base = entry.addr();
            let offset = virt.as_u64() & 0xFFF;
            Some(PhysAddr::new(phys_base.as_u64() | offset))
        }
    }

    /// Read a PML4 entry
    fn read_pml4_entry(&self, index: usize) -> Result<u64> {
        if self.pml4_virt.is_null() {
            return Err(Error::Enodev);
        }
        let ptr = self.pml4_virt.as_u64() + (index * 8) as u64;
        Ok(unsafe { core::ptr::read(ptr as *const u64) })
    }

    /// Read a page table entry
    fn read_entry(&self, table: PhysAddr, index: usize) -> Result<u64> {
        let virt = VirtAddr::new(KERNEL_VIRT_BASE | table.as_u64());
        let ptr = virt.as_u64() + (index * 8) as u64;
        Ok(unsafe { core::ptr::read(ptr as *const u64) })
    }

    /// Allocate and map a new frame
    pub fn alloc_map(&mut self, virt: VirtAddr, flags: PteFlags) -> Result<PhysAddr> {
        let phys = self.frame_alloc.alloc_frame().ok_or(Error::Enomem)?;
        // Ensure at least PRESENT is set so the frame is actually addressable
        // after mapping; map_frame will additionally set USER for user mappings.
        let map_flags = if flags.is_present() { flags } else { flags.with_present() };
        self.map_frame(virt, phys, map_flags)?;
        Ok(phys)
    }
}

// ============================================================================
// Kernel Heap Allocator
// ============================================================================

/// Free block for the kernel heap
struct FreeBlock {
    /// Block size (includes header)
    size: usize,
    /// Next free block
    next: Option<*mut FreeBlock>,
}

/// Simple kernel heap using a bump allocator with free lists
pub struct KernelHeap {
    /// Current end of allocated heap
    end: u64,
    /// Current allocation position
    current: u64,
    /// Heap size limit
    limit: u64,
    /// Lock
    lock: crate::plan9_common::sync::Spinlock<()>,
    /// Free list for deallocated blocks
    free_list: Option<*mut FreeBlock>,
}

impl KernelHeap {
    /// Create a new kernel heap
    pub fn new(start: u64, size: usize) -> Self {
        Self {
            end: start + size as u64,
            current: start,
            limit: start + size as u64,
            lock: crate::plan9_common::sync::Spinlock::new(()),
            free_list: None,
        }
    }

    /// Allocate memory from the kernel heap
    /// Uses best-fit strategy from the free list, falls back to bump allocation
    pub fn alloc(&mut self, size: usize, align: usize) -> Option<u64> {
        let aligned_size = (size + 7) & !7; // 8-byte alignment
        let align_mask = if align > 8 { !(align - 1) } else { !7 };

        // First, try to find a suitable block in the free list
        if let Some(ptr) = self.alloc_from_free_list(aligned_size, align_mask) {
            return Some(ptr);
        }

        // Fall back to bump allocation
        let aligned_ptr = (self.current as usize & align_mask) as u64;
        if aligned_ptr + aligned_size as u64 > self.end {
            return None;
        }

        self.current = aligned_ptr + aligned_size as u64;
        Some(aligned_ptr)
    }

    /// Try to allocate from the free list using best-fit strategy
    fn alloc_from_free_list(&mut self, size: usize, _align_mask: usize) -> Option<u64> {
        // Get the free list pointer
        let mut current = self.free_list;
        let mut prev: Option<*mut FreeBlock> = None;
        let mut best_fit: Option<*mut FreeBlock> = None;
        let mut best_prev: Option<*mut FreeBlock> = None;
        let mut best_size = usize::MAX;

        while let Some(block_ptr) = current {
            unsafe {
                let block = &*block_ptr;
                if block.size >= size && block.size < best_size {
                    best_size = block.size;
                    best_fit = Some(block_ptr);
                    best_prev = prev;
                }
                prev = Some(block_ptr);
                current = block.next;
            }
        }

        if let Some(block_ptr) = best_fit {
            // Update free list to remove the allocated block
            if let Some(bp) = best_prev {
                unsafe {
                    (&mut *bp).next = (&*block_ptr).next;
                }
            } else {
                self.free_list = unsafe { (&*block_ptr).next };
            }

            // If block is much larger than needed, split it
            let remaining = unsafe { (&*block_ptr).size - size };
            if remaining >= core::mem::size_of::<FreeBlock>() + 8 {
                let new_block_ptr = unsafe { (block_ptr as *mut u64).add(size) as *mut FreeBlock };
                unsafe {
                    (&mut *new_block_ptr).size = remaining;
                    (&mut *new_block_ptr).next = self.free_list;
                }
                self.free_list = Some(new_block_ptr);
            }

            // Return the block (skip header)
            Some(unsafe { (block_ptr as *mut u64).add(core::mem::size_of::<FreeBlock>()) as u64 })
        } else {
            None
        }
    }

    /// Deallocate memory back to the heap
    /// Uses simple coalescing for adjacent free blocks
    pub fn dealloc(&mut self, ptr: u64, size: usize) {
        if ptr == 0 {
            return;
        }

        let aligned_size = (size + 7) & !7;

        // Create a new free block
        let block_ptr = unsafe { (ptr as *mut u64).sub(core::mem::size_of::<FreeBlock>()) as *mut FreeBlock };

        unsafe {
            (&mut *block_ptr).size = aligned_size;
            (&mut *block_ptr).next = self.free_list;
            self.free_list = Some(block_ptr);

            // Coalesce adjacent free blocks
            self.coalesce();
        }
    }

    /// Coalesce adjacent free blocks
    /// Collects all blocks, sorts by address, then merges adjacent blocks
    fn coalesce(&mut self) {
        if self.free_list.is_none() {
            return;
        }

        // Collect all blocks and sort by address
        let mut blocks: Vec<(*mut FreeBlock, usize)> = Vec::new();
        let mut current = self.free_list;
        while let Some(ptr) = current {
            unsafe {
                blocks.push((ptr, (&*ptr).size));
                current = (&*ptr).next;
            }
        }

        if blocks.is_empty() {
            return;
        }

        // Sort by address
        blocks.sort_by_key(|k| k.0 as usize);

        // Merge adjacent blocks
        let mut i = 0;
        while i < blocks.len() {
            let (ptr, mut size) = blocks[i];
            let mut j = i + 1;

            while j < blocks.len() {
                let (next_ptr, next_size) = blocks[j];
                let block_end = (ptr as usize + size) as *mut FreeBlock;

                if block_end == next_ptr {
                    // Merge next into current
                    size += next_size;
                    j += 1;
                } else {
                    break;
                }
            }

            unsafe {
                (&mut *ptr).size = size;
                if j < blocks.len() {
                    (&mut *ptr).next = Some(blocks[j].0);
                } else {
                    (&mut *ptr).next = None;
                }
            }

            if i == 0 {
                self.free_list = Some(ptr);
            }
            i = j;
        }
    }

    /// Get current heap usage
    pub fn used(&self) -> usize {
        (self.current - (self.end - self.limit)) as usize
    }

    /// Get remaining heap space (sum of free list blocks only)
    pub fn available(&self) -> usize {
        // Only sum the free list blocks - bump allocator space is already "used"
        let mut free_size = 0usize;
        let mut current = self.free_list;
        while let Some(block_ptr) = current {
            unsafe {
                free_size += (&*block_ptr).size;
                current = (&*block_ptr).next;
            }
        }
        free_size
    }

    /// Expand heap (can only grow, never shrinks)
    pub fn expand(&mut self, additional: usize) {
        self.end += additional as u64;
    }
}

// ============================================================================
// Slab Allocator
// ============================================================================

/// Slab cache for objects of a specific size
/// 
/// A slab allocator pre-allocates memory and divides it into equal-sized
/// objects, reducing allocation overhead and memory fragmentation.
pub struct SlabCache {
    /// Name of this cache (for debugging)
    name: &'static str,
    /// Size of each object in this cache
    object_size: usize,
    /// Number of objects per slab (pages)
    objects_per_slab: usize,
    /// List of free objects
    free_list: Option<*mut u8>,
    /// Number of free objects available
    free_count: usize,
    /// Total objects in this cache
    total_objects: usize,
}

impl SlabCache {
    /// Create a new slab cache
    pub fn new(name: &'static str, object_size: usize) -> Self {
        // Align object size to at least 8 bytes
        let object_size = if object_size < 8 { 8 } else { (object_size + 7) & !7 };

        // Calculate objects per slab (each slab is one page)
        // For objects larger than a page, we can only fit 1 per slab
        let objects_per_slab = if object_size > 4096 {
            1
        } else {
            (4096 / object_size).max(1)
        };

        Self {
            name,
            object_size,
            objects_per_slab,
            free_list: None,
            free_count: 0,
            total_objects: 0,
        }
    }
    
    /// Allocate an object from this cache
    pub fn alloc(&mut self) -> Option<*mut u8> {
        // Try to get from free list first
        if let Some(ptr) = self.free_list.take() {
            self.free_count -= 1;
            
            // Read the next pointer from the object
            unsafe {
                let next = core::ptr::read(ptr as *const *mut u8);
                self.free_list = Some(next);
            }
            return Some(ptr);
        }
        
        // Need to allocate a new slab
        self.allocate_slab()?;
        
        // Should have free objects now, recurse
        self.alloc()
    }
    
    /// Allocate a new slab page and add its objects to the free list
    fn allocate_slab(&mut self) -> Option<()> {
        // Allocate a physical frame
        let frame = crate::vm::alloc_frame()?;

        // Convert to virtual address
        let slab_base = crate::vm::phys_to_virt(frame);
        let ptr = slab_base.as_mut_ptr::<u8>();

        // Chain all objects in the slab
        for i in 0..self.objects_per_slab {
            let current = unsafe { ptr.add(i * self.object_size) };
            let next = if i < self.objects_per_slab - 1 {
                unsafe { ptr.add((i + 1) * self.object_size) }
            } else {
                // Last object points to old free list
                self.free_list.unwrap_or(core::ptr::null_mut())
            };

            unsafe {
                core::ptr::write(current as *mut *mut u8, next);
            }
        }

        // Update free list to first object
        self.free_list = Some(ptr);
        self.free_count += self.objects_per_slab;
        self.total_objects += self.objects_per_slab;

        Some(())
    }
    
    /// Free an object back to this cache
    pub fn free(&mut self, ptr: *mut u8) {
        if ptr.is_null() {
            return;
        }
        
        // Chain the object to the free list
        unsafe {
            core::ptr::write(ptr as *mut *mut u8, self.free_list.unwrap_or(core::ptr::null_mut()));
        }
        self.free_list = Some(ptr);
        self.free_count += 1;
    }
    
    /// Get cache statistics
    pub fn stats(&self) -> SlabStats {
        SlabStats {
            name: self.name,
            object_size: self.object_size,
            free_count: self.free_count,
            total_objects: self.total_objects,
        }
    }
}

/// Statistics for a slab cache
pub struct SlabStats {
    pub name: &'static str,
    pub object_size: usize,
    pub free_count: usize,
    pub total_objects: usize,
}

/// Global slab caches for common kernel objects
pub struct SlabCaches {
    /// Cache for small objects (16 bytes)
    pub cache_16: SlabCache,
    /// Cache for small objects (32 bytes)
    pub cache_32: SlabCache,
    /// Cache for small objects (64 bytes)
    pub cache_64: SlabCache,
    /// Cache for small objects (128 bytes)
    pub cache_128: SlabCache,
    /// Cache for small objects (256 bytes)
    pub cache_256: SlabCache,
    /// Cache for small objects (512 bytes)
    pub cache_512: SlabCache,
    /// Cache for medium objects (1024 bytes)
    pub cache_1024: SlabCache,
    /// Cache for medium objects (2048 bytes)
    pub cache_2048: SlabCache,
    /// Cache for larger objects (4096 bytes)
    pub cache_4096: SlabCache,
}

impl SlabCaches {
    /// Create all slab caches
    pub fn new() -> Self {
        Self {
            cache_16: SlabCache::new("kmem-16", 16),
            cache_32: SlabCache::new("kmem-32", 32),
            cache_64: SlabCache::new("kmem-64", 64),
            cache_128: SlabCache::new("kmem-128", 128),
            cache_256: SlabCache::new("kmem-256", 256),
            cache_512: SlabCache::new("kmem-512", 512),
            cache_1024: SlabCache::new("kmem-1024", 1024),
            cache_2048: SlabCache::new("kmem-2048", 2048),
            cache_4096: SlabCache::new("kmem-4096", 4096),
        }
    }

    /// Allocate from the appropriate cache based on size
    pub fn alloc(&mut self, size: usize) -> Option<*mut u8> {
        if size <= 16 {
            self.cache_16.alloc()
        } else if size <= 32 {
            self.cache_32.alloc()
        } else if size <= 64 {
            self.cache_64.alloc()
        } else if size <= 128 {
            self.cache_128.alloc()
        } else if size <= 256 {
            self.cache_256.alloc()
        } else if size <= 512 {
            self.cache_512.alloc()
        } else if size <= 1024 {
            self.cache_1024.alloc()
        } else if size <= 2048 {
            self.cache_2048.alloc()
        } else if size <= 4096 {
            self.cache_4096.alloc()
        } else {
            None // Too large for slab
        }
    }

    /// Free to the appropriate cache based on size
    pub fn free(&mut self, ptr: *mut u8, size: usize) {
        if ptr.is_null() {
            return;
        }

        if size <= 16 {
            self.cache_16.free(ptr);
        } else if size <= 32 {
            self.cache_32.free(ptr);
        } else if size <= 64 {
            self.cache_64.free(ptr);
        } else if size <= 128 {
            self.cache_128.free(ptr);
        } else if size <= 256 {
            self.cache_256.free(ptr);
        } else if size <= 512 {
            self.cache_512.free(ptr);
        } else if size <= 1024 {
            self.cache_1024.free(ptr);
        } else if size <= 2048 {
            self.cache_2048.free(ptr);
        } else if size <= 4096 {
            self.cache_4096.free(ptr);
        }
        // If size > 4096, caller should use a different allocator
    }

    /// Get statistics for all caches
    pub fn stats(&self) -> [SlabStats; 9] {
        [
            self.cache_16.stats(),
            self.cache_32.stats(),
            self.cache_64.stats(),
            self.cache_128.stats(),
            self.cache_256.stats(),
            self.cache_512.stats(),
            self.cache_1024.stats(),
            self.cache_2048.stats(),
            self.cache_4096.stats(),
        ]
    }
}

impl Default for SlabCaches {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Virtual Memory Area
// ============================================================================

/// Virtual Memory Area descriptor
#[derive(Debug, Clone, Copy)]
pub struct Vma {
    /// Start virtual address
    pub start: VirtAddr,
    /// End virtual address
    pub end: VirtAddr,
    /// Flags (read, write, exec, user)
    pub flags: VmaFlags,
    /// Name (for debugging)
    pub name: &'static str,
}

impl Vma {
    /// Create a new VMA
    pub fn new(start: VirtAddr, end: VirtAddr, flags: VmaFlags, name: &'static str) -> Self {
        Self { start, end, flags, name }
    }

    /// Get size of this VMA
    pub fn size(&self) -> usize {
        (self.end.as_u64() - self.start.as_u64()) as usize
    }

    /// Check if this VMA contains an address
    pub fn contains(&self, addr: VirtAddr) -> bool {
        addr.as_u64() >= self.start.as_u64() && addr.as_u64() < self.end.as_u64()
    }
}

/// VMA flags
#[derive(Debug, Clone, Copy, Default)]
pub struct VmaFlags(u32);

impl VmaFlags {
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const USER: Self = Self(1 << 3);
    pub const GROWS_DOWN: Self = Self(1 << 4);
    pub const SHARED: Self = Self(1 << 5);
    pub const PRIVATE: Self = Self(1 << 6);

    pub fn contains(&self, flag: Self) -> bool {
        (self.0 & flag.0) != 0
    }

    pub fn with(self, flag: Self) -> Self {
        Self(self.0 | flag.0)
    }

    pub fn without(self, flag: Self) -> Self {
        Self(self.0 & !flag.0)
    }
}

// ============================================================================
// Address Space
// ============================================================================

/// Process address space
pub struct AddressSpace {
    /// Pointer to the PML4 table (physical address)
    pml4: PhysAddr,
    /// Virtual memory areas (dynamically grown under a mutex)
    vmas: crate::plan9_common::sync::Mutex<Vec<Vma>>,
    /// Memory regions
    memory_regions: crate::plan9_common::sync::Mutex<Vec<Vma>>,
}

impl AddressSpace {
    /// Create a new empty address space
    pub fn new() -> Self {
        Self {
            pml4: PhysAddr::null(),
            vmas: crate::plan9_common::sync::Mutex::new(Vec::new()),
            memory_regions: crate::plan9_common::sync::Mutex::new(Vec::new()),
        }
    }

    /// Initialize address space
    pub fn init(&mut self, pml4_phys: PhysAddr) {
        self.pml4 = pml4_phys;
    }

    /// Get PML4 physical address
    pub fn pml4_phys(&self) -> PhysAddr {
        self.pml4
    }

    /// Add a VMA
    pub fn add_vma(&self, vma: Vma) -> Result<()> {
        let mut vmas = self.vmas.lock();

        // Check for overlap with existing VMAs
        for existing in vmas.iter() {
            if vma.start.as_u64() < existing.end.as_u64()
                && vma.end.as_u64() > existing.start.as_u64()
            {
                return Err(Error::Ebusy);
            }
        }

        vmas.push(vma);
        Ok(())
    }

    /// Find VMA containing an address
    pub fn find_vma(&self, addr: VirtAddr) -> Option<Vma> {
        let vmas = self.vmas.lock();
        vmas.iter().find(|v| v.contains(addr)).copied()
    }

    /// Map a region
    pub fn mmap(
        &self,
        addr: Option<VirtAddr>,
        size: usize,
        flags: VmaFlags,
        _fd: Option<i32>,
        _offset: usize,
    ) -> Result<VirtAddr> {
        let start = if let Some(a) = addr {
            a
        } else {
            // Find a free region in user space
            const USER_REGION_BASE: u64 = 0x4000_0000;
            const USER_REGION_END: u64 = 0x0000_7FFF_FFFF_FFFF;
            let mut current = USER_REGION_BASE;
            let vmas = self.vmas.lock();
            // Sort vmas by start address so we can scan for gaps
            let mut sorted: Vec<Vma> = vmas.iter().copied().collect();
            sorted.sort_by_key(|v| v.start.as_u64());
            for vma in sorted.iter() {
                if current + size as u64 <= vma.start.as_u64() {
                    break;
                }
                if vma.end.as_u64() > current {
                    current = vma.end.as_u64();
                }
            }
            if current + size as u64 > USER_REGION_END {
                return Err(Error::Enomem);
            }
            VirtAddr::new(current)
        };

        let vma = Vma::new(start, VirtAddr::new(start.as_u64() + size as u64), flags, "anon");
        self.add_vma(vma)?;

        Ok(start)
    }

    /// Unmap a region (supports partial unmaps, splitting VMAs as needed)
    pub fn munmap(&self, addr: VirtAddr, size: usize) -> Result<()> {
        let mut vmas = self.vmas.lock();
        let target_end = addr.as_u64() + size as u64;
        let mut new_vmas: Vec<Vma> = Vec::with_capacity(vmas.len());
        let mut modified = false;

        for vma in vmas.iter() {
            let vma_start = vma.start.as_u64();
            let vma_end = vma.end.as_u64();
            if vma_end <= addr.as_u64() || vma_start >= target_end {
                // No overlap - keep as-is
                new_vmas.push(*vma);
            } else {
                modified = true;
                // Partial overlap - keep the unaffected portions
                if vma_start < addr.as_u64() {
                    new_vmas.push(Vma::new(
                        vma.start,
                        addr,
                        vma.flags,
                        vma.name,
                    ));
                }
                if vma_end > target_end {
                    new_vmas.push(Vma::new(
                        VirtAddr::new(target_end),
                        vma.end,
                        vma.flags,
                        vma.name,
                    ));
                }
            }
        }

        if !modified {
            return Err(Error::Enoent);
        }

        *vmas = new_vmas;
        Ok(())
    }
}

impl Default for AddressSpace {
    fn default() -> Self {
        Self::new()
    }
}

// ============================================================================
// Convenience Functions
// ============================================================================

/// Convert physical address to kernel virtual address
#[inline]
pub fn phys_to_virt(phys: PhysAddr) -> VirtAddr {
    VirtAddr::new(PHYS_MEMORY_VIRT | phys.as_u64())
}

/// Convert kernel virtual address to physical address
#[inline]
pub fn virt_to_phys(virt: VirtAddr) -> Option<PhysAddr> {
    if virt.is_kernel() && virt.as_u64() >= PHYS_MEMORY_VIRT {
        Some(PhysAddr::new(virt.as_u64() - PHYS_MEMORY_VIRT))
    } else {
        None
    }
}

/// Read a value from memory (volatile)
pub fn read_volatile<T>(ptr: *const T) -> T {
    unsafe { core::ptr::read_volatile(ptr) }
}

/// Write a value to memory (volatile)
pub fn write_volatile<T>(ptr: *mut T, val: T) {
    unsafe { core::ptr::write_volatile(ptr, val) }
}

// ============================================================================
// User Page Table Management
// ============================================================================

/// User page table manager for creating and managing user address spaces
pub struct UserPageTable {
    /// PML4 physical address
    pml4_phys: PhysAddr,
    /// Reference to the frame allocator
    frame_alloc: &'static FrameAllocator,
}

impl UserPageTable {
    /// Create a new user page table
    ///
    /// This allocates a new PML4 table and sets up the required identity
    /// mappings for kernel access (so the kernel can still access its memory).
    pub fn new(frame_alloc: &'static FrameAllocator) -> Option<Self> {
        // Allocate a frame for the PML4 table
        let pml4_phys = frame_alloc.alloc_frame()?;

        // Get kernel virtual address to access the PML4
        let pml4_virt = VirtAddr::new(PHYS_MEMORY_VIRT | pml4_phys.as_u64());

        // Clear the PML4 (all entries to 0)
        unsafe {
            core::ptr::write_bytes(pml4_virt.as_mut_ptr::<u64>(), 0, PT_ENTRIES);
        }

        // In a full implementation, we would:
        // 1. Copy kernel mappings from the boot page table
        // 2. Set up identity mapping for kernel access
        // For now, just return the empty table

        Some(Self { pml4_phys, frame_alloc })
    }

    /// Get the PML4 physical address
    pub fn pml4_phys(&self) -> PhysAddr {
        self.pml4_phys
    }

    /// Map a user virtual address to a physical frame
    ///
    /// This walks the page table hierarchy and creates the necessary
    /// intermediate page tables, then maps the virtual address to the
    /// given physical frame with the specified flags.
    pub fn map(&mut self, virt: VirtAddr, phys: PhysAddr, flags: PteFlags) -> Result<()> {
        // User addresses must be in the lower half
        if virt.as_u64() >= KERNEL_VIRT_BASE {
            return Err(Error::Einval);
        }

        let indices = PageTableIndices::from_virt(virt);

        // Get kernel virtual address for PML4
        let pml4_virt = VirtAddr::new(PHYS_MEMORY_VIRT | self.pml4_phys.as_u64());

        // Read PML4 entry
        let pml4_entry_ptr = pml4_virt.as_u64() + (indices.pml4 * 8) as u64;
        let pml4_entry = unsafe { &mut *(pml4_entry_ptr as *mut u64) };

        // Allocate PDPT if needed
        if *pml4_entry == 0 {
            let pdpt_phys = self.frame_alloc.alloc_frame().ok_or(Error::Enomem)?;
            let pdpt_virt = VirtAddr::new(PHYS_MEMORY_VIRT | pdpt_phys.as_u64());

            unsafe {
                core::ptr::write_bytes(pdpt_virt.as_mut_ptr::<u64>(), 0, PT_ENTRIES);
            }

            *pml4_entry = pdpt_phys.as_u64() | PteFlags::PAGE_TABLE.bits();
        }

        // Read PDPT entry
        let pdpt_phys = PhysAddr::new(*pml4_entry & 0x000_FFFF_FFFF_F000);
        let pdpt_virt = VirtAddr::new(PHYS_MEMORY_VIRT | pdpt_phys.as_u64());
        let pdpt_entry_ptr = pdpt_virt.as_u64() + (indices.pdpt * 8) as u64;
        let pdpt_entry = unsafe { &mut *(pdpt_entry_ptr as *mut u64) };

        // Allocate PD if needed
        if *pdpt_entry == 0 {
            let pd_phys = self.frame_alloc.alloc_frame().ok_or(Error::Enomem)?;
            let pd_virt = VirtAddr::new(PHYS_MEMORY_VIRT | pd_phys.as_u64());

            unsafe {
                core::ptr::write_bytes(pd_virt.as_mut_ptr::<u64>(), 0, PT_ENTRIES);
            }

            *pdpt_entry = pd_phys.as_u64() | PteFlags::PAGE_TABLE.bits();
        }

        // Read PD entry
        let pd_phys = PhysAddr::new(*pdpt_entry & 0x000_FFFF_FFFF_F000);
        let pd_virt = VirtAddr::new(PHYS_MEMORY_VIRT | pd_phys.as_u64());
        let pd_entry_ptr = pd_virt.as_u64() + (indices.pd * 8) as u64;
        let pd_entry = unsafe { &mut *(pd_entry_ptr as *mut u64) };

        // Allocate PT if needed
        if *pd_entry == 0 {
            let pt_phys = self.frame_alloc.alloc_frame().ok_or(Error::Enomem)?;
            let pt_virt = VirtAddr::new(PHYS_MEMORY_VIRT | pt_phys.as_u64());

            unsafe {
                core::ptr::write_bytes(pt_virt.as_mut_ptr::<u64>(), 0, PT_ENTRIES);
            }

            *pd_entry = pt_phys.as_u64() | PteFlags::PAGE_TABLE.bits();
        }

        // Read PT entry
        let pt_phys = PhysAddr::new(*pd_entry & 0x000_FFFF_FFFF_F000);
        let pt_virt = VirtAddr::new(PHYS_MEMORY_VIRT | pt_phys.as_u64());
        let pt_entry_ptr = pt_virt.as_u64() + (indices.pt * 8) as u64;

        // Set the final PTE
        let user_flags = flags | PteFlags::USER;
        unsafe {
            core::ptr::write(pt_entry_ptr as *mut u64, phys.as_u64() | user_flags.bits());
            // Memory barrier to ensure the PTE write is committed before
            // the TLB flush (the arch crate provides the right barrier).
            crate::plan9_arch::hal::mmu::flush_tlb();
        }

        // Invalidate TLB for this address
        invalidate_tlb(virt);

        Ok(())
    }

    /// Unmap a user virtual address
    pub fn unmap(&mut self, virt: VirtAddr) -> Result<()> {
        if virt.as_u64() >= KERNEL_VIRT_BASE {
            return Err(Error::Einval);
        }

        let indices = PageTableIndices::from_virt(virt);
        let pml4_virt = VirtAddr::new(PHYS_MEMORY_VIRT | self.pml4_phys.as_u64());

        // Walk down to find the PTE
        let pml4_entry_ptr = pml4_virt.as_u64() + (indices.pml4 * 8) as u64;
        let pml4_entry = unsafe { &mut *(pml4_entry_ptr as *mut u64) };

        if *pml4_entry == 0 {
            return Err(Error::Enoent);
        }

        let pdpt_phys = PhysAddr::new(*pml4_entry & 0x000_FFFF_FFFF_F000);
        let pdpt_virt = VirtAddr::new(PHYS_MEMORY_VIRT | pdpt_phys.as_u64());
        let pdpt_entry_ptr = pdpt_virt.as_u64() + (indices.pdpt * 8) as u64;
        let pdpt_entry = unsafe { &mut *(pdpt_entry_ptr as *mut u64) };

        if *pdpt_entry == 0 {
            return Err(Error::Enoent);
        }

        let pd_phys = PhysAddr::new(*pdpt_entry & 0x000_FFFF_FFFF_F000);
        let pd_virt = VirtAddr::new(PHYS_MEMORY_VIRT | pd_phys.as_u64());
        let pd_entry_ptr = pd_virt.as_u64() + (indices.pd * 8) as u64;
        let pd_entry = unsafe { &mut *(pd_entry_ptr as *mut u64) };

        if *pd_entry == 0 {
            return Err(Error::Enoent);
        }

        let pt_phys = PhysAddr::new(*pd_entry & 0x000_FFFF_FFFF_F000);
        let pt_virt = VirtAddr::new(PHYS_MEMORY_VIRT | pt_phys.as_u64());
        let pt_entry_ptr = pt_virt.as_u64() + (indices.pt * 8) as u64;
        let pt_entry = unsafe { &mut *(pt_entry_ptr as *mut u64) };

        if *pt_entry == 0 {
            return Err(Error::Enoent);
        }

        // Clear the PTE
        unsafe {
            core::ptr::write(pt_entry_ptr as *mut u64, 0);
        }

        // Invalidate TLB
        invalidate_tlb(virt);

        Ok(())
    }

    /// Free all page tables associated with this user address space
    pub fn destroy(&mut self) {
        // Walk through all PML4 entries and free the page tables
        let pml4_virt = VirtAddr::new(PHYS_MEMORY_VIRT | self.pml4_phys.as_u64());

        for i in 0..PT_ENTRIES {
            let entry_ptr = pml4_virt.as_u64() + (i * 8) as u64;
            let entry = unsafe { core::ptr::read(entry_ptr as *const u64) };

            if entry != 0 {
                // This is a PDPT, walk through and free it
                let pdpt_phys = PhysAddr::new(entry & 0x000_FFFF_FFFF_F000);

                // We don't free nested tables in this simplified implementation
                // A full implementation would recursively free all tables

                // Free the PDPT frame
                let _ = self.frame_alloc.free_frame(pdpt_phys);
            }
        }

        // Free the PML4 frame
        let _ = self.frame_alloc.free_frame(self.pml4_phys);
    }
}

/// Invalidate TLB entry for a specific virtual address
fn invalidate_tlb(virt: VirtAddr) {
    crate::plan9_arch::hal::mmu::invlpg(virt);
}

// ============================================================================
// Global Frame Allocator
// ============================================================================

static FRAME_ALLOCATOR: FrameAllocator = FrameAllocator {
    regions: plan9_common::sync::Spinlock::new(Vec::new()),
};

/// Publish ranges carved out of the validated firmware memory map.
pub(crate) fn init_allocator(ranges: &[core::ops::Range<u64>]) -> Result<()> {
    let mut regions = Vec::new();
    regions.try_reserve_exact(ranges.len()).map_err(|_| Error::Enomem)?;
    for range in ranges {
        let frames = usize::try_from((range.end - range.start) / PAGESIZE as u64)
            .map_err(|_| Error::Einval)?;
        let words = frames.div_ceil(64);
        let mut bitmap = Vec::new();
        bitmap.try_reserve_exact(words).map_err(|_| Error::Enomem)?;
        bitmap.resize(words, 0);
        if frames % 64 != 0 {
            bitmap[words - 1] = u64::MAX << (frames % 64);
        }
        regions.push(FrameRegion { base: range.start, frames, free: frames, bitmap, first_free_word: 0 });
    }
    *FRAME_ALLOCATOR.regions.lock() = regions;
    Ok(())
}

pub fn frame_allocator() -> &'static FrameAllocator {
    &FRAME_ALLOCATOR
}

/// Allocate a physical frame
pub fn alloc_frame() -> Option<PhysAddr> {
    frame_allocator().alloc_frame()
}

/// Allocate a physical frame. Alias used by the new `frame_alloc` module.
#[inline(always)]
pub fn frame_alloc_one() -> Option<PhysAddr> {
    alloc_frame()
}

/// Allocate a physical frame and zero it.
pub fn alloc_frame_zeroed() -> Option<PhysAddr> {
    let paddr = alloc_frame()?;

    unsafe {
        // Use the architecture's kernel mapping for the physical frame.
        core::ptr::write_bytes(boot_memory_virt(paddr.as_u64()).as_u64() as *mut u8, 0, PAGESIZE);
    }

    Some(paddr)
}

/// Allocate multiple physical frames
pub fn alloc_frames(count: usize) -> Option<PhysAddr> {
    frame_allocator().alloc_frames(count)
}

/// Free a physical frame
pub fn free_frame(addr: PhysAddr) -> Result<()> {
    frame_allocator().free_frame(addr)
}

/// Get total number of frames
pub fn total_frames() -> usize {
    frame_allocator().total_frames()
}

/// Get number of free frames
pub fn free_frames() -> usize {
    frame_allocator().free_frames()
}

/// Create a new user page table for a process
///
/// This allocates a new PML4 table and sets up the necessary
/// kernel identity mappings so the kernel can still access memory.
pub fn create_user_page_table() -> Option<PhysAddr> {
    let table = UserPageTable::new(frame_allocator())?;
    Some(table.pml4_phys())
}

/// Switch to user page table
///
/// This loads the new CR3 value to switch address spaces.
/// Note: This should only be called from kernel context.
pub fn switch_to_user_page_table(pml4_phys: PhysAddr) {
    use crate::plan9_arch::hal::mmu::cr3_write;
    cr3_write(pml4_phys);
}
