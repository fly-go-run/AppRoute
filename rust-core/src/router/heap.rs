//! Requested bytes still owned by Rust allocations in the Linux router build.
//! Keep System (musl on R66S). Never allocate, log, take locks or panic inside
//! the hooks. Native malloc, mmap, stacks and allocator overhead aren't counted.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

#[derive(Default)]
struct Meter {
    live: AtomicUsize,
    peak: AtomicUsize,
    blocks: AtomicUsize,
}

#[global_allocator]
static HEAP: Meter = Meter {
    live: AtomicUsize::new(0),
    peak: AtomicUsize::new(0),
    blocks: AtomicUsize::new(0),
};

impl Meter {
    fn add(&self, bytes: usize) {
        let live = self.live.fetch_add(bytes, Relaxed).wrapping_add(bytes);
        if live > self.peak.load(Relaxed) {
            self.peak.fetch_max(live, Relaxed);
        }
    }

    fn allocated(&self, ptr: *mut u8, size: usize) -> *mut u8 {
        if !ptr.is_null() {
            self.add(size);
            self.blocks.fetch_add(1, Relaxed);
        }
        ptr
    }

    fn resized(&self, ptr: *mut u8, old: usize, new: usize) -> *mut u8 {
        // A failed realloc leaves the original allocation live.
        if !ptr.is_null() {
            if new > old {
                self.add(new - old);
            } else if old > new {
                self.live.fetch_sub(old - new, Relaxed);
            }
        }
        ptr
    }

    fn snapshot(&self) -> (usize, usize, usize) {
        // Individual relaxed counters, not a stop-the-world snapshot.
        let live = self.live.load(Relaxed);
        (
            live,
            self.peak.load(Relaxed).max(live),
            self.blocks.load(Relaxed),
        )
    }
}

// SAFETY: allocations, alignment and pointer ownership pass unchanged to System.
// Only successful operations change the byte count. No pointer is retained.
unsafe impl GlobalAlloc for Meter {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.allocated(unsafe { System.alloc(layout) }, layout.size())
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.allocated(unsafe { System.alloc_zeroed(layout) }, layout.size())
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.live.fetch_sub(layout.size(), Relaxed);
        self.blocks.fetch_sub(1, Relaxed);
        unsafe { System.dealloc(ptr, layout) };
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        self.resized(
            unsafe { System.realloc(ptr, layout, size) },
            layout.size(),
            size,
        )
    }
}

pub(super) fn snapshot() -> (usize, usize, usize) {
    HEAP.snapshot()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resize_failure_and_release_preserve_accounting() {
        let m = Meter::default();
        let layout = |n| Layout::from_size_align(n, 64).unwrap();
        unsafe {
            let a = m.alloc_zeroed(layout(128));
            assert!(!a.is_null());
            assert_eq!(a.align_offset(64), 0);
            assert_eq!(*a, 0);
            let b = m.alloc(layout(16));
            assert!(!b.is_null());
            assert_eq!(m.snapshot(), (144, 144, 2));
            m.allocated(std::ptr::null_mut(), 32);
            m.resized(std::ptr::null_mut(), 128, 512);
            assert_eq!(m.snapshot(), (144, 144, 2));
            let a = m.realloc(a, layout(128), 256);
            assert!(!a.is_null());
            assert_eq!(m.snapshot(), (272, 272, 2));
            let a = m.realloc(a, layout(256), 32);
            assert!(!a.is_null());
            assert_eq!(m.snapshot(), (48, 272, 2));
            m.dealloc(b, layout(16));
            m.dealloc(a, layout(32));
            assert_eq!(m.snapshot(), (0, 272, 0));
        }
    }

    #[test]
    fn concurrent_allocations_return_to_baseline() {
        let m = Meter::default();
        std::thread::scope(|s| {
            for size in [16, 128, 1024, 4096] {
                let m = &m;
                s.spawn(move || {
                    let layout = Layout::from_size_align(size, 8).unwrap();
                    for _ in 0..2000 {
                        unsafe {
                            let p = m.alloc(layout);
                            assert!(!p.is_null());
                            m.dealloc(p, layout);
                        }
                    }
                });
            }
        });
        let (live, peak, blocks) = m.snapshot();
        assert_eq!((live, blocks), (0, 0));
        assert!((4096..=5264).contains(&peak));
    }
}
