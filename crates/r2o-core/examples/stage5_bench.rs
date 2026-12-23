//! Воспроизводимый микробенчмарк Stage 5 для общих парсеров r2o-core.
//!
//! Запуск: `cargo run --release -p r2o-core --example stage5_bench`.
//! Сравниваются битовая карта с `[bool; 2048]`, поиск границ заголовка
//! через `memchr`/`memmem` с ручным перебором и разбор DNS-имени без
//! промежуточного `Vec<String>`.

use memchr::{memchr, memmem::Finder};
use r2o_core::bitmap::Bitmap;
use r2o_core::dns::{build_address_query, observed_meta_question};
use r2o_core::meta;
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct CountingAllocator;

static MEASURING: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static ALLOCATED_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() && MEASURING.load(Ordering::Relaxed) {
            ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
            ALLOCATED_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

struct AllocationSnapshot {
    allocations: usize,
    bytes: usize,
}

fn measure_allocations<T>(run: impl FnOnce() -> T) -> (T, AllocationSnapshot) {
    ALLOCATIONS.store(0, Ordering::Relaxed);
    ALLOCATED_BYTES.store(0, Ordering::Relaxed);
    MEASURING.store(true, Ordering::Relaxed);
    let result = run();
    MEASURING.store(false, Ordering::Relaxed);
    (
        result,
        AllocationSnapshot {
            allocations: ALLOCATIONS.load(Ordering::Relaxed),
            bytes: ALLOCATED_BYTES.load(Ordering::Relaxed),
        },
    )
}

fn ns_per_op(elapsed: Duration, operations: usize) -> f64 {
    elapsed.as_nanos() as f64 / operations as f64
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let value = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([value[0], value[1]]))
}

fn legacy_read_name(message: &[u8], offset: &mut usize) -> Option<String> {
    let mut position = *offset;
    let mut jumped = false;
    let mut hops = 0;
    let mut labels = Vec::<String>::new();
    let mut wire_len = 0_usize;
    loop {
        let byte = *message.get(position)?;
        if byte == 0 {
            if !jumped {
                *offset = position + 1;
            }
            break;
        }
        if byte & 0xc0 == 0xc0 {
            let second = *message.get(position + 1)?;
            let target = (usize::from(byte & 0x3f) << 8) | usize::from(second);
            if target >= position || target >= message.len() || hops >= 16 {
                return None;
            }
            if !jumped {
                *offset = position + 2;
                jumped = true;
            }
            position = target;
            hops += 1;
            continue;
        }
        if byte & 0xc0 != 0 || byte > 63 {
            return None;
        }
        let label_len = usize::from(byte);
        let label_end = position.checked_add(1 + label_len)?;
        let label = message.get(position + 1..label_end)?;
        wire_len = wire_len.checked_add(label_len + 1)?;
        if wire_len > 255 {
            return None;
        }
        let label = std::str::from_utf8(label).ok()?.to_ascii_lowercase();
        if label.contains('.') {
            return None;
        }
        labels.push(label);
        position = label_end;
    }
    Some(labels.join("."))
}

fn legacy_observed_meta_question(wire: &[u8]) -> Option<String> {
    if wire.len() > 4096 || wire.get(2)? & 0xf8 != 0 || read_u16(wire, 4)? != 1 {
        return None;
    }
    let mut offset = 12;
    let host = legacy_read_name(wire, &mut offset)?;
    let kind = read_u16(wire, offset)?;
    if read_u16(wire, offset + 2)? != 1 {
        return None;
    }
    (matches!(kind, 1 | 28 | 65) && meta::product(&host).is_some()).then_some(host)
}

fn benchmark_bitmap(iterations: usize) {
    const BITS: usize = 2048;
    let started = Instant::now();
    let mut accumulator = 0_usize;
    for _ in 0..iterations {
        let mut seen = [false; BITS];
        for item in &mut seen {
            *item = true;
        }
        let prefix = seen.iter().take_while(|value| **value).count();
        accumulator ^= black_box(prefix);
    }
    let bool_elapsed = started.elapsed();

    let started = Instant::now();
    for _ in 0..iterations {
        let mut seen = Bitmap::<32>::new();
        for index in 0..BITS {
            seen.insert(index);
        }
        accumulator ^= black_box(seen.filled_prefix());
    }
    let bitmap_elapsed = started.elapsed();
    black_box(accumulator);
    println!(
        "bitmap bits={BITS} iterations={iterations} bool_ns={:.1} bitmap_ns={:.1} bool_size={} bitmap_size={}",
        ns_per_op(bool_elapsed, iterations),
        ns_per_op(bitmap_elapsed, iterations),
        std::mem::size_of::<[bool; BITS]>(),
        std::mem::size_of::<Bitmap<32>>(),
    );
}

fn benchmark_http_delimiters(iterations: usize) {
    let header = b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 512\r\nConnection: keep-alive\r\nX-Trace: abcdef0123456789\r\n\r\n{\"ok\":true}";
    let finder = Finder::new(b"\r\n\r\n");
    let started = Instant::now();
    let mut accumulator = 0_usize;
    for _ in 0..iterations {
        accumulator ^= header
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap_or(0);
        accumulator ^= header.iter().position(|byte| *byte == b':').unwrap_or(0);
    }
    let manual_elapsed = started.elapsed();

    let started = Instant::now();
    for _ in 0..iterations {
        accumulator ^= finder.find(black_box(header)).unwrap_or(0);
        accumulator ^= memchr(b':', black_box(header)).unwrap_or(0);
    }
    let memchr_elapsed = started.elapsed();
    black_box(accumulator);
    println!(
        "http_delimiters iterations={iterations} manual_ns={:.1} memchr_ns={:.1} header_bytes={}",
        ns_per_op(manual_elapsed, iterations),
        ns_per_op(memchr_elapsed, iterations),
        header.len(),
    );
}

fn benchmark_dns_name(iterations: usize) {
    let query = build_address_query(0x1234, "api.telegram.example.org", 1).unwrap();
    let (current, current_alloc) = measure_allocations(|| {
        let mut value = 0_usize;
        for _ in 0..iterations {
            value +=
                black_box(observed_meta_question(black_box(&query))).map_or(0, |name| name.len());
        }
        value
    });
    let (legacy, legacy_alloc) = measure_allocations(|| {
        let mut value = 0_usize;
        for _ in 0..iterations {
            value += black_box(legacy_observed_meta_question(black_box(&query)))
                .map_or(0, |name| name.len());
        }
        value
    });
    assert_eq!(current, legacy);

    let started = Instant::now();
    let mut accumulator = 0_usize;
    for _ in 0..iterations {
        accumulator +=
            black_box(observed_meta_question(black_box(&query))).map_or(0, |name| name.len());
    }
    let current_elapsed = started.elapsed();
    let started = Instant::now();
    for _ in 0..iterations {
        accumulator += black_box(legacy_observed_meta_question(black_box(&query)))
            .map_or(0, |name| name.len());
    }
    let legacy_elapsed = started.elapsed();
    black_box(accumulator);
    println!(
        "dns_name iterations={iterations} legacy_ns={:.1} current_ns={:.1} legacy_allocs={} current_allocs={} legacy_bytes={} current_bytes={}",
        ns_per_op(legacy_elapsed, iterations),
        ns_per_op(current_elapsed, iterations),
        legacy_alloc.allocations,
        current_alloc.allocations,
        legacy_alloc.bytes,
        current_alloc.bytes,
    );
}

fn main() {
    let iterations = std::env::var("R2O_STAGE5_BENCH_ITERS")
        .ok()
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(20_000);
    benchmark_bitmap(iterations.max(100));
    benchmark_http_delimiters(iterations.max(100));
    benchmark_dns_name(iterations.max(100));
}
