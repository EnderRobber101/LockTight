//! Freed memory goes back to macOS (see `memory`). One test, because it measures the whole
//! program.

use locktight_core::crypto::KdfParams;
use locktight_core::memory::{ReturnLarge, footprint};

#[global_allocator]
static ALLOCATOR: ReturnLarge = ReturnLarge;

const MIB: usize = 1 << 20;

fn pattern(i: usize) -> u8 {
    (i / 7 + i / 4099) as u8
}

#[test]
fn large_blocks_keep_their_contents_and_are_given_back() {
    // Contents survive growing and shrinking across the 1 MiB line, in small and big steps.
    let mut v: Vec<u8> = Vec::new();
    for i in 0..5 * MIB + 123 {
        v.push(pattern(i)); // reallocates as it grows
    }
    for size in [5 * MIB + 5, 3 * MIB + 1, MIB, MIB - 1, 40, 0] {
        v.truncate(size);
        v.shrink_to_fit();
        assert!(
            v.iter().enumerate().all(|(i, b)| *b == pattern(i)),
            "{size}"
        );
    }
    let z = vec![0u8; 9 * MIB + 1];
    assert!(z.iter().all(|b| *b == 0));
    drop(z);

    // Several threads at once, as during an upload.
    std::thread::scope(|s| {
        for t in 0..8usize {
            s.spawn(move || {
                for n in 0..200 {
                    let size = (n * 37 + t) % 6 * MIB / 2 + n;
                    let b = vec![(n + t) as u8; size];
                    assert!(b.iter().all(|x| *x == (n + t) as u8));
                }
            });
        }
    });

    // The passphrase check's memory is gone right after it.
    let Some(before) = footprint() else { return };
    let kdf = KdfParams {
        m_cost_kib: 256 * 1024,
        t_cost: 1,
        p_cost: 4,
    };
    kdf.derive(b"a passphrase", b"saltsaltsaltsalt").unwrap();
    let mut big = vec![1u8; 200 * MIB];
    big[7] = 2;
    let during = footprint().unwrap();
    assert!(
        during > before + 190 * MIB as u64,
        "the measurement does not see memory in use"
    );
    drop(big);
    let grew = footprint().unwrap().saturating_sub(before) / MIB as u64;
    assert!(grew < 16, "{grew} MiB kept after freeing");
}
