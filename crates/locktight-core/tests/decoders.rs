//! Broken input for everything that reads data from outside: files from Drive and text from a
//! recovery kit or a key file. Each decoder has to refuse it or return the right contents. It must
//! never crash and never return something else.
//!
//! More rounds: `DECODER_ROUNDS=200000 cargo test --release -p locktight-core --test decoders`

use locktight_core::backup::key::BackupKey;
use locktight_core::crypto::{KdfParams, RecoverySeed, SecretKey32, VaultKeys, random_array};
use locktight_core::format::{BlobBuilder, BlobHeader, Geometry, decrypt_frames};
use locktight_core::kit::{kit_text, words_from_text};
use locktight_core::snapshot::{decode_snapshot, encode_snapshot};
use locktight_core::vaultfile::{KeyFile, VaultConfig};
use rand::rngs::StdRng;
use rand::{Rng, RngExt, SeedableRng};

fn rounds(n: usize) -> usize {
    std::env::var("DECODER_ROUNDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(n)
}

fn keys() -> VaultKeys {
    VaultKeys::new(SecretKey32::random(), random_array())
}

/// One to three changes: a bit, a byte, a stretch moved, zeroed or random, cut short, made longer.
fn spoil(rng: &mut StdRng, data: &[u8]) -> Vec<u8> {
    let mut d = data.to_vec();
    for _ in 0..rng.random_range(1..=3) {
        if d.is_empty() {
            d = vec![0; rng.random_range(0..64)];
            continue;
        }
        // Half of the changes near the beginning, where the lengths and headers are.
        let span = if rng.random_bool(0.5) {
            d.len().min(8192)
        } else {
            d.len()
        };
        let i = rng.random_range(0..span);
        let n = rng.random_range(1..=(d.len() - i).min(5000));
        match rng.random_range(0..8) {
            0 | 1 => d[i] ^= 1 << rng.random_range(0..8),
            2 => d[i] = rng.random(),
            3 => d[i..i + n].fill(0),
            4 => rng.fill_bytes(&mut d[i..i + n]),
            5 => {
                let to = rng.random_range(0..=d.len() - n);
                d.copy_within(i..i + n, to);
            }
            6 => d.truncate(i),
            _ => {
                let end = d.len();
                d.resize(end + n, 0);
                rng.fill_bytes(&mut d[end..]);
            }
        }
    }
    d
}

#[test]
fn broken_file_lists_are_refused() {
    let k = keys();
    let mut rng = StdRng::seed_from_u64(1);
    let list: Vec<u8> = (0..40_000u32).flat_map(|i| (i / 7).to_be_bytes()).collect();
    let (good, _) = encode_snapshot(&k, 7, Some(6), 123, &list, 3).unwrap();
    assert_eq!(decode_snapshot(&k, &good).unwrap().1, list);
    let mut opened = 0;
    for i in 0..rounds(300) {
        let bad = spoil(&mut rng, &good);
        if let Ok((info, got)) = decode_snapshot(&k, &bad) {
            // Only the random bytes at the end may differ. Nothing reads them.
            assert!(got == list && info.version == 7, "round {i}");
            assert_eq!(bad[..good.len() / 2], good[..good.len() / 2], "round {i}");
            opened += 1;
        }
    }
    println!("{opened} opened, with changes in the unused bytes only");
    for size in [0, 1, 31, 127, 128, 4096, 1 << 20, 1 << 21] {
        let mut junk = vec![0; size];
        rng.fill_bytes(&mut junk);
        assert!(decode_snapshot(&k, &junk).is_err());
        assert!(decode_snapshot(&k, &vec![0; size]).is_err());
    }
}

#[test]
fn broken_settings_are_refused() {
    let k = keys();
    let mut rng = StdRng::seed_from_u64(2);
    let seed = RecoverySeed::generate();
    let config =
        VaultConfig::new(&k, Geometry::PRODUCTION, &seed.kem_secret().public(), 1).unwrap();
    let good = config.seal_for_drive().unwrap();
    for i in 0..rounds(300) {
        let bad = spoil(&mut rng, &good);
        if bad != good {
            assert!(
                VaultConfig::open_from_drive(&seed, &bad).is_err(),
                "round {i}"
            );
        }
    }
    // The plain copy on the Mac.
    let json = serde_json::to_vec(&config).unwrap();
    for i in 0..rounds(20_000) {
        let bad = spoil(&mut rng, &json);
        if let Ok(c) = serde_json::from_slice::<VaultConfig>(&bad)
            && c.verify(&k).is_ok()
        {
            assert_eq!(c, config, "round {i}");
        }
    }
}

#[test]
fn broken_key_files_on_the_mac_are_refused() {
    let k = keys();
    let mut rng = StdRng::seed_from_u64(3);
    let mut file = KeyFile::wrap(&k, b"right", KdfParams::INSECURE_FAST).unwrap();
    let quick = file.add_quick(&k, 1);
    let json = serde_json::to_vec(&file).unwrap();
    for i in 0..rounds(20_000) {
        let bad = spoil(&mut rng, &json);
        let Ok(mut f) = serde_json::from_slice::<KeyFile>(&bad) else {
            continue;
        };
        if let Ok(got) = f.unwrap_quick(&quick) {
            assert_eq!(got.master().expose(), k.master().expose(), "round {i}");
        }
        // Large but allowed settings only cost time, so they are left out here.
        if f.kdf.m_cost_kib > 4096 && f.kdf.m_cost_kib <= 8 << 20 {
            f.kdf.m_cost_kib = 64;
        }
        if let Ok(got) = f.unwrap(b"right") {
            assert_eq!(got.master().expose(), k.master().expose(), "round {i}");
        }
    }
}

#[test]
fn broken_blobs_are_refused() {
    let k = keys();
    let mut rng = StdRng::seed_from_u64(4);
    let g = Geometry::new(1 << 20).unwrap();
    let id = k.names().new_blob_id();
    let mut b = BlobBuilder::with_id(&k, g, 1 << 18, id);
    b.append(&vec![0x5a; 700_000]);
    let blob = b.into_bytes();
    let good = blob.read(0, g.blob_size as usize).to_vec();
    let plain = blob.into_plaintext();
    for i in 0..rounds(400) {
        let bad = spoil(&mut rng, &good);
        let head = &bad[..bad.len().min(64)];
        if let Ok(h) = BlobHeader::decode(&k, head) {
            assert!(h.blob_id == id && head == &good[..64], "round {i}");
        }
        // Any run of frames, as a read of part of a file fetches it.
        let first = rng.random_range(0..g.frame_count());
        let last = rng.random_range(first + 1..=g.frame_count());
        let (off, len) = g.ct_span(first, last);
        let end = ((off + len) as usize).min(bad.len());
        let part = bad.get(off as usize..end).unwrap_or(&[]);
        if let Ok(got) = decrypt_frames(&k, g, &id, first, part) {
            // Fewer frames than asked for are noticed by their length.
            let mut want = plain.clone();
            want.resize(g.capacity() as usize, 0);
            let (from, _) = g.pt_span(first, last);
            let want = &want[from as usize..from as usize + got.len()];
            assert!(got[..] == *want, "round {i}");
        }
    }
}

/// Changes a person or a bad copy makes to a text file.
fn mistype(rng: &mut StdRng, text: &str) -> String {
    let mut t: Vec<char> = text.chars().collect();
    let odd = [
        '\u{0}', 'é', '界', '\u{202e}', '\r', '\n', ' ', '-', ':', '0', 'O', 'l', 'z',
    ];
    for _ in 0..rng.random_range(1..=4) {
        if t.is_empty() {
            break;
        }
        let i = rng.random_range(0..t.len());
        let n = rng.random_range(1..=(t.len() - i).min(60));
        match rng.random_range(0..6) {
            0 => t[i] = odd[rng.random_range(0..odd.len())],
            1 => t.insert(i, odd[rng.random_range(0..odd.len())]),
            2 => {
                t.remove(i);
            }
            3 => {
                t.drain(i..i + n);
            }
            4 => {
                let part: Vec<char> = t[i..i + n].to_vec();
                let to = rng.random_range(0..=t.len());
                t.splice(to..to, part);
            }
            _ => {
                let j = rng.random_range(0..t.len());
                t.swap(i, j);
            }
        }
    }
    t.into_iter().collect()
}

#[test]
fn mistyped_kits_and_key_files_never_give_another_key() {
    let mut rng = StdRng::seed_from_u64(5);
    let words = RecoverySeed::generate().to_words();
    let kit = kit_text(&words, "00112233445566778899aabbccddeeff", 1_700_000_000);
    let (mut right, mut refused, mut other) = (0, 0, 0);
    for _ in 0..rounds(20_000) {
        let read = words_from_text(&mistype(&mut rng, &kit))
            .and_then(|w| RecoverySeed::from_words(&w).map(|s| s.to_words()));
        match read {
            Ok(w) if *w == *words => right += 1,
            Ok(_) => other += 1,
            Err(_) => refused += 1,
        }
    }
    // 24 words carry 8 bits of checksum: about 1 in 256 wrong lists of words looks right. Such
    // words then open no vault.
    println!("recovery kit: {right} right, {refused} refused, {other} other words");
    assert!(other * 100 < refused, "{other} of {refused}");

    let key = BackupKey::generate();
    let file = key.file_text("ABCD-EFGH", 1_700_000_000, None).unwrap();
    let (mut right, mut refused, mut other) = (0, 0, 0);
    for _ in 0..rounds(20_000) {
        let typed = mistype(&mut rng, &file);
        match BackupKey::parse(&typed, None) {
            Ok(k) if *k.to_words() == *key.to_words() => right += 1,
            Ok(_) => {
                other += 1;
                println!("another key from:\n{typed}");
            }
            Err(_) => refused += 1,
        }
    }
    println!("backup key file: {right} right, {refused} refused, {other} other keys");
    assert_eq!(other, 0, "the file holds the key twice, with a checksum");
}
