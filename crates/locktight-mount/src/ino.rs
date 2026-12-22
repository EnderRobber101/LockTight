//! File ids ("inodes") seen by the NFS client.
//!
//! * Catalog nodes keep their catalog `node_id` (the root is 1), so handles stay valid across
//!   renames and staged edits.
//! * Items created on the mount and not yet committed get ids from `OVERLAY_BASE` up.
//! * Entries inside a browsable `.zip` get `ZIP_BASE | node << 24 | entry` (entry 0 is the
//!   virtual folder itself).

pub const OVERLAY_BASE: u64 = 1 << 61;
pub const ZIP_BASE: u64 = 1 << 62;
const ZIP_ENTRY_BITS: u32 = 24;
pub const ZIP_MAX_ENTRIES: u32 = (1 << ZIP_ENTRY_BITS) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ino {
    Base(i64),
    Overlay(u64),
    Zip { node: i64, entry: u32 },
}

impl Ino {
    pub fn from_u64(x: u64) -> Ino {
        if x >= ZIP_BASE {
            let v = x - ZIP_BASE;
            Ino::Zip {
                node: (v >> ZIP_ENTRY_BITS) as i64,
                entry: (v & ZIP_MAX_ENTRIES as u64) as u32,
            }
        } else if x >= OVERLAY_BASE {
            Ino::Overlay(x)
        } else {
            Ino::Base(x as i64)
        }
    }

    pub fn to_u64(self) -> u64 {
        match self {
            Ino::Base(n) => n as u64,
            Ino::Overlay(x) => x,
            Ino::Zip { node, entry } => ZIP_BASE | ((node as u64) << ZIP_ENTRY_BITS) | entry as u64,
        }
    }

    pub fn zip(node: i64, entry: u32) -> u64 {
        Ino::Zip { node, entry }.to_u64()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        for i in [
            Ino::Base(1),
            Ino::Base(123_456_789),
            Ino::Overlay(OVERLAY_BASE + 7),
            Ino::Zip { node: 42, entry: 0 },
            Ino::Zip {
                node: (1 << 37) - 1,
                entry: ZIP_MAX_ENTRIES,
            },
        ] {
            assert_eq!(Ino::from_u64(i.to_u64()), i);
        }
    }
}
