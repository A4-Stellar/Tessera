//! ZSTD compression for archived partitions (issue #48). Objects are compressed before their SHA-256 is recorded
//! in the manifest, so the digest always covers the bytes that are stored and served.

use std::io;

/// ZSTD level 3: the usual speed/ratio balance for archive writes.
pub const ZSTD_LEVEL: i32 = 3;

pub fn compress_partition(raw: &[u8]) -> io::Result<Vec<u8>> {
    zstd::stream::encode_all(raw, ZSTD_LEVEL)
}

pub fn decompress_partition(compressed: &[u8]) -> io::Result<Vec<u8>> {
    zstd::stream::decode_all(compressed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_partition_bytes() {
        let raw = b"ledger,event\n10000,transfer\n".repeat(50);
        let packed = compress_partition(&raw).unwrap();
        assert!(packed.len() < raw.len());
        assert_eq!(decompress_partition(&packed).unwrap(), raw);
    }
}
