// Copyright 2026 The Matrix.org Foundation C.I.C.
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn large_postings_only_charge_the_ranges_read() {
    let tmp = tempfile::tempdir().unwrap();
    let stats = Arc::new(DecryptedFileAccounting::default());
    let dir = EncryptedMmapDirectory::open_or_create_with_accounting(
        tmp.path(),
        "synthetic",
        PBKDF_COUNT,
        Some(stats.clone()),
    )
    .unwrap();
    let data: Vec<_> = (0..1_100_003).map(|i| (i % 251) as u8).collect();
    for name in ["segment.idx", "segment.pos"] {
        let path = Path::new(name);
        dir.atomic_write(path, &data).unwrap();
        let before = stats.snapshot();
        let file = dir.open_read(path).unwrap();
        assert_eq!(stats.snapshot().live_len_bytes, 0);
        let mut total = 0;
        for range in [0..0, 3..19, 4091..8213, 65530..65547, 1_100_001..data.len()] {
            let bytes = file.read_bytes_slice(range.clone()).unwrap();
            assert_eq!(bytes.as_slice(), &data[range.clone()]);
            assert_eq!(stats.snapshot().live_len_bytes, range.len() as u64);
            total += range.len() as u64;
        }
        let after = stats.snapshot();
        assert_eq!(after.decrypted_bytes_total - before.decrypted_bytes_total, total);
        assert_eq!(after.opened_files_total - before.opened_files_total, 1);
        assert_eq!(after.live_len_bytes, 0);
        assert_eq!(file.read_bytes().unwrap().as_slice(), data);
        drop(file);
        let mut bad = std::fs::read(tmp.path().join(path)).unwrap();
        bad[IV_SIZE + 500_000] ^= 1;
        std::fs::write(tmp.path().join(path), bad).unwrap();
        assert!(dir.open_read(path).is_err());
    }
}
