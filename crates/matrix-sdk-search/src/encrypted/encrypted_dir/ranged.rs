// Copyright 2026 The Matrix.org Foundation C.I.C.
// SPDX-License-Identifier: Apache-2.0

use std::{
    fmt, io,
    ops::Range,
    sync::{Arc, atomic::Ordering},
};

use aes::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use tantivy::{
    HasLen,
    directory::{FileHandle, OwnedBytes},
};

use super::{
    Aes256Ctr, DecryptedFileAccounting, IV_SIZE, KeyBuffer, MAC_LENGTH, TrackedDecryptedBytes,
};

// Bind each later read to the exact bytes seen by the file-wide MAC, even
// if the backing mapping changes. The hashes never leave this handle.
const BLOCK: usize = 4096;

pub(super) struct RangedComponent {
    ciphertext: OwnedBytes,
    hashes: Vec<[u8; 32]>,
    iv: [u8; IV_SIZE],
    key: KeyBuffer,
    accounting: Option<Arc<DecryptedFileAccounting>>,
}

impl fmt::Debug for RangedComponent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RangedComponent").field("len", &self.len()).finish_non_exhaustive()
    }
}

impl RangedComponent {
    pub(super) fn open(
        data: OwnedBytes,
        key: &KeyBuffer,
        mac_key: &[u8],
        accounting: Option<Arc<DecryptedFileAccounting>>,
    ) -> io::Result<Self> {
        if data.len() < IV_SIZE + MAC_LENGTH {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Invalid component length"));
        }
        let mut iv = [0; IV_SIZE];
        iv.copy_from_slice(&data[..IV_SIZE]);
        let end = data.len() - MAC_LENGTH;
        let ciphertext = data.slice(IV_SIZE..end);
        let mut mac = Hmac::<Sha256>::new_from_slice(mac_key)
            .map_err(|_| io::Error::other("Invalid MAC key"))?;
        let mut hashes = Vec::with_capacity(ciphertext.len().div_ceil(BLOCK));
        let mut scratch = [0; BLOCK];
        for chunk in ciphertext.chunks(BLOCK) {
            let buf = &mut scratch[..chunk.len()];
            buf.copy_from_slice(chunk);
            mac.update(buf);
            hashes.push(Sha256::digest(buf).into());
        }
        mac.verify_slice(&data[end..]).map_err(|_| io::Error::other("Invalid MAC"))?;
        if let Some(stats) = &accounting {
            stats.record_opened(0);
        }
        Ok(Self { ciphertext, hashes, iv, key: key.clone(), accounting })
    }
}

impl HasLen for RangedComponent {
    fn len(&self) -> usize {
        self.ciphertext.len()
    }
}

#[async_trait::async_trait]
impl FileHandle for RangedComponent {
    async fn read_bytes_async(&self, range: Range<usize>) -> io::Result<OwnedBytes> {
        self.read_bytes(range)
    }

    fn read_bytes(&self, range: Range<usize>) -> io::Result<OwnedBytes> {
        if range.start > range.end || range.end > self.len() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "Invalid component range"));
        }
        let mut bytes = Vec::with_capacity(range.len());
        let mut scratch = [0; BLOCK];
        for index in range.start / BLOCK..range.end.div_ceil(BLOCK) {
            let offset = index * BLOCK;
            let end = offset.saturating_add(BLOCK).min(self.len());
            let buf = &mut scratch[..end - offset];
            buf.copy_from_slice(&self.ciphertext[offset..end]);
            if Sha256::digest(&*buf).as_slice() != self.hashes[index] {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "Component changed"));
            }
            bytes.extend_from_slice(
                &buf[range.start.saturating_sub(offset)..range.end.min(end) - offset],
            );
        }
        let mut cipher = Aes256Ctr::new_from_slices(&self.key, &self.iv)
            .map_err(|_| io::Error::other("Invalid cipher parameters"))?;
        cipher.try_seek(range.start).map_err(|_| io::Error::other("Invalid cipher offset"))?;
        cipher.try_apply_keystream(&mut bytes).map_err(|_| io::Error::other("Cipher exhausted"))?;
        Ok(match &self.accounting {
            Some(stats) => {
                stats.decrypted_bytes_total.fetch_add(bytes.len() as u64, Ordering::Relaxed);
                OwnedBytes::new(TrackedDecryptedBytes::new(bytes, stats.clone()))
            }
            None => OwnedBytes::new(bytes),
        })
    }
}

#[cfg(test)]
mod tests {
    use tantivy::directory::Directory;

    use super::*;
    use crate::encrypted::encrypted_dir::{EncryptedMmapDirectory, PBKDF_COUNT};

    #[test]
    fn altered_block_after_open_cannot_supply_plaintext() {
        let tmp = tempfile::tempdir().unwrap();
        let dir =
            EncryptedMmapDirectory::open_or_create(tmp.path(), "synthetic", PBKDF_COUNT).unwrap();
        let path = std::path::Path::new("sample.idx");
        dir.atomic_write(path, &vec![42; BLOCK * 2]).unwrap();
        let data = OwnedBytes::new(std::fs::read(tmp.path().join(path)).unwrap());
        let mut handle =
            RangedComponent::open(data, &dir.encryption_key, &dir.mac_key, None).unwrap();
        let mut changed = handle.ciphertext.to_vec();
        changed[BLOCK] ^= 1;
        handle.ciphertext = OwnedBytes::new(changed);
        assert_eq!(handle.read_bytes(0..3).unwrap().as_slice(), &[42; 3]);
        assert!(handle.read_bytes(BLOCK - 1..BLOCK + 1).is_err());
        assert!(handle.read_bytes(0..BLOCK * 2 + 1).is_err());
    }
}
