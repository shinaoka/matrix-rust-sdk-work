// Copyright 2026 The Matrix.org Foundation C.I.C.
// SPDX-License-Identifier: Apache-2.0

use std::{collections::VecDeque, mem};

use ruma::OwnedEventId;
use sha2::{Digest, Sha256};

use super::{IndexableEvent, RoomIndex, RoomIndexOperation};
use crate::{error::IndexError, schema::MatrixSearchIndexSchema as _};

// Both the live indexer and a catch-up page can deliver the same recent roots.
// Eviction costs a normal write and never changes search results.
const MAX_RECENT_ROOTS: usize = 32;

#[derive(Default)]
pub(super) struct RecentRoots {
    commit_token: Option<String>,
    documents: VecDeque<(OwnedEventId, [u8; 32])>,
}

impl RoomIndexOperation {
    pub(super) fn canonical_root(&self) -> Option<&IndexableEvent> {
        match self {
            Self::Edit(root, doc) if root == &doc.event_id && root == &doc.original_event_id => {
                Some(doc)
            }
            _ => None,
        }
    }
}

impl IndexableEvent {
    // The cache key already identifies both ID fields. Match every other input
    // to make_doc without retaining bodies, and delimit variable-width fields.
    fn root_fingerprint(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(self.timestamp.map_or(0, |ts| u64::from(ts.get())).to_be_bytes());
        hash.update((self.sender.as_str().len() as u64).to_be_bytes());
        hash.update(self.sender.as_bytes());
        hash.update(self.body.as_bytes());
        hash.finalize().into()
    }
}

impl RoomIndex {
    pub(super) fn refresh_roots<'a>(
        &mut self,
        roots: impl Iterator<Item = &'a IndexableEvent>,
        wait_for_merges: bool,
    ) -> Result<(), IndexError> {
        let mut writer = self.writer()?;
        let mut recent = mem::take(&mut self.recent_roots);

        // Validate under Tantivy's writer lock. A second writer can clear and
        // rebuild the index even at the same opstamp. Only our own committed
        // nonce validates these receipts; the payload contains no event data.
        if recent.commit_token.is_some() && self.index.load_metas()?.payload != recent.commit_token
        {
            recent = RecentRoots::default();
        }

        let mut changed = false;
        for doc in roots {
            let digest = doc.root_fingerprint();
            if let Some(pos) = recent.documents.iter().position(|(id, _)| id == &doc.event_id) {
                if recent.documents[pos].1 == digest {
                    continue;
                }
                recent.documents.remove(pos);
            }

            // Both keys of the replacement equal the removal term. The writer
            // deletes every previous version before adding the new document,
            // including earlier writes in this batch. No reader is needed.
            Self::execute_with_retry(
                || {
                    let replacement = self.schema.make_doc(doc.clone())?;
                    writer.remove(&doc.event_id);
                    writer.add(replacement)?;
                    Ok(())
                },
                5,
            )?;

            if recent.documents.len() == MAX_RECENT_ROOTS {
                recent.documents.pop_front();
            }
            recent.documents.push_back((doc.event_id.clone(), digest));
            changed = true;
        }

        if changed {
            let token = format!("{:032x}", rand::random::<u128>());
            writer.commit_with_payload(&token)?;
            if wait_for_merges {
                writer.wait_merging_threads()?;
            }
            recent.commit_token = Some(token);
        }
        // Any error above drops the provisional receipts. A replay can always
        // rebuild them from a successful write.
        self.recent_roots = recent;
        Ok(())
    }
}
