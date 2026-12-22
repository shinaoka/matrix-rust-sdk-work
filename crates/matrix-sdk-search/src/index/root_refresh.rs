// Copyright 2026 The Matrix.org Foundation C.I.C.
// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{HashSet, VecDeque},
    mem,
};

use ruma::EventId;
use sha2::{Digest, Sha256};
use tantivy::{directory::CompositeFile, index::SegmentComponent, termdict::TermDictionary};

use super::{IndexableEvent, RoomIndex, RoomIndexOperation};
use crate::{error::IndexError, schema::MatrixSearchIndexSchema as _};

// The live indexer and a crawl page deliver the same events, in different
// orders and batches, so this has to exceed the largest page plus some live
// traffic. Eviction costs a normal write and never changes search results.
const MAX_RECENT_ROOTS: usize = 256;

/// Enough of a SHA-256 to tell events apart; every open room keeps up to
/// [`MAX_RECENT_ROOTS`] receipts of three.
type Fingerprint = [u8; 16];

fn fingerprint(hash: Sha256) -> Fingerprint {
    let mut short = Fingerprint::default();
    short.copy_from_slice(&hash.finalize()[..16]);
    short
}

fn id_fingerprint(id: &EventId) -> Fingerprint {
    fingerprint(Sha256::new_with_prefix(id.as_bytes()))
}

#[derive(Default)]
pub(super) struct RecentRoots {
    commit_token: Option<String>,
    documents: VecDeque<Receipt>,
}

/// What the index holds for `root` since our own last write to it.
struct Receipt {
    root: Fingerprint,
    event_id: Fingerprint,
    /// Its only document, or `None` if it has none.
    document: Option<Fingerprint>,
}

/// An operation that sets everything the index holds for `root`.
#[derive(Clone, Copy)]
struct Refresh<'a> {
    root: &'a EventId,
    document: Option<&'a IndexableEvent>,
    /// [`RoomIndexOperation::Add`] never replaces a document.
    keep_existing: bool,
}

impl<'a> Refresh<'a> {
    fn new(operation: &'a RoomIndexOperation) -> Option<Self> {
        let (root, document, keep_existing) = match operation {
            RoomIndexOperation::Add(doc) if doc.event_id == doc.original_event_id => {
                (&doc.event_id, Some(doc), true)
            }
            RoomIndexOperation::Edit(root, doc) if root == &doc.original_event_id => {
                (root, Some(doc), false)
            }
            RoomIndexOperation::Remove(root) => (root, None, false),
            _ => return None,
        };
        Some(Self { root, document, keep_existing })
    }

    fn event_id(&self) -> &'a EventId {
        self.document.map_or(self.root, |doc| &doc.event_id)
    }
}

impl IndexableEvent {
    // The receipt already identifies both ID fields. Match every other input
    // to make_doc without retaining bodies, and delimit variable-width fields.
    fn root_fingerprint(&self) -> Fingerprint {
        let mut hash = Sha256::new();
        hash.update(self.timestamp.map_or(0, |ts| u64::from(ts.get())).to_be_bytes());
        hash.update((self.sender.as_str().len() as u64).to_be_bytes());
        hash.update(self.sender.as_bytes());
        hash.update(self.body.as_bytes());
        fingerprint(hash)
    }
}

impl RoomIndex {
    // Called under the writer lock. Both ID fields are STRING (raw bytes).
    // Inspect one segment's .term at a time, without opening postings or
    // positions. Deleted terms can only cause an unnecessary replacement.
    // Missing fields or unreadable dictionaries must never prove absence.
    fn absent_ids<'a>(&self, refreshes: &[Refresh<'a>]) -> Option<HashSet<&'a EventId>> {
        let mut absent: HashSet<&EventId> =
            refreshes.iter().flat_map(|refresh| [refresh.root, refresh.event_id()]).collect();
        for segment in self.index.searchable_segments().ok()? {
            let file = segment.open_read(SegmentComponent::Terms).ok()?;
            let fields = CompositeFile::open(&file).ok()?;
            for field in [self.schema.primary_key(), self.schema.deletion_key()] {
                let terms = TermDictionary::open(fields.open_read(field)?).ok()?;
                absent.retain(|id| matches!(terms.term_ord(id.as_str().as_bytes()), Ok(None)));
                if absent.is_empty() {
                    return Some(absent);
                }
            }
        }
        Some(absent)
    }

    /// Execute the operations without building a reader, leaving out those that
    /// repeat what this index wrote recently.
    ///
    /// Returns `false`, having written nothing, for a batch that needs the
    /// reader.
    pub(super) fn refresh_roots(
        &mut self,
        operations: &[RoomIndexOperation],
        wait_for_merges: bool,
    ) -> Result<bool, IndexError> {
        let Some(refreshes) = operations
            .iter()
            .filter(|operation| !matches!(operation, RoomIndexOperation::Noop))
            .map(Refresh::new)
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(false);
        };

        let mut writer = self.writer()?;
        let mut recent = mem::take(&mut self.recent_roots);

        // Validate under Tantivy's writer lock. A second writer can clear and
        // rebuild the index even at the same opstamp. Only our own committed
        // nonce validates these receipts; the payload contains no event data.
        if recent.commit_token.is_some() && self.index.load_metas()?.payload != recent.commit_token
        {
            recent = RecentRoots::default();
        }

        let mut absent = None;
        let mut changed = false;
        for refresh in &refreshes {
            let root = id_fingerprint(refresh.root);
            let event_id = id_fingerprint(refresh.event_id());
            let receipt = recent.documents.iter().find(|receipt| receipt.root == root);
            let document = refresh.document.map(IndexableEvent::root_fingerprint);
            if receipt.is_some_and(|receipt| {
                (receipt.event_id == event_id && receipt.document == document)
                    || (refresh.keep_existing && receipt.document.is_some())
            }) {
                continue;
            }
            let removed = receipt.is_some_and(|receipt| receipt.document.is_none());

            // Defer the check until a real write. Consume each proof once:
            // another version in this batch or a retry must replace it.
            let fresh =
                absent.get_or_insert_with(|| self.absent_ids(&refreshes).unwrap_or_default());
            if refresh.keep_existing && !removed && !fresh.contains(refresh.root) {
                // Only a reader can tell whether there is a document to keep.
                // Dropping the writer discards what this batch staged.
                return Ok(false);
            }
            if refresh.document.is_none() && fresh.contains(refresh.root) {
                continue;
            }
            Self::execute_with_retry(
                || {
                    let replacement = refresh
                        .document
                        .map(|doc| self.schema.make_doc(doc.clone()))
                        .transpose()?;
                    for id in HashSet::from([refresh.root, refresh.event_id()]) {
                        if !fresh.remove(id) {
                            writer.remove(id);
                        }
                    }
                    if let Some(replacement) = replacement {
                        writer.add(replacement)?;
                    }
                    Ok(())
                },
                5,
            )?;

            recent.documents.retain(|receipt| {
                ![receipt.root, receipt.event_id].iter().any(|id| *id == root || *id == event_id)
            });
            if recent.documents.len() == MAX_RECENT_ROOTS {
                recent.documents.pop_front();
            }
            recent.documents.push_back(Receipt { root, event_id, document });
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
        Ok(true)
    }

    /// Merge this index into a single segment, once its history is indexed.
    ///
    /// Commits only merge every few segments, because merging after each one
    /// rewrites the room for every page. Opening an index opens every file of
    /// every segment though, so do it once at the end.
    pub fn merge_segments(&mut self) -> Result<(), IndexError> {
        let writer = self.writer()?;
        let segments = self.index.searchable_segment_ids()?;
        if segments.len() > 1 {
            writer.merge(&segments)?;
        }
        Ok(())
    }
}
