// Copyright 2027 The Matrix.org Foundation C.I.C.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Who asked for a read of the persisted history, and how much it read.
//!
//! The origin is a task-local: it follows the `await`s of a task, and a store
//! copies it into the blocking closure that does the work. A spawned task does
//! not inherit it, so the root of each task names its own, or is given the
//! [`PersistedReadContext`] of the code that spawned it.
//!
//! Everything here is a count, a size or a duration. No room, event, chunk or
//! query can be recovered from it.
//!
//! Matrix desktop fork patch surface (Koushi #2918): not part of upstream
//! matrix-sdk.

use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    hash::{BuildHasher, RandomState},
    sync::OnceLock,
    time::Duration,
};

use matrix_sdk_common::{
    linked_chunk::{LinkedChunkId, Update},
    locks::Mutex,
};
use ruma::RoomId;

use super::super::{Event, Gap};

/// Who asked for a read of the persisted history.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub enum PersistedReadOrigin {
    /// Nobody said.
    #[default]
    Unknown,
    /// A room list projected by the application.
    RoomProjection,
    /// The computation of the latest event of a room or a thread.
    LatestEvent,
    /// Unread counts and read receipts.
    Receipts,
    /// The handling of a sync response.
    Sync,
    /// The first events of a timeline.
    Hydration,
    /// A pagination.
    Pagination,
    /// A crawl of the history, for the search index.
    Crawler,
    /// The inspection and the repair of a gap.
    GapRepair,
    /// The indexing of the events of a sync.
    LiveIndexing,
    /// The decryption of events whose key came late.
    LateDecryption,
    /// Housekeeping.
    Maintenance,
}

impl PersistedReadOrigin {
    /// The number of origins.
    pub const COUNT: usize = Self::ALL.len();

    /// Every origin, in the order of their discriminants.
    pub const ALL: [Self; 12] = [
        Self::Unknown,
        Self::RoomProjection,
        Self::LatestEvent,
        Self::Receipts,
        Self::Sync,
        Self::Hydration,
        Self::Pagination,
        Self::Crawler,
        Self::GapRepair,
        Self::LiveIndexing,
        Self::LateDecryption,
        Self::Maintenance,
    ];
}

/// The kind of a read.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PersistedReadOperation {
    /// The newest chunk of a linked chunk.
    TailChunk,
    /// The chunk before another one.
    PreviousChunk,
    /// The start of a chunk, up to a position.
    PartialChunk,
    /// All the chunks of a linked chunk.
    AllChunks,
    /// The links between the chunks, and the events around the gaps.
    Topology,
    /// One event, by its ID.
    Event,
    /// The events related to another one.
    Relations,
    /// The events of a room, by type, session or date.
    RoomEvents,
    /// The events waiting for the search index.
    SearchBacklog,
    /// Positions, links and counts: no event is decoded.
    Metadata,
}

impl PersistedReadOperation {
    /// The number of operations.
    pub const COUNT: usize = Self::ALL.len();

    /// Every operation, in the order of their discriminants.
    pub const ALL: [Self; 10] = [
        Self::TailChunk,
        Self::PreviousChunk,
        Self::PartialChunk,
        Self::AllChunks,
        Self::Topology,
        Self::Event,
        Self::Relations,
        Self::RoomEvents,
        Self::SearchBacklog,
        Self::Metadata,
    ];
}

/// The origin of the reads of a task.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PersistedReadContext {
    /// The innermost origin: the read is counted for this one only.
    pub origin: PersistedReadOrigin,
    /// The origin around it, if it is another one.
    pub caller: Option<PersistedReadOrigin>,
}

tokio::task_local! {
    static CONTEXT: PersistedReadContext;
}

impl PersistedReadContext {
    /// The context of a task that works for itself, whoever spawned it.
    pub fn root(origin: PersistedReadOrigin) -> Self {
        Self { origin, caller: None }
    }

    /// The context of the current task.
    pub fn current() -> Self {
        CONTEXT.try_with(|context| *context).unwrap_or_default()
    }

    /// The current context, or `origin` if there is none.
    pub fn current_or(origin: PersistedReadOrigin) -> Self {
        match Self::current() {
            Self { origin: PersistedReadOrigin::Unknown, .. } => Self::root(origin),
            current => current,
        }
    }

    /// Run a future in this context, for instance in a spawned task.
    pub fn scope<F: Future>(self, future: F) -> impl Future<Output = F::Output> {
        CONTEXT.scope(self, future)
    }
}

/// Count the reads of a future for `origin`.
///
/// The origin in place when this is called becomes the caller.
pub fn with_read_origin<F: Future>(
    origin: PersistedReadOrigin,
    future: F,
) -> impl Future<Output = F::Output> {
    let outer = PersistedReadContext::current();
    let caller = match outer.origin {
        PersistedReadOrigin::Unknown => None,
        same if same == origin => outer.caller,
        other => Some(other),
    };
    PersistedReadContext { origin, caller }.scope(future)
}

/// One read, when it is over.
#[derive(Clone, Copy, Debug)]
pub struct PersistedReadRecord {
    /// Who asked for it.
    pub context: PersistedReadContext,
    /// What was read.
    pub operation: PersistedReadOperation,
    /// How much was read.
    pub work: PersistedReadWork,
}

/// How much was read.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PersistedReadWork {
    /// Chunks whose events were read, or events read on their own.
    pub body_opens: u64,
    /// Events decoded.
    pub rows: u64,
    /// Encoded bytes of these events.
    pub bytes: u64,
    /// Chunks read before, and not written since.
    pub repeated_chunks: u64,
    /// Chunks read before, and written since: mostly the tail of a room.
    pub changed_chunks: u64,
    /// Time in the database, without the wait for a connection.
    pub elapsed: Duration,
}

impl PersistedReadWork {
    fn add(&mut self, other: &Self) {
        self.body_opens += other.body_opens;
        self.rows += other.rows;
        self.bytes += other.bytes;
        self.repeated_chunks += other.repeated_chunks;
        self.changed_chunks += other.changed_chunks;
        self.elapsed += other.elapsed;
    }
}

/// The reads of a store, by origin. A read has one origin, so the sum over the
/// origins is the work of the store.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PersistedReadAttribution {
    calls: [[u64; PersistedReadOperation::COUNT]; PersistedReadOrigin::COUNT],
    work: [PersistedReadWork; PersistedReadOrigin::COUNT],
    nested: [[u64; PersistedReadOrigin::COUNT]; PersistedReadOrigin::COUNT],
}

impl PersistedReadAttribution {
    /// How many times `origin` asked for `operation`, found or not.
    pub fn calls(&self, origin: PersistedReadOrigin, operation: PersistedReadOperation) -> u64 {
        self.calls[origin as usize][operation as usize]
    }

    /// How many reads `origin` asked for.
    pub fn total_calls(&self, origin: PersistedReadOrigin) -> u64 {
        self.calls[origin as usize].iter().sum()
    }

    /// How much was read for `origin`.
    pub fn work(&self, origin: PersistedReadOrigin) -> PersistedReadWork {
        self.work[origin as usize]
    }

    /// How many of the reads of `origin` were made on behalf of `caller`. They
    /// are already in [`Self::total_calls`] of `origin`.
    pub fn nested_calls(&self, caller: PersistedReadOrigin, origin: PersistedReadOrigin) -> u64 {
        self.nested[caller as usize][origin as usize]
    }

    fn add(&mut self, record: &PersistedReadRecord) {
        let origin = record.context.origin as usize;
        self.calls[origin][record.operation as usize] += 1;
        self.work[origin].add(&record.work);
        if let Some(caller) = record.context.caller {
            self.nested[caller as usize][origin] += 1;
        }
    }
}

static OBSERVER: OnceLock<fn(&PersistedReadRecord)> = OnceLock::new();

/// Call `observer` after each read of any store of the process.
///
/// It is called on a database thread, so it must be quick. Only the first
/// observer is kept.
pub fn set_persisted_read_observer(observer: fn(&PersistedReadRecord)) {
    let _ = OBSERVER.set(observer);
}

/// A linked chunk, as an opaque key that means nothing outside its ledger.
#[derive(Clone, Copy, Debug)]
pub struct PersistedReadScope {
    room: u64,
    linked_chunk: u64,
}

/// The most chunks a ledger remembers.
const WINDOW_CAPACITY: usize = 2048;

#[derive(Debug)]
struct WindowEntry {
    room: u64,
    /// The end of the part that was read, if it was not the whole chunk.
    before_position: Option<u64>,
    written: bool,
}

/// The chunks read lately, to tell a repeated read from a useful one.
#[derive(Debug, Default)]
struct Window {
    entries: HashMap<(u64, u64), WindowEntry>,
    oldest_first: VecDeque<(u64, u64)>,
}

/// The accounts of one store.
#[derive(Debug, Default)]
pub struct PersistedReadLedger {
    totals: Mutex<PersistedReadAttribution>,
    window: Mutex<Window>,
    /// Random for each store, so a key can't be compared between accounts.
    hasher: RandomState,
}

impl PersistedReadLedger {
    /// The reads so far.
    pub fn snapshot(&self) -> PersistedReadAttribution {
        *self.totals.lock()
    }

    /// Count a read.
    pub fn record(&self, record: &PersistedReadRecord) {
        self.totals.lock().add(record);
        if let Some(observer) = OBSERVER.get() {
            observer(record);
        }
    }

    /// The key of a linked chunk.
    pub fn scope(&self, linked_chunk_id: &LinkedChunkId<'_>) -> PersistedReadScope {
        PersistedReadScope {
            room: self.hasher.hash_one(linked_chunk_id.room_id()),
            linked_chunk: self.hasher.hash_one(linked_chunk_id.storage_key().as_ref()),
        }
    }

    /// Remember the read of a chunk, and count it in `work` if it was read
    /// before.
    pub fn observe_chunk(
        &self,
        scope: PersistedReadScope,
        chunk: u64,
        before_position: Option<u64>,
        work: &mut PersistedReadWork,
    ) {
        let key = (scope.linked_chunk, chunk);
        let entry = WindowEntry { room: scope.room, before_position, written: false };
        let mut window = self.window.lock();

        if let Some(previous) = window.entries.insert(key, entry) {
            if previous.written {
                work.changed_chunks += 1;
            } else if previous.before_position == before_position {
                work.repeated_chunks += 1;
            }
            return;
        }

        window.oldest_first.push_back(key);
        if window.oldest_first.len() > WINDOW_CAPACITY
            && let Some(oldest) = window.oldest_first.pop_front()
        {
            window.entries.remove(&oldest);
        }
    }

    /// Note the chunks that a batch of updates changed.
    pub fn note_updates(
        &self,
        linked_chunk_id: &LinkedChunkId<'_>,
        changes: &PersistedChunkChanges,
    ) {
        let PersistedReadScope { room, linked_chunk } = self.scope(linked_chunk_id);
        let mut window = self.window.lock();
        for chunk in &changes.chunks {
            if let Some(entry) = window.entries.get_mut(&(linked_chunk, *chunk)) {
                entry.written = true;
            }
        }
        if changes.cleared || changes.replaced_events {
            for ((entry_linked_chunk, _), entry) in &mut window.entries {
                let same_linked_chunk = *entry_linked_chunk == linked_chunk;
                entry.written |= (changes.cleared && same_linked_chunk)
                    || (changes.replaced_events && !same_linked_chunk && entry.room == room);
            }
        }
    }

    /// Note a change of events whose chunk isn't known, in a room or in all.
    pub fn note_room_write(&self, room_id: Option<&RoomId>) {
        let room = room_id.map(|room_id| self.hasher.hash_one(room_id));
        for entry in self.window.lock().entries.values_mut() {
            entry.written |= room.is_none_or(|room| room == entry.room);
        }
    }
}

/// What a batch of updates changes.
#[derive(Debug, Default)]
pub struct PersistedChunkChanges {
    /// All the chunks are gone.
    cleared: bool,
    /// An event was replaced. The linked chunks of a room share their events,
    /// so this can change a chunk of another one.
    replaced_events: bool,
    chunks: Vec<u64>,
}

impl PersistedChunkChanges {
    /// Find what `updates` change. A new neighbour isn't a change: the events
    /// of the chunk stay the same.
    pub fn from_updates(updates: &[Update<Event, Gap>]) -> Self {
        let mut changes = Self::default();
        for update in updates {
            let chunk = match update {
                Update::NewItemsChunk { new, .. } | Update::NewGapChunk { new, .. } => *new,
                Update::RemoveChunk(chunk) => *chunk,
                Update::ReplaceItem { at, .. } => {
                    changes.replaced_events = true;
                    at.chunk_identifier()
                }
                Update::PushItems { at, .. }
                | Update::RemoveItem { at }
                | Update::DetachLastItems { at } => at.chunk_identifier(),
                Update::Clear => {
                    changes.cleared = true;
                    continue;
                }
                Update::StartReattachItems | Update::EndReattachItems => continue,
            };
            changes.chunks.push(chunk.index());
        }
        changes.chunks.dedup();
        changes
    }
}

#[cfg(test)]
mod tests {
    use matrix_sdk_common::linked_chunk::{ChunkIdentifier, Position};
    use matrix_sdk_test::async_test;
    use ruma::room_id;

    use super::*;

    #[test]
    fn test_all_is_in_discriminant_order() {
        for (index, origin) in PersistedReadOrigin::ALL.into_iter().enumerate() {
            assert_eq!(origin as usize, index);
        }
        for (index, operation) in PersistedReadOperation::ALL.into_iter().enumerate() {
            assert_eq!(operation as usize, index);
        }
    }

    #[async_test]
    async fn test_innermost_origin_wins_and_names_its_caller() {
        assert_eq!(PersistedReadContext::current(), PersistedReadContext::default());

        with_read_origin(PersistedReadOrigin::Sync, async {
            let nested = with_read_origin(PersistedReadOrigin::Receipts, async {
                PersistedReadContext::current()
            })
            .await;
            assert_eq!(nested.origin, PersistedReadOrigin::Receipts);
            assert_eq!(nested.caller, Some(PersistedReadOrigin::Sync));

            let kept = PersistedReadContext::current_or(PersistedReadOrigin::Pagination);
            assert_eq!(kept.origin, PersistedReadOrigin::Sync);
        })
        .await;

        let default = PersistedReadContext::current_or(PersistedReadOrigin::Pagination);
        assert_eq!(default.origin, PersistedReadOrigin::Pagination);
    }

    #[test]
    fn test_window_tells_repeated_from_changed_and_stays_bounded() {
        let ledger = PersistedReadLedger::default();
        let room = LinkedChunkId::Room(room_id!("!a:example.invalid"));
        let other = LinkedChunkId::Room(room_id!("!b:example.invalid"));
        let read = |id: &LinkedChunkId<'_>, chunk| {
            let mut work = PersistedReadWork::default();
            ledger.observe_chunk(ledger.scope(id), chunk, None, &mut work);
            (work.repeated_chunks, work.changed_chunks)
        };

        assert_eq!(read(&room, 0), (0, 0));
        assert_eq!(read(&other, 0), (0, 0), "another room has its own chunks");
        assert_eq!(read(&room, 0), (1, 0));

        let updates = [Update::RemoveItem { at: Position::new(ChunkIdentifier::new(0), 0) }];
        ledger.note_updates(&room, &PersistedChunkChanges::from_updates(&updates));
        assert_eq!(read(&room, 0), (0, 1));
        assert_eq!(read(&other, 0), (1, 0));
        assert_eq!(read(&room, 0), (1, 0));

        ledger.note_room_write(Some(room_id!("!b:example.invalid")));
        assert_eq!(read(&other, 0), (0, 1));
        assert_eq!(read(&room, 0), (1, 0));

        for chunk in 0..(2 * WINDOW_CAPACITY as u64) {
            read(&room, chunk);
        }
        let window = ledger.window.lock();
        assert_eq!(window.entries.len(), WINDOW_CAPACITY);
        assert_eq!(window.oldest_first.len(), WINDOW_CAPACITY);
    }
}
