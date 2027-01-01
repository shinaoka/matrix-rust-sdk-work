// Copyright 2026 The Matrix.org Foundation C.I.C.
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

//! Content-free counts of what paginating a room's history did (Koushi #2900).
//!
//! Every count comes from a read, a response or a transaction that happens
//! anyway: nothing here calls the server, scans the store or decodes an event.
//! No identifier, token or content leaves this module, except the room ID the
//! embedder already has, which it needs to attribute a row.
//!
//! Matrix desktop fork patch surface: not part of upstream matrix-sdk.

use std::{collections::VecDeque, ops::AddAssign, sync::Mutex};

use matrix_sdk_base::{
    event_cache::{Event, Gap},
    linked_chunk::{ChunkContent, ChunkIdentifier, RawChunk},
};
use ruma::{EventId, OwnedEventId, OwnedRoomId, RoomId};

use crate::room::WeakRoom;

/// Rooms with a row. The least recently active one makes place for a new one.
const MAX_ROOMS: usize = 64;

/// Threads with a row in the row of their room: the first ones with a receipt.
/// The counts of the room include the others.
const MAX_RECEIPT_THREADS: usize = 32;

/// What paginations did, added up.
///
/// A pagination that reads the store and one that asks the server are both
/// `attempts`; only the latter counts in `server_requests`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HistoryPaginationCounts {
    /// Paginations started.
    pub attempts: u64,
    /// Chunks read from the store to make them resident.
    pub stored_chunks: u64,
    /// Events in those chunks.
    pub stored_events: u64,
    /// Walks that began at the same stored chunk as the walk before, i.e. that
    /// read again what had left memory.
    pub repeated_walks: u64,
    /// Requests sent to the server.
    pub server_requests: u64,
    /// Requests the server did not answer, or answered with an error.
    pub server_failures: u64,
    /// Events in the responses, before anything is filtered.
    pub server_events: u64,
    /// Of those, events the store already held in this timeline.
    pub duplicate_events: u64,
    /// Of those, events that are in the store since the response.
    pub new_events: u64,
    /// Of the events in the responses, those without a readable content.
    pub undecryptable_events: u64,
    /// The response pointed further back than the request.
    pub token_moved: u64,
    /// The response pointed to where the request started.
    pub token_unmoved: u64,
    /// The response said that there is nothing further back.
    pub token_ended: u64,
    /// The gap the request was for is the same as before.
    pub gap_unchanged: u64,
    /// The gap is now further back.
    pub gap_advanced: u64,
    /// The gap is gone.
    pub gap_closed: u64,
    /// The gap was no longer there when the response came, e.g. after a reset.
    pub gap_invalidated: u64,
    /// The request was for no known gap, so its effect on one is unknown.
    pub gap_unknown: u64,
    /// Gaps with nothing between them and the gap closed before them.
    pub adjacent_gaps: u64,
}

impl AddAssign for HistoryPaginationCounts {
    fn add_assign(&mut self, other: Self) {
        // Destructured, so that a new count can't be forgotten.
        let Self {
            attempts,
            stored_chunks,
            stored_events,
            repeated_walks,
            server_requests,
            server_failures,
            server_events,
            duplicate_events,
            new_events,
            undecryptable_events,
            token_moved,
            token_unmoved,
            token_ended,
            gap_unchanged,
            gap_advanced,
            gap_closed,
            gap_invalidated,
            gap_unknown,
            adjacent_gaps,
        } = other;
        self.attempts += attempts;
        self.stored_chunks += stored_chunks;
        self.stored_events += stored_events;
        self.repeated_walks += repeated_walks;
        self.server_requests += server_requests;
        self.server_failures += server_failures;
        self.server_events += server_events;
        self.duplicate_events += duplicate_events;
        self.new_events += new_events;
        self.undecryptable_events += undecryptable_events;
        self.token_moved += token_moved;
        self.token_unmoved += token_unmoved;
        self.token_ended += token_ended;
        self.gap_unchanged += gap_unchanged;
        self.gap_advanced += gap_advanced;
        self.gap_closed += gap_closed;
        self.gap_invalidated += gap_invalidated;
        self.gap_unknown += gap_unknown;
        self.adjacent_gaps += adjacent_gaps;
    }
}

impl HistoryPaginationCounts {
    /// Count a response to a request that started at `requested`.
    fn count_response(
        &mut self,
        events: &[Event],
        requested: Option<&str>,
        answered: Option<&str>,
    ) {
        self.server_events += events.len() as u64;
        self.undecryptable_events +=
            events.iter().filter(|event| event.kind.is_utd()).count() as u64;
        match answered {
            None => self.token_ended += 1,
            Some(token) if Some(token) == requested => self.token_unmoved += 1,
            Some(_) => self.token_moved += 1,
        }
    }

    /// Count a request that started at `requested`, and its response: `None`
    /// if the client is shutting down and nothing was sent.
    pub(super) fn of_response(
        requested: Option<&str>,
        response: &super::Result<Option<(Vec<Event>, Option<String>)>>,
    ) -> Self {
        let mut counts = Self::default();
        match response {
            Ok(Some((events, answered))) => {
                counts.server_requests = 1;
                counts.count_response(events, requested, answered.as_deref());
            }
            Ok(None) => {}
            Err(_) => {
                counts.server_requests = 1;
                counts.server_failures = 1;
            }
        }
        counts
    }

    /// Count what became of the gap a response was for, once it is stored.
    pub(super) fn count_gap(
        &mut self,
        requested: Option<&str>,
        remaining: Option<&str>,
        inserted_events: usize,
    ) {
        if requested.is_none() {
            self.gap_unknown += 1;
        } else if remaining.is_none() {
            self.gap_closed += 1;
        } else if remaining == requested && inserted_events == 0 {
            self.gap_unchanged += 1;
        } else {
            self.gap_advanced += 1;
        }
    }

    fn count_stored_chunk(&mut self, chunk: &RawChunk<Event, Gap>) {
        self.stored_chunks += 1;
        if let ChunkContent::Items(events) = &chunk.content {
            self.stored_events += events.len() as u64;
        }
    }
}

/// What became of the sync updates that selected a thread for a receipt of the
/// current user only, without an event for it, while the room's timeline came
/// with a `prev_batch` token. That token says nothing about the thread.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReceiptOnlyThreadCounts {
    /// Such updates, one per selected thread and sync.
    pub updates: u64,
    /// Of those, updates that only refreshed the receipts of the thread.
    pub refreshed: u64,
    /// Of those, updates that stored a gap in the thread. Counted where the gap
    /// is stored, whichever way the update took.
    pub gaps_created: u64,
}

impl AddAssign for ReceiptOnlyThreadCounts {
    fn add_assign(&mut self, other: Self) {
        let Self { updates, refreshed, gaps_created } = other;
        self.updates += updates;
        self.refreshed += refreshed;
        self.gaps_created += gaps_created;
    }
}

/// The [`ReceiptOnlyThreadCounts`] of one thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadReceiptActivity {
    /// The position of the thread in the order in which the threads of its room
    /// got a row, from 0. It says nothing about which thread it is.
    pub ordinal: u64,
    /// The counts.
    pub counts: ReceiptOnlyThreadCounts,
}

/// What happened to the history of one room since the client started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomHistoryActivity {
    /// The room. Not for a report: map it to something meaningless first.
    pub room_id: OwnedRoomId,
    /// Paginations of the room timeline, including targeted gap repairs, but
    /// not [`RoomPagination::resolve_stored_gap`], which returns its counts.
    ///
    /// [`RoomPagination::resolve_stored_gap`]: super::RoomPagination::resolve_stored_gap
    pub room: HistoryPaginationCounts,
    /// Paginations of the threads of this room.
    pub threads: HistoryPaginationCounts,
    /// Receipt-only updates of all the threads of this room.
    pub thread_receipts: ReceiptOnlyThreadCounts,
    /// The same for each of the first threads that had one.
    pub receipt_threads: Vec<ThreadReceiptActivity>,
    /// Receipt-only updates of the threads without a row of their own.
    pub receipt_updates_without_row: u64,
    /// Gaps added by sync to the room timeline.
    pub sync_gaps: u64,
    /// Of those, gaps that came without an event to keep.
    pub sync_gaps_without_events: u64,
    /// Of those, gaps added right after another gap.
    pub sync_adjacent_gaps: u64,
}

/// The rows of [`EventCache::history_activity`].
///
/// [`EventCache::history_activity`]: super::EventCache::history_activity
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HistoryActivity {
    /// One row per room, the most recently active one last.
    pub rooms: Vec<RoomHistoryActivity>,
    /// Rows that made place for another room.
    pub dropped_rooms: u64,
}

#[derive(Clone, Copy, Debug)]
pub(super) enum HistoryScope {
    Room,
    Thread,
}

struct Entry {
    activity: RoomHistoryActivity,
    /// The stored chunk the last walk of the room timeline read first.
    last_walk_start: Option<ChunkIdentifier>,
    /// The chunk that follows a gap closed without an event in its place.
    closed_before: Option<ChunkIdentifier>,
    /// The threads of `activity.receipt_threads`, in the same order.
    receipt_thread_ids: Vec<OwnedEventId>,
}

#[derive(Default)]
struct Ledger {
    rooms: VecDeque<Entry>,
    dropped_rooms: u64,
}

/// Process-local and bounded: [`MAX_ROOMS`] rows of fixed size.
#[derive(Default)]
pub(super) struct HistoryActivityLedger(Mutex<Ledger>);

impl HistoryActivityLedger {
    fn with_entry(&self, room_id: &RoomId, update: impl FnOnce(&mut Entry)) {
        let mut ledger = self.0.lock().unwrap();
        let mut entry = match ledger.rooms.iter().position(|row| row.activity.room_id == room_id) {
            Some(index) => ledger.rooms.remove(index).expect("the row was just found"),
            None => {
                if ledger.rooms.len() == MAX_ROOMS {
                    ledger.rooms.pop_front();
                    ledger.dropped_rooms += 1;
                }
                Entry {
                    activity: RoomHistoryActivity {
                        room_id: room_id.to_owned(),
                        room: Default::default(),
                        threads: Default::default(),
                        thread_receipts: Default::default(),
                        receipt_threads: Vec::new(),
                        receipt_updates_without_row: 0,
                        sync_gaps: 0,
                        sync_gaps_without_events: 0,
                        sync_adjacent_gaps: 0,
                    },
                    last_walk_start: None,
                    closed_before: None,
                    receipt_thread_ids: Vec::new(),
                }
            }
        };
        update(&mut entry);
        ledger.rooms.push_back(entry);
    }

    pub(super) fn snapshot(&self) -> HistoryActivity {
        let ledger = self.0.lock().unwrap();
        HistoryActivity {
            rooms: ledger.rooms.iter().map(|entry| entry.activity.clone()).collect(),
            dropped_rooms: ledger.dropped_rooms,
        }
    }
}

/// Record something in the ledger `room` belongs to. Nothing is recorded when
/// the client is shutting down.
fn record(room: &WeakRoom, update: impl FnOnce(&mut Entry)) {
    let Some(room) = room.get() else { return };
    let client = room.client();
    let Some(event_cache) = client.event_cache() else { return };
    event_cache.inner.history_activity.with_entry(room.room_id(), update);
}

/// Add `counts` to the row of `room`.
pub(super) fn record_counts(room: &WeakRoom, scope: HistoryScope, counts: HistoryPaginationCounts) {
    record(room, |entry| match scope {
        HistoryScope::Room => entry.activity.room += counts,
        HistoryScope::Thread => entry.activity.threads += counts,
    });
}

/// Count `chunk`, read from the store to precede `first`, the first resident
/// chunk of the room timeline.
pub(super) fn record_room_chunk(
    room: &WeakRoom,
    chunk: &RawChunk<Event, Gap>,
    first: ChunkIdentifier,
    first_is_alone: bool,
) {
    record(room, |entry| {
        let counts = &mut entry.activity.room;
        counts.count_stored_chunk(chunk);
        // Only a walk that begins finds a single chunk in memory.
        if first_is_alone
            && entry.last_walk_start.replace(chunk.identifier) == Some(chunk.identifier)
        {
            counts.repeated_walks += 1;
        }
        if matches!(chunk.content, ChunkContent::Gap(_)) && entry.closed_before == Some(first) {
            counts.adjacent_gaps += 1;
        }
    });
}

/// Count `chunk`, read from the store for a thread.
pub(super) fn record_thread_chunk(room: &WeakRoom, chunk: &RawChunk<Event, Gap>) {
    record(room, |entry| entry.activity.threads.count_stored_chunk(chunk));
}

/// Remember that a gap of the room timeline closed without an event in its
/// place, in front of the chunk `next`.
pub(super) fn record_room_gap_closed_before(room: &WeakRoom, next: Option<ChunkIdentifier>) {
    record(room, |entry| entry.closed_before = next);
}

/// Count a gap a sync adds.
pub(super) fn record_sync_gap(room: &WeakRoom, has_events: bool, follows_a_gap: bool) {
    record(room, |entry| {
        entry.activity.sync_gaps += 1;
        entry.activity.sync_gaps_without_events += u64::from(!has_events);
        entry.activity.sync_adjacent_gaps += u64::from(follows_a_gap);
    });
}

/// Add `counts` to the row of `thread_id` and to the one of its room.
pub(super) fn record_receipt_only_update(
    room: &WeakRoom,
    thread_id: &EventId,
    counts: ReceiptOnlyThreadCounts,
) {
    record(room, |entry| {
        let activity = &mut entry.activity;
        activity.thread_receipts += counts;
        let known = entry.receipt_thread_ids.iter().position(|known| known == thread_id);
        let row = match known {
            Some(index) => &mut activity.receipt_threads[index],
            None if entry.receipt_thread_ids.len() < MAX_RECEIPT_THREADS => {
                let ordinal = entry.receipt_thread_ids.len() as u64;
                entry.receipt_thread_ids.push(thread_id.to_owned());
                activity
                    .receipt_threads
                    .push(ThreadReceiptActivity { ordinal, counts: Default::default() });
                activity.receipt_threads.last_mut().expect("a row was just added")
            }
            None => {
                activity.receipt_updates_without_row += counts.updates;
                return;
            }
        };
        row.counts += counts;
    });
}
