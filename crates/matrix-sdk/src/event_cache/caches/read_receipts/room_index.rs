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

//! What the unread counts need to know about the resident events of a room
//! (Koushi #2724).
//!
//! Computing the counts used to read every resident event at every update of
//! the room. [`RoomUnreadIndex`] reads an event once, when it becomes resident
//! or is replaced, and remembers its few facts per chunk of the linked chunk.
//! Selecting a receipt and counting after it then visits the events of at most
//! a few chunks, and the totals of the others.
//!
//! Two things change what the index must say:
//!
//! - _The resident events._ The index follows the updates of the in-memory
//!   linked chunk, not the ones sent to the store, so it also sees the chunks
//!   that are loaded or unloaded while the store doesn't change.
//! - _The stored events._ An edit of a thread reply belongs to the thread, even
//!   if the reply isn't resident. The index looks such a target up once, and
//!   asks a [`StoredEventWatch`] whether it was written since.
//!
//! The result must always be the one of the full computation; in the tests of
//! this crate, every update of a room's counts is compared to it.
//!
//! Matrix desktop fork patch surface: not part of upstream matrix-sdk.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use matrix_sdk_base::{
    event_cache::{
        Event, Gap,
        store::{EventCacheStoreLockGuard, StoredEventWatch},
    },
    serde_helpers::extract_relation,
};
use matrix_sdk_common::{
    linked_chunk::{ChunkIdentifier, Position, Update, UpdateReader},
    ring_buffer::RingBuffer,
    serde_helpers::extract_thread_root,
};
use ruma::{
    EventId, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, UserId, events::relation::RelationType,
};
use tracing::warn;

use super::EventCounts;
use crate::event_cache::{EventCacheError, EventCacheUnreadWork};

/// See the [module documentation](self).
#[derive(Debug)]
pub(in crate::event_cache) struct RoomUnreadIndex {
    /// Reader of the updates of the linked chunk this index follows.
    reader: UpdateReader<Event, Gap>,
    facts: Facts,
}

/// The updates don't describe the content this index knows.
#[derive(Debug)]
struct Desynchronized;

/// Where a receipt attaches: an event in one of the chunks.
#[derive(Clone, Copy, Debug)]
struct Boundary {
    chunk: usize,
    event: usize,
}

#[derive(Debug)]
struct Facts {
    room_id: OwnedRoomId,
    own_user_id: OwnedUserId,

    /// Whether the thread replies, and what relates to them, are not counted in
    /// the room.
    with_threading_support: bool,

    /// The resident chunks, the oldest first. A gap is a chunk without events.
    chunks: VecDeque<ChunkFacts>,

    /// Where the resident events are.
    residents: HashMap<OwnedEventId, Resident>,

    /// The events that a resident event relates to, except by a thread
    /// relation. They may be resident, stored, or unknown.
    targets: HashMap<OwnedEventId, Target>,

    /// The targets that [`Self::settle`] must look at.
    unsettled: Vec<OwnedEventId>,

    /// The targets that may have lost their last dependent.
    orphans: Vec<OwnedEventId>,

    /// The facts of the events the linked chunk is moving to another chunk.
    detached: VecDeque<EventFacts>,
    reattaching: bool,

    /// Tells which stored targets were written.
    watch: StoredEventWatch,

    work: EventCacheUnreadWork,
}

#[derive(Debug)]
struct ChunkFacts {
    identifier: ChunkIdentifier,
    events: Vec<EventFacts>,

    /// Sum over the events that belong to the room.
    totals: Totals,

    /// Number of events that are an implicit receipt.
    implicit_receipts: usize,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Totals {
    pub unread: u64,
    pub notifications: u64,
    pub mentions: u64,
}

#[derive(Debug)]
struct EventFacts {
    event_id: Option<OwnedEventId>,
    relation: Relation,
    counts: EventCounts,

    /// Whether the event was sent by the current user.
    own: bool,

    /// Whether the event belongs to a thread instead of the room. For a
    /// [`Relation::Other`], it's a copy of [`Target::in_thread`].
    in_thread: bool,
}

#[derive(Debug)]
enum Relation {
    None,
    Thread,
    Other(OwnedEventId),
}

/// The occurrences of a resident event.
///
/// There is normally one. The computation has always tolerated more.
#[derive(Debug, Default)]
struct Resident {
    chunks: BTreeMap<ChunkIdentifier, usize>,
    thread_replies: usize,
}

#[derive(Debug, Default)]
struct Target {
    /// The chunks of the resident events that relate to this target, with their
    /// number.
    dependents: BTreeMap<ChunkIdentifier, usize>,

    /// Whether the target is a thread reply, as applied to the dependents.
    in_thread: bool,

    /// Whether the stored target is a thread reply, if it's not resident. It's
    /// `None` if the store must be read (again).
    stored: Option<bool>,
}

impl Totals {
    fn add(&mut self, other: &Self) {
        self.unread += other.unread;
        self.notifications += other.notifications;
        self.mentions += other.mentions;
    }

    fn add_event(&mut self, counts: EventCounts) {
        self.unread += u64::from(counts.unread);
        self.notifications += u64::from(counts.notification);
        self.mentions += u64::from(counts.mention);
    }

    fn remove_event(&mut self, counts: EventCounts) {
        self.unread -= u64::from(counts.unread);
        self.notifications -= u64::from(counts.notification);
        self.mentions -= u64::from(counts.mention);
    }
}

impl From<EventCounts> for Totals {
    fn from(counts: EventCounts) -> Self {
        let mut totals = Self::default();
        totals.add_event(counts);
        totals
    }
}

impl EventFacts {
    fn new(event: &Event, own_user_id: &UserId, with_threading_support: bool) -> Self {
        let relation = extract_relation(event.raw());
        let counts = EventCounts::with_relation(
            event,
            own_user_id,
            relation.as_ref().map(|(relation_type, _)| relation_type),
        );
        let relation = match relation {
            // Without threads, no event leaves the room.
            _ if !with_threading_support => Relation::None,
            Some((RelationType::Thread, _)) => Relation::Thread,
            Some((_, target)) => Relation::Other(target),
            None => Relation::None,
        };

        Self {
            event_id: event.event_id().map(ToOwned::to_owned),
            in_thread: matches!(relation, Relation::Thread),
            relation,
            counts,
            own: event.sender().as_deref() == Some(own_user_id),
        }
    }

    /// Whether the user has read the room up to this event, because they sent
    /// it. A thread reply must not implicitly advance the receipt of the room.
    fn is_implicit_receipt(&self) -> bool {
        self.own && !self.in_thread && self.event_id.is_some()
    }
}

impl ChunkFacts {
    fn new(identifier: ChunkIdentifier) -> Self {
        Self { identifier, events: Vec::new(), totals: Totals::default(), implicit_receipts: 0 }
    }

    fn count(&mut self, event: usize) {
        let facts = &self.events[event];
        if !facts.in_thread {
            self.totals.add_event(facts.counts);
        }
        self.implicit_receipts += usize::from(facts.is_implicit_receipt());
    }

    fn uncount(&mut self, event: usize) {
        let facts = &self.events[event];
        if !facts.in_thread {
            self.totals.remove_event(facts.counts);
        }
        self.implicit_receipts -= usize::from(facts.is_implicit_receipt());
    }
}

/// Remove one occurrence from a map of numbers of occurrences.
fn remove_occurrence(chunks: &mut BTreeMap<ChunkIdentifier, usize>, chunk: ChunkIdentifier) {
    if let Some(number) = chunks.get_mut(&chunk) {
        *number -= 1;
        if *number == 0 {
            chunks.remove(&chunk);
        }
    }
}

impl RoomUnreadIndex {
    /// Create the index of a linked chunk, given a new reader of its updates
    /// and its current chunks.
    pub(in crate::event_cache) fn new<'a>(
        reader: UpdateReader<Event, Gap>,
        chunks: impl Iterator<Item = (ChunkIdentifier, &'a [Event])>,
        room_id: &RoomId,
        own_user_id: &UserId,
        with_threading_support: bool,
        store: &EventCacheStoreLockGuard,
    ) -> Self {
        let mut facts = Facts {
            room_id: room_id.to_owned(),
            own_user_id: own_user_id.to_owned(),
            with_threading_support,
            chunks: VecDeque::new(),
            residents: HashMap::new(),
            targets: HashMap::new(),
            unsettled: Vec::new(),
            orphans: Vec::new(),
            detached: VecDeque::new(),
            reattaching: false,
            watch: store.watch_events(room_id),
            work: EventCacheUnreadWork::default(),
        };
        facts.load(chunks);

        Self { reader, facts }
    }

    /// Follow the new updates of the linked chunk.
    ///
    /// Returns `false` if they can't be followed. The caller must then call
    /// [`Self::rebuild`].
    #[must_use]
    pub(in crate::event_cache) fn follow_updates(&mut self) -> bool {
        let Self { reader, facts } = self;
        let followed = reader.read(|updates| updates.iter().try_for_each(|u| facts.apply(u)));
        facts.forget_orphans();

        followed.is_ok()
    }

    /// Forget everything, and start again from the current chunks.
    pub(in crate::event_cache) fn rebuild<'a>(
        &mut self,
        chunks: impl Iterator<Item = (ChunkIdentifier, &'a [Event])>,
    ) {
        warn!("the unread index doesn't match the linked chunk anymore; rebuilding it");

        self.facts.work.rebuilds += 1;
        self.facts.clear();
        self.facts.load(chunks);
        // Iterating over the chunks may have created the first one.
        self.reader.read(|_| ());
    }

    /// Look the targets that aren't resident up in the store, unless their
    /// stored event is known already.
    pub(super) async fn settle(
        &mut self,
        store: &EventCacheStoreLockGuard,
    ) -> Result<(), EventCacheError> {
        self.facts.settle(store).await
    }

    /// Select the most recent resident receipt, and count the events after it.
    ///
    /// The candidates are the latest active receipt, the pending ones, and the
    /// events sent by the user in the room. The pending receipts that point to
    /// a resident event are removed from the list, selected or not.
    ///
    /// [`Self::settle`] must have been called before.
    pub(super) fn count_after_best_receipt(
        &mut self,
        latest_active: Option<&EventId>,
        pending: &mut RingBuffer<OwnedEventId>,
    ) -> Option<(OwnedEventId, Totals)> {
        let boundary = self.facts.best_receipt(latest_active, pending)?;
        let event_id = self.facts.chunks[boundary.chunk].events[boundary.event].event_id.clone()?;

        Some((event_id, self.facts.count_after(boundary)))
    }

    /// Count all the resident events.
    ///
    /// [`Self::settle`] must have been called before.
    pub(super) fn count_all(&self) -> Totals {
        let mut totals = Totals::default();
        for chunk in &self.facts.chunks {
            totals.add(&chunk.totals);
        }
        totals
    }

    /// Count the given events, which don't need to be resident anymore.
    ///
    /// [`Self::settle`] must have been called before.
    pub(super) fn count_events(&mut self, events: &[Event]) -> Totals {
        let mut totals = Totals::default();
        for event in events {
            let mut facts = self.facts.read_event(event);
            if let Relation::Other(target) = &facts.relation {
                facts.in_thread = self.facts.is_thread_reply(target);
            }
            if !facts.in_thread {
                totals.add_event(facts.counts);
            }
        }
        totals
    }

    /// The work done since the creation of this index.
    pub(in crate::event_cache) fn work(&self) -> EventCacheUnreadWork {
        self.facts.work
    }
}

// Following the resident events.
impl Facts {
    fn read_event(&mut self, event: &Event) -> EventFacts {
        self.work.events_parsed += 1;
        EventFacts::new(event, &self.own_user_id, self.with_threading_support)
    }

    fn load<'a>(&mut self, chunks: impl Iterator<Item = (ChunkIdentifier, &'a [Event])>) {
        for (identifier, events) in chunks {
            self.chunks.push_back(ChunkFacts::new(identifier));
            for event in events {
                let facts = self.read_event(event);
                self.push(self.chunks.len() - 1, facts);
            }
        }
    }

    fn clear(&mut self) {
        self.chunks.clear();
        self.residents.clear();
        self.targets.clear();
        self.unsettled.clear();
        self.orphans.clear();
        self.detached.clear();
        self.reattaching = false;
        self.watch.unwatch_all();
    }

    fn chunk_index(&self, identifier: ChunkIdentifier) -> Result<usize, Desynchronized> {
        // Most of the updates are about the last chunks.
        self.chunks.iter().rposition(|chunk| chunk.identifier == identifier).ok_or(Desynchronized)
    }

    /// Find the existing event at this position.
    fn event_index(&self, position: Position) -> Result<(usize, usize), Desynchronized> {
        let chunk = self.chunk_index(position.chunk_identifier())?;
        if position.index() < self.chunks[chunk].events.len() {
            Ok((chunk, position.index()))
        } else {
            Err(Desynchronized)
        }
    }

    fn apply(&mut self, update: &Update<Event, Gap>) -> Result<(), Desynchronized> {
        match update {
            Update::NewItemsChunk { previous: _, new, next }
            | Update::NewGapChunk { previous: _, new, next, .. } => {
                if self.chunk_index(*new).is_ok() {
                    return Err(Desynchronized);
                }
                // The previous chunk may not be resident, but the next one
                // always is.
                let index = match next {
                    Some(next) => self.chunk_index(*next)?,
                    None => self.chunks.len(),
                };
                self.chunks.insert(index, ChunkFacts::new(*new));
            }

            Update::RemoveChunk(identifier) => {
                let chunk = self.chunk_index(*identifier)?;
                self.truncate(chunk, 0);
                self.chunks.remove(chunk);
            }

            Update::PushItems { at, items } => {
                let chunk = self.chunk_index(at.chunk_identifier())?;
                if at.index() != self.chunks[chunk].events.len() {
                    return Err(Desynchronized);
                }
                for event in items {
                    let facts = if self.reattaching {
                        self.detached
                            .pop_front()
                            .filter(|facts| facts.event_id.as_deref() == event.event_id())
                            .ok_or(Desynchronized)?
                    } else {
                        self.read_event(event)
                    };
                    self.push(chunk, facts);
                }
            }

            Update::ReplaceItem { at, item } => {
                let (chunk, event) = self.event_index(*at)?;
                self.remove(chunk, event);
                let facts = self.read_event(item);
                self.insert(chunk, event, facts);
            }

            Update::RemoveItem { at } => {
                let (chunk, event) = self.event_index(*at)?;
                self.remove(chunk, event);
            }

            Update::DetachLastItems { at } => {
                let chunk = self.chunk_index(at.chunk_identifier())?;
                self.detached = self.truncate(chunk, at.index());
            }

            Update::StartReattachItems => self.reattaching = true,

            Update::EndReattachItems => {
                self.reattaching = false;
                if !self.detached.is_empty() {
                    return Err(Desynchronized);
                }
            }

            Update::Clear => self.clear(),
        }

        Ok(())
    }

    fn push(&mut self, chunk: usize, facts: EventFacts) {
        self.insert(chunk, self.chunks[chunk].events.len(), facts);
    }

    fn insert(&mut self, chunk: usize, event: usize, mut facts: EventFacts) {
        let identifier = self.chunks[chunk].identifier;

        if let Some(event_id) = &facts.event_id {
            let resident = self.residents.entry(event_id.clone()).or_default();
            *resident.chunks.entry(identifier).or_default() += 1;
            resident.thread_replies += usize::from(matches!(facts.relation, Relation::Thread));

            // The resident event is the one to look at from now on.
            if self.targets.contains_key(event_id) {
                self.unsettled.push(event_id.clone());
            }
        }

        if let Relation::Other(target_id) = &facts.relation {
            let target = self.targets.entry(target_id.clone()).or_insert_with(|| {
                self.unsettled.push(target_id.clone());
                // An event is normally pushed after the one it relates to:
                // classify it now instead of visiting the chunk again.
                let in_thread = self
                    .residents
                    .get(target_id)
                    .is_some_and(|resident| resident.thread_replies > 0);
                Target { in_thread, ..Default::default() }
            });
            *target.dependents.entry(identifier).or_default() += 1;
            facts.in_thread = target.in_thread;
        }

        let chunk = &mut self.chunks[chunk];
        chunk.events.insert(event, facts);
        chunk.count(event);
    }

    fn remove(&mut self, chunk: usize, event: usize) -> EventFacts {
        let chunk = &mut self.chunks[chunk];
        chunk.uncount(event);
        let facts = chunk.events.remove(event);

        if let Some(event_id) = &facts.event_id {
            if let Some(resident) = self.residents.get_mut(event_id) {
                remove_occurrence(&mut resident.chunks, chunk.identifier);
                resident.thread_replies -= usize::from(matches!(facts.relation, Relation::Thread));
                if resident.chunks.is_empty() {
                    self.residents.remove(event_id);
                }
            }

            // Another occurrence, or the stored event, is the one to look at
            // from now on.
            if self.targets.contains_key(event_id) {
                self.unsettled.push(event_id.clone());
            }
        }

        if let Relation::Other(target_id) = &facts.relation
            && let Some(target) = self.targets.get_mut(target_id)
        {
            remove_occurrence(&mut target.dependents, chunk.identifier);
            if target.dependents.is_empty() {
                self.orphans.push(target_id.clone());
            }
        }

        facts
    }

    /// Remove the events of a chunk from `len` on, and return them in order.
    fn truncate(&mut self, chunk: usize, len: usize) -> VecDeque<EventFacts> {
        let mut removed = VecDeque::new();
        while self.chunks[chunk].events.len() > len {
            removed.push_front(self.remove(chunk, self.chunks[chunk].events.len() - 1));
        }
        removed
    }

    /// Forget the targets nothing relates to anymore.
    ///
    /// This happens once all the updates are applied, because an event can be
    /// removed and inserted again by the same change.
    fn forget_orphans(&mut self) {
        for target_id in std::mem::take(&mut self.orphans) {
            if self.targets.get(&target_id).is_some_and(|target| target.dependents.is_empty()) {
                self.targets.remove(&target_id);
                self.watch.unwatch(&target_id);
            }
        }
    }
}

// Classifying the targets.
impl Facts {
    async fn settle(&mut self, store: &EventCacheStoreLockGuard) -> Result<(), EventCacheError> {
        for target_id in self.watch.take_changed() {
            if let Some(target) = self.targets.get_mut(&target_id) {
                target.stored = None;
                self.unsettled.push(target_id);
            }
        }

        // A target leaves the list once it's settled: an error, or a
        // cancellation, must not leave a stale answer behind.
        while let Some(target_id) = self.unsettled.last().cloned() {
            let resident = self.residents.get(&target_id).map(|event| event.thread_replies > 0);

            if let Some(target) = self.targets.get_mut(&target_id) {
                let in_thread = if let Some(in_thread) = resident {
                    // It must be read again when it isn't resident anymore.
                    target.stored = None;
                    self.watch.unwatch(&target_id);
                    in_thread
                } else if let Some(in_thread) = target.stored {
                    in_thread
                } else {
                    // Watch it first, so as not to miss a write during the
                    // read.
                    self.watch.watch(target_id.clone());
                    self.work.target_lookups += 1;
                    let in_thread = store
                        .find_event(&self.room_id, &target_id)
                        .await?
                        .is_some_and(|event| extract_thread_root(event.raw()).is_some());
                    target.stored = Some(in_thread);
                    in_thread
                };

                if target.in_thread != in_thread {
                    self.move_dependents(&target_id, in_thread);
                }
            }

            self.unsettled.pop();
        }

        Ok(())
    }

    /// Move the events that relate to the target into, or out of, its thread.
    fn move_dependents(&mut self, target_id: &EventId, in_thread: bool) {
        let Some(target) = self.targets.get_mut(target_id) else { return };
        target.in_thread = in_thread;

        for chunk in
            self.chunks.iter_mut().filter(|chunk| target.dependents.contains_key(&chunk.identifier))
        {
            self.work.events_visited += chunk.events.len() as u64;
            for event in 0..chunk.events.len() {
                if matches!(&chunk.events[event].relation, Relation::Other(id) if id == target_id) {
                    chunk.uncount(event);
                    chunk.events[event].in_thread = in_thread;
                    chunk.count(event);
                }
            }
        }
    }

    /// Whether an event, resident or not, is known as a thread reply.
    fn is_thread_reply(&self, event_id: &EventId) -> bool {
        match self.residents.get(event_id) {
            Some(resident) => resident.thread_replies > 0,
            None => self.targets.get(event_id).is_some_and(|target| target.in_thread),
        }
    }
}

// Answering.
impl Facts {
    fn best_receipt(
        &mut self,
        latest_active: Option<&EventId>,
        pending: &mut RingBuffer<OwnedEventId>,
    ) -> Option<Boundary> {
        let candidates = pending
            .iter()
            .map(|event_id| event_id.as_ref())
            .chain(latest_active)
            .filter_map(|event_id| Some((event_id, self.residents.get(event_id)?)))
            .collect::<Vec<(&EventId, &Resident)>>();
        let candidate_chunks = candidates
            .iter()
            .flat_map(|(_, resident)| resident.chunks.keys().copied())
            .collect::<HashSet<_>>();

        let mut boundary = None;

        for (chunk_index, chunk) in self.chunks.iter().enumerate().rev() {
            if chunk.implicit_receipts == 0 && !candidate_chunks.contains(&chunk.identifier) {
                continue;
            }

            // There is at least one receipt in this chunk; the last one is the
            // most recent of the room.
            boundary = chunk
                .events
                .iter()
                .rposition(|event| {
                    self.work.events_visited += 1;
                    event.is_implicit_receipt()
                        || candidates.iter().any(|(id, _)| event.event_id.as_deref() == Some(*id))
                })
                .map(|event| Boundary { chunk: chunk_index, event });
            break;
        }

        // Keep the receipts whose event may show up later.
        pending.retain(|event_id| !self.residents.contains_key(event_id));

        boundary
    }

    fn count_after(&mut self, boundary: Boundary) -> Totals {
        let mut totals = Totals::default();

        let after = &self.chunks[boundary.chunk].events[boundary.event + 1..];
        self.work.events_visited += after.len() as u64;
        for event in after.iter().filter(|event| !event.in_thread) {
            totals.add_event(event.counts);
        }

        for chunk in self.chunks.range(boundary.chunk + 1..) {
            totals.add(&chunk.totals);
        }

        totals
    }
}
