// Copyright 2024 The Matrix.org Foundation C.I.C.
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

// Modified for the Koushi desktop fork (#2783 position-bounded persisted chunk
// reads); see docs/upstream/matrix-rust-sdk-feedback.md in the Koushi
// repository.

use std::{fmt, sync::Arc};

use async_trait::async_trait;
use matrix_sdk_common::{
    AsyncTraitDeps,
    cross_process_lock::CrossProcessLockGeneration,
    linked_chunk::{
        ChunkContent, ChunkIdentifier, ChunkIdentifierGenerator, ChunkMetadata, LinkedChunkId,
        Position, RawChunk, Update,
    },
};
use ruma::{EventId, OwnedEventId, OwnedRoomId, RoomId, events::relation::RelationType};

use super::{
    super::{Event, Gap, thread::ThreadInfo},
    EventCacheStoreError, PersistedChunkTopology, PersistedEventReadDiagnostics,
    read_attribution::PersistedReadAttribution,
};

/// A default capacity for linked chunks, when manipulating in conjunction with
/// an `EventCacheStore` implementation.
// TODO: move back?
pub const DEFAULT_CHUNK_CAPACITY: usize = 128;

/// A durable search queue snapshot for one room.
pub struct DeferredSearchRoom {
    /// The room whose live messages are waiting.
    pub room_id: OwnedRoomId,
    /// Wall time of the first waiting message, in epoch milliseconds.
    pub first_pending_ms: u64,
    /// Upper sequence number included in this drain.
    pub through: i64,
}

/// A bounded page of a room's pending search updates.
pub struct DeferredSearchPage {
    /// Current versions still present in the event cache.
    pub events: Vec<Event>,
    /// Last sequence considered, including rows whose event was removed.
    pub through: i64,
}

impl fmt::Debug for DeferredSearchRoom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeferredSearchRoom")
            .field("first_pending_ms", &self.first_pending_ms)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for DeferredSearchPage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeferredSearchPage")
            .field("event_count", &self.events.len())
            .finish_non_exhaustive()
    }
}

/// An abstract trait that can be used to implement different store backends for
/// the event cache of the SDK.
#[cfg_attr(target_family = "wasm", async_trait(?Send))]
#[cfg_attr(not(target_family = "wasm"), async_trait)]
pub trait EventCacheStore: AsyncTraitDeps {
    /// The error type used by this event cache store.
    type Error: fmt::Debug + Into<EventCacheStoreError>;

    /// Try to take a lock using the given store.
    async fn try_take_leased_lock(
        &self,
        lease_duration_ms: u32,
        key: &str,
        holder: &str,
    ) -> Result<Option<CrossProcessLockGeneration>, Self::Error>;

    /// An [`Update`] reflects an operation that has happened inside a linked
    /// chunk. The linked chunk is used by the event cache to store the events
    /// in-memory. This method aims at forwarding this update inside this store.
    async fn handle_linked_chunk_updates(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        updates: Vec<Update<Event, Gap>>,
    ) -> Result<(), Self::Error>;

    /// Whether this store can atomically track pending search events.
    fn supports_deferred_search(&self) -> bool {
        false
    }

    /// Persist a live update and record its deferred search IDs in one
    /// transaction. The caller only supplies IDs for stores supporting
    /// deferred search.
    async fn persist_deferred_search(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        updates: Vec<Update<Event, Gap>>,
        _deferred: Vec<OwnedEventId>,
    ) -> Result<(), Self::Error> {
        self.handle_linked_chunk_updates(linked_chunk_id, updates).await
    }

    /// Read the room deadlines and upper sequences without loading events.
    async fn deferred_search_rooms(&self) -> Result<Vec<DeferredSearchRoom>, Self::Error> {
        Ok(Vec::new())
    }

    /// Load one bounded page of a previous queue snapshot.
    async fn deferred_search_page(
        &self,
        _room: &RoomId,
        _through: i64,
        _limit: usize,
    ) -> Result<Option<DeferredSearchPage>, Self::Error> {
        Ok(None)
    }

    /// Clear only the sequence prefix acknowledged by the search writer, and
    /// return how many queued events it held.
    async fn acknowledge_deferred_search(
        &self,
        _room: &RoomId,
        _through: i64,
    ) -> Result<u64, Self::Error> {
        Ok(0)
    }

    /// Return which of these event IDs still belong to the deferred queue.
    async fn pending_search_ids(
        &self,
        _room: &RoomId,
        _events: Vec<OwnedEventId>,
    ) -> Result<Vec<OwnedEventId>, Self::Error> {
        Ok(Vec::new())
    }

    /// Return all the raw components of a linked chunk, so the caller may
    /// reconstruct the linked chunk later.
    #[doc(hidden)]
    async fn load_all_chunks(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<Vec<RawChunk<Event, Gap>>, Self::Error>;

    /// Load a topology-first snapshot of a persisted linked chunk for gap
    /// inspection.
    ///
    /// Event chunks returned in [`PersistedChunkTopology::chunks`] may carry
    /// only the boundary events needed to identify the nearest older/newer
    /// events around a gap chunk — or no events at all when the chain is
    /// healthy — while gap chunks always carry their opaque pagination token.
    /// Event bodies are decrypted and parsed only where a gap boundary must be
    /// resolved; a healthy chain with no gap chunk must not decode any.
    ///
    /// The returned chunks are in storage (identifier) order; the caller
    /// validates the chain and orders it by its links. The default
    /// implementation loads every chunk and every event body and is correct
    /// for stores without a topology-optimized read path (e.g. in-memory and
    /// IndexedDB).
    #[doc(hidden)]
    async fn load_chunk_topology(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<PersistedChunkTopology, Self::Error> {
        let chunks = self.load_all_chunks(linked_chunk_id).await?;
        let event_bodies_decoded = chunks
            .iter()
            .filter_map(|chunk| match &chunk.content {
                ChunkContent::Items(items) => Some(items.len()),
                ChunkContent::Gap(_) => None,
            })
            .sum();
        Ok(PersistedChunkTopology { chunks, event_bodies_decoded })
    }

    /// Load all of the chunks' metadata for the given [`LinkedChunkId`].
    ///
    /// Chunks are unordered, and there's no guarantee that the chunks would
    /// form a valid linked chunk after reconstruction.
    async fn load_all_chunks_metadata(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<Vec<ChunkMetadata>, Self::Error>;

    /// Load the last chunk of the `LinkedChunk` holding all events of the room
    /// identified by `room_id`.
    ///
    /// This is used to iteratively load events for the `EventCache`.
    async fn load_last_chunk(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<(Option<RawChunk<Event, Gap>>, ChunkIdentifierGenerator), Self::Error>;

    /// Load the chunk before the chunk identified by `before_chunk_identifier`
    /// of the `LinkedChunk` holding all events of the room identified by
    /// `room_id`
    ///
    /// This is used to iteratively load events for the `EventCache`.
    async fn load_previous_chunk(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        before_chunk_identifier: ChunkIdentifier,
    ) -> Result<Option<RawChunk<Event, Gap>>, Self::Error>;

    /// Load one chunk, returning only items whose persisted position is
    /// strictly less than `before_position`.
    ///
    /// Gap chunks are returned unchanged and a missing chunk returns `None`.
    /// Stores with sparse stored positions must filter by the stored position,
    /// not by a dense item count.
    #[doc(hidden)]
    async fn load_chunk_events_before_position(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        chunk_id: ChunkIdentifier,
        before_position: u64,
    ) -> Result<Option<RawChunk<Event, Gap>>, Self::Error>;

    /// Whether a chunk holds an item at a persisted position strictly greater
    /// than `after_position`.
    #[doc(hidden)]
    async fn chunk_has_events_after_position(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        chunk_id: ChunkIdentifier,
        after_position: u64,
    ) -> Result<bool, Self::Error>;

    /// Prove that a previously resolved event position is the tail of a
    /// gap-free linked chunk. False means the caller must validate normally.
    #[doc(hidden)]
    async fn proves_gap_free_tail(
        &self,
        _linked_chunk_id: LinkedChunkId<'_>,
        _chunk_id: ChunkIdentifier,
        _position: u64,
    ) -> Result<bool, Self::Error> {
        Ok(false)
    }

    /// Content-free aggregate counters for persisted event-body reads.
    #[doc(hidden)]
    fn persisted_event_read_diagnostics(&self) -> PersistedEventReadDiagnostics {
        PersistedEventReadDiagnostics::default()
    }

    /// The reads of the persisted history, by origin.
    #[doc(hidden)]
    fn persisted_read_attribution(&self) -> PersistedReadAttribution {
        PersistedReadAttribution::default()
    }

    /// Load the [`ThreadInfo`] associated to `room_id` and `thread_id`.
    ///
    /// If `insert_default_if_missing` is `true`, this method **must create and
    /// insert** the `ThreadInfo` if it doesn't exist. Consequently, in this
    /// context, this method is also a way to remember a thread, and will
    /// always return `Some(_)`.
    ///
    /// It does nothing regarding events or linked chunks. This is important if
    /// one wants to list all threads, or remove specific events or linked
    /// chunks.
    async fn load_thread_info(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
        insert_default_if_missing: bool,
    ) -> Result<Option<ThreadInfo>, Self::Error>;

    /// Update the [`ThreadInfo`] associated to `room_id` and `thread_id`.
    ///
    /// If it does not exist, this method **must fail**! Normally, the
    /// `ThreadInfo` must be created automatically with
    /// [`Self::load_thread_info`], so it must always exist.
    async fn update_thread_info(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
        thread_info: &ThreadInfo,
    ) -> Result<(), Self::Error>;

    /// Clear persisted events for all the rooms if `room_id` is `None`, or a
    /// single room otherwise.
    ///
    /// This will empty and remove all the linked chunks stored previously,
    /// using the above [`Self::handle_linked_chunk_updates`] methods. It _also_
    /// deletes all the events' content.
    ///
    /// ⚠ This is meant only for super specific use cases, where there shouldn't
    /// be any live in-memory linked chunks. In general, prefer using
    /// `EventCache::clear_all_rooms()` from the common SDK crate.
    async fn clear_all_events(&self, room_id: Option<&RoomId>) -> Result<(), Self::Error>;

    /// Given a set of event IDs, return the duplicated events along with their
    /// position if there are any.
    async fn filter_duplicated_events(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        events: Vec<OwnedEventId>,
    ) -> Result<Vec<(OwnedEventId, Position)>, Self::Error>;

    /// Find an event by its ID in a room.
    ///
    /// This method must return events saved either in any linked chunks, _or_
    /// events saved "out-of-band" with the [`Self::save_event`] method.
    async fn find_event(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
    ) -> Result<Option<Event>, Self::Error>;

    /// Find all the events (alongside their position in the room's linked
    /// chunk, if available) that relate to a given event.
    ///
    /// The only events which don't have a position are those which have been
    /// saved out-of-band using [`Self::save_event`].
    ///
    /// Note: it doesn't process relations recursively: for instance, if
    /// requesting only thread events, it will NOT return the aggregated events
    /// affecting the returned events. It is the responsibility of the caller to
    /// do so, if needed.
    ///
    /// An additional filter can be provided to only retrieve related events for
    /// a certain relationship.
    ///
    /// This method must return events saved either in any linked chunks, _or_
    /// events saved "out-of-band" with the [`Self::save_event`] method.
    async fn find_event_relations(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
        filter: Option<&[RelationType]>,
    ) -> Result<Vec<(Event, Option<Position>)>, Self::Error>;

    /// Find all events in a room whose timestamp is strictly older than
    /// `cutoff_ms` milliseconds since the Unix epoch.
    ///
    /// Returns each event once, ordered by timestamp from oldest to newest.
    /// Events in any linked chunk and events saved out-of-band are included.
    async fn find_events_before_timestamp(
        &self,
        room_id: &RoomId,
        cutoff_ms: u64,
    ) -> Result<Vec<Event>, Self::Error>;

    /// Get all events in this room.
    ///
    /// This method must return events saved either in any linked chunks, _or_
    /// events saved "out-of-band" with the [`Self::save_event`] method.
    async fn get_room_events(
        &self,
        room_id: &RoomId,
        event_type: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<Vec<Event>, Self::Error>;

    /// Save an event, that might or might not be part of an existing linked
    /// chunk.
    ///
    /// If the event has no event id, it will not be saved, and the function
    /// must return an Ok result early.
    ///
    /// If the event was already stored with the same id, it must be replaced,
    /// without causing an error.
    async fn save_event(&self, room_id: &RoomId, event: Event) -> Result<(), Self::Error>;

    /// Close the store, releasing all held resources (database connections,
    /// file descriptors, file locks).
    ///
    /// In-flight operations complete before this method returns. After it
    /// returns, operations will fail until [`Self::reopen()`] is called.
    async fn close(&self) -> Result<(), Self::Error>;

    /// Reopen the store after a [`Self::close()`], re-acquiring database
    /// connections.
    async fn reopen(&self) -> Result<(), Self::Error>;

    /// Perform database optimizations if any are available, i.e. vacuuming in
    /// SQLite.
    ///
    /// **Warning:** this was added to check if SQLite fragmentation was the
    /// source of performance issues, **DO NOT use in production**.
    #[doc(hidden)]
    async fn optimize(&self) -> Result<(), Self::Error>;

    /// Returns the size of the store in bytes, if known.
    async fn get_size(&self) -> Result<Option<usize>, Self::Error>;
}

#[repr(transparent)]
struct EraseEventCacheStoreError<T>(T);

#[cfg(not(tarpaulin_include))]
impl<T: fmt::Debug> fmt::Debug for EraseEventCacheStoreError<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg_attr(target_family = "wasm", async_trait(?Send))]
#[cfg_attr(not(target_family = "wasm"), async_trait)]
impl<T: EventCacheStore> EventCacheStore for EraseEventCacheStoreError<T> {
    type Error = EventCacheStoreError;

    async fn try_take_leased_lock(
        &self,
        lease_duration_ms: u32,
        key: &str,
        holder: &str,
    ) -> Result<Option<CrossProcessLockGeneration>, Self::Error> {
        self.0.try_take_leased_lock(lease_duration_ms, key, holder).await.map_err(Into::into)
    }

    async fn handle_linked_chunk_updates(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        updates: Vec<Update<Event, Gap>>,
    ) -> Result<(), Self::Error> {
        self.0.handle_linked_chunk_updates(linked_chunk_id, updates).await.map_err(Into::into)
    }

    fn supports_deferred_search(&self) -> bool {
        self.0.supports_deferred_search()
    }

    async fn persist_deferred_search(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        updates: Vec<Update<Event, Gap>>,
        deferred: Vec<OwnedEventId>,
    ) -> Result<(), Self::Error> {
        self.0.persist_deferred_search(linked_chunk_id, updates, deferred).await.map_err(Into::into)
    }

    async fn deferred_search_rooms(&self) -> Result<Vec<DeferredSearchRoom>, Self::Error> {
        self.0.deferred_search_rooms().await.map_err(Into::into)
    }

    async fn deferred_search_page(
        &self,
        room: &RoomId,
        through: i64,
        limit: usize,
    ) -> Result<Option<DeferredSearchPage>, Self::Error> {
        self.0.deferred_search_page(room, through, limit).await.map_err(Into::into)
    }

    async fn acknowledge_deferred_search(
        &self,
        room: &RoomId,
        through: i64,
    ) -> Result<u64, Self::Error> {
        self.0.acknowledge_deferred_search(room, through).await.map_err(Into::into)
    }

    async fn pending_search_ids(
        &self,
        room: &RoomId,
        events: Vec<OwnedEventId>,
    ) -> Result<Vec<OwnedEventId>, Self::Error> {
        self.0.pending_search_ids(room, events).await.map_err(Into::into)
    }

    async fn load_all_chunks(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<Vec<RawChunk<Event, Gap>>, Self::Error> {
        self.0.load_all_chunks(linked_chunk_id).await.map_err(Into::into)
    }

    async fn load_chunk_topology(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<PersistedChunkTopology, Self::Error> {
        self.0.load_chunk_topology(linked_chunk_id).await.map_err(Into::into)
    }

    async fn load_all_chunks_metadata(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<Vec<ChunkMetadata>, Self::Error> {
        self.0.load_all_chunks_metadata(linked_chunk_id).await.map_err(Into::into)
    }

    async fn load_last_chunk(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<(Option<RawChunk<Event, Gap>>, ChunkIdentifierGenerator), Self::Error> {
        self.0.load_last_chunk(linked_chunk_id).await.map_err(Into::into)
    }

    async fn load_previous_chunk(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        before_chunk_identifier: ChunkIdentifier,
    ) -> Result<Option<RawChunk<Event, Gap>>, Self::Error> {
        self.0
            .load_previous_chunk(linked_chunk_id, before_chunk_identifier)
            .await
            .map_err(Into::into)
    }

    async fn load_chunk_events_before_position(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        chunk_id: ChunkIdentifier,
        before_position: u64,
    ) -> Result<Option<RawChunk<Event, Gap>>, Self::Error> {
        self.0
            .load_chunk_events_before_position(linked_chunk_id, chunk_id, before_position)
            .await
            .map_err(Into::into)
    }

    async fn chunk_has_events_after_position(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        chunk_id: ChunkIdentifier,
        after_position: u64,
    ) -> Result<bool, Self::Error> {
        self.0
            .chunk_has_events_after_position(linked_chunk_id, chunk_id, after_position)
            .await
            .map_err(Into::into)
    }

    async fn proves_gap_free_tail(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        chunk_id: ChunkIdentifier,
        position: u64,
    ) -> Result<bool, Self::Error> {
        self.0.proves_gap_free_tail(linked_chunk_id, chunk_id, position).await.map_err(Into::into)
    }

    fn persisted_event_read_diagnostics(&self) -> PersistedEventReadDiagnostics {
        self.0.persisted_event_read_diagnostics()
    }

    fn persisted_read_attribution(&self) -> PersistedReadAttribution {
        self.0.persisted_read_attribution()
    }

    async fn load_thread_info(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
        insert_default_if_missing: bool,
    ) -> Result<Option<ThreadInfo>, Self::Error> {
        self.0
            .load_thread_info(room_id, thread_id, insert_default_if_missing)
            .await
            .map_err(Into::into)
    }

    async fn update_thread_info(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
        thread_info: &ThreadInfo,
    ) -> Result<(), Self::Error> {
        self.0.update_thread_info(room_id, thread_id, thread_info).await.map_err(Into::into)
    }

    async fn clear_all_events(&self, room_id: Option<&RoomId>) -> Result<(), Self::Error> {
        self.0.clear_all_events(room_id).await.map_err(Into::into)
    }

    async fn filter_duplicated_events(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        events: Vec<OwnedEventId>,
    ) -> Result<Vec<(OwnedEventId, Position)>, Self::Error> {
        self.0.filter_duplicated_events(linked_chunk_id, events).await.map_err(Into::into)
    }

    async fn find_event(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
    ) -> Result<Option<Event>, Self::Error> {
        self.0.find_event(room_id, event_id).await.map_err(Into::into)
    }

    async fn find_event_relations(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
        filter: Option<&[RelationType]>,
    ) -> Result<Vec<(Event, Option<Position>)>, Self::Error> {
        self.0.find_event_relations(room_id, event_id, filter).await.map_err(Into::into)
    }

    async fn find_events_before_timestamp(
        &self,
        room_id: &RoomId,
        cutoff_ms: u64,
    ) -> Result<Vec<Event>, Self::Error> {
        self.0.find_events_before_timestamp(room_id, cutoff_ms).await.map_err(Into::into)
    }

    async fn get_room_events(
        &self,
        room_id: &RoomId,
        event_type: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<Vec<Event>, Self::Error> {
        self.0.get_room_events(room_id, event_type, session_id).await.map_err(Into::into)
    }

    async fn save_event(&self, room_id: &RoomId, event: Event) -> Result<(), Self::Error> {
        self.0.save_event(room_id, event).await.map_err(Into::into)
    }

    async fn close(&self) -> Result<(), Self::Error> {
        self.0.close().await.map_err(Into::into)
    }

    async fn reopen(&self) -> Result<(), Self::Error> {
        self.0.reopen().await.map_err(Into::into)
    }

    async fn optimize(&self) -> Result<(), Self::Error> {
        self.0.optimize().await.map_err(Into::into)?;
        Ok(())
    }

    async fn get_size(&self) -> Result<Option<usize>, Self::Error> {
        Ok(self.0.get_size().await.map_err(Into::into)?)
    }
}

/// A type-erased [`EventCacheStore`].
pub type DynEventCacheStore = dyn EventCacheStore<Error = EventCacheStoreError>;

/// A type that can be type-erased into `Arc<dyn EventCacheStore>`.
///
/// This trait is not meant to be implemented directly outside
/// `matrix-sdk-base`, but it is automatically implemented for everything that
/// implements `EventCacheStore`.
pub trait IntoEventCacheStore {
    #[doc(hidden)]
    fn into_event_cache_store(self) -> Arc<DynEventCacheStore>;
}

impl IntoEventCacheStore for Arc<DynEventCacheStore> {
    fn into_event_cache_store(self) -> Arc<DynEventCacheStore> {
        self
    }
}

impl<T> IntoEventCacheStore for T
where
    T: EventCacheStore + Sized + 'static,
{
    fn into_event_cache_store(self) -> Arc<DynEventCacheStore> {
        Arc::new(EraseEventCacheStoreError(self))
    }
}

// Turns a given `Arc<T>` into `Arc<DynEventCacheStore>` by attaching the
// `EventCacheStore` impl vtable of `EraseEventCacheStoreError<T>`.
impl<T> IntoEventCacheStore for Arc<T>
where
    T: EventCacheStore + 'static,
{
    fn into_event_cache_store(self) -> Arc<DynEventCacheStore> {
        let ptr: *const T = Arc::into_raw(self);
        let ptr_erased = ptr as *const EraseEventCacheStoreError<T>;
        // SAFETY: EraseEventCacheStoreError is repr(transparent) so T and
        // EraseEventCacheStoreError<T> have the same layout and ABI
        unsafe { Arc::from_raw(ptr_erased) }
    }
}
