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

//! The event cache stores holds events when the cache was
//! activated to save bandwidth at the cost of increased storage space usage.
//!
//! Implementing the `EventCacheStore` trait, you can plug any storage backend
//! into the event cache for the actual storage. By default this brings an
//! in-memory store.

use std::{fmt, ops::Deref, str::Utf8Error, sync::Arc};

#[cfg(any(test, feature = "testing"))]
mod controlled_memory_store;
#[cfg(any(test, feature = "testing"))]
#[macro_use]
pub mod integration_tests;
mod memory_store;
#[doc(hidden)]
pub mod read_attribution;
mod stored_event_watch;
mod traits;

use matrix_sdk_common::{
    cross_process_lock::{
        CrossProcessLock, CrossProcessLockConfig, CrossProcessLockError,
        CrossProcessLockGeneration, CrossProcessLockGuard, MappedCrossProcessLockState, TryLock,
    },
    linked_chunk::{LinkedChunkId, RawChunk, Update},
};
pub use matrix_sdk_store_encryption::Error as StoreEncryptionError;
use ruma::{OwnedEventId, RoomId, events::AnySyncTimelineEvent, serde::Raw};
use tracing::trace;

use self::stored_event_watch::{StoredEventWatches, WrittenEvents};
#[cfg(any(test, feature = "testing"))]
pub use self::{
    controlled_memory_store::ControlledMemoryStore,
    integration_tests::EventCacheStoreIntegrationTests,
};
pub use self::{
    memory_store::MemoryStore,
    stored_event_watch::StoredEventWatch,
    traits::{
        DEFAULT_CHUNK_CAPACITY, DeferredSearchPage, DeferredSearchRoom, DynEventCacheStore,
        EventCacheStore, IntoEventCacheStore,
    },
};
use super::{Event, Gap};

/// Topology-first, read-optimized snapshot of a persisted linked chunk, for
/// room-timeline gap inspection.
///
/// Built by [`EventCacheStore::load_chunk_topology`]. Event chunks in
/// [`Self::chunks`] carry only the boundary events needed to resolve
/// neighboring gap descriptors — or no events at all — so a healthy chain is
/// inspected without reading, decrypting, or parsing event bodies. Gap chunks
/// always carry their opaque pagination token.
#[doc(hidden)]
#[derive(Clone)]
pub struct PersistedChunkTopology {
    /// Every persisted chunk row, in storage (identifier) order. The caller
    /// validates the chain and orders it by its links, exactly as it does for
    /// [`EventCacheStore::load_all_chunks`].
    pub chunks: Vec<RawChunk<Event, Gap>>,
    /// Number of event bodies decoded while building this snapshot.
    pub event_bodies_decoded: usize,
}

#[cfg(not(tarpaulin_include))]
impl fmt::Debug for PersistedChunkTopology {
    /// Prints structural counts only: gap tokens are opaque pagination
    /// secrets and event debug output can expose event IDs.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PersistedChunkTopology")
            .field("chunks", &self.chunks.len())
            .field("event_bodies_decoded", &self.event_bodies_decoded)
            .finish()
    }
}

/// Content-free aggregate counters for persisted event-body reads.
///
/// Used to attribute SQLite history/timeline body work without exporting room,
/// chunk, or event identities.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PersistedEventReadDiagnostics {
    /// Event-chunk body opens (full or position-bounded).
    pub chunk_body_opens: u64,
    /// Of those, opens bounded to positions strictly older than an anchor.
    pub bounded_chunk_body_opens: u64,
    /// Event bodies decoded.
    pub body_rows_decoded: u64,
    /// Of those, decoded by position-bounded opens.
    pub bounded_body_rows_decoded: u64,
    /// Encoded event-body bytes read from storage before decoding.
    pub body_bytes_decoded: u64,
    /// CPU nanoseconds spent in persisted body reads (Linux worker threads).
    pub body_read_cpu_nanos: u64,
}

/// The high-level public type to represent an `EventCacheStore` lock.
#[derive(Clone)]
pub struct EventCacheStoreLock {
    /// The inner cross process lock that is used to lock the `EventCacheStore`.
    cross_process_lock: Arc<CrossProcessLock<LockableEventCacheStore>>,

    /// The store itself.
    ///
    /// That's the only place where the store exists.
    store: Arc<DynEventCacheStore>,

    /// Who to tell about the writes made with an [`EventCacheStoreLockGuard`].
    watches: StoredEventWatches,
}

#[cfg(not(tarpaulin_include))]
impl fmt::Debug for EventCacheStoreLock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("EventCacheStoreLock").finish_non_exhaustive()
    }
}

impl EventCacheStoreLock {
    /// Create a new lock around the [`EventCacheStore`].
    ///
    /// The `cross_process_lock_config` argument controls whether we need to
    /// hold the cross process lock or not.
    pub fn new<S>(store: S, cross_process_lock_config: CrossProcessLockConfig) -> Self
    where
        S: IntoEventCacheStore,
    {
        let store = store.into_event_cache_store();

        let cross_process_lock = Arc::new(CrossProcessLock::new(
            LockableEventCacheStore(store.clone()),
            "default".to_owned(),
            cross_process_lock_config,
        ));
        Self { cross_process_lock, store, watches: StoredEventWatches::default() }
    }

    /// Close the store, releasing database connections and file locks.
    pub async fn close(&self) -> Result<(), EventCacheStoreError> {
        self.store.close().await
    }

    /// Reopen the store after a close.
    pub async fn reopen(&self) -> Result<(), EventCacheStoreError> {
        self.store.reopen().await
    }

    /// The reads of the persisted history, by origin. It doesn't wait for the
    /// lock.
    #[doc(hidden)]
    pub fn persisted_read_attribution(&self) -> read_attribution::PersistedReadAttribution {
        self.store.persisted_read_attribution()
    }

    /// Acquire a spin lock (see [`CrossProcessLock::spin_lock`]).
    pub async fn lock(&self) -> Result<EventCacheStoreLockState, CrossProcessLockError> {
        Ok(self.cross_process_lock.spin_lock(None).await??.map(|cross_process_lock_guard| {
            EventCacheStoreLockGuard {
                cross_process_lock_guard,
                store: self.store.clone(),
                watches: self.watches.clone(),
            }
        }))
    }
}

/// The equivalent of [`CrossProcessLockState`] but for the [`EventCacheStore`].
///
/// [`CrossProcessLockState`]: matrix_sdk_common::cross_process_lock::CrossProcessLockState
pub type EventCacheStoreLockState = MappedCrossProcessLockState<EventCacheStoreLockGuard>;

/// An RAII implementation of a “scoped lock” of an [`EventCacheStoreLock`].
/// When this structure is dropped (falls out of scope), the lock will be
/// unlocked.
#[derive(Clone)]
pub struct EventCacheStoreLockGuard {
    /// The cross process lock guard.
    #[allow(unused)]
    cross_process_lock_guard: CrossProcessLockGuard,

    /// A reference to the store.
    store: Arc<DynEventCacheStore>,

    /// Who to tell about the writes made with this guard.
    watches: StoredEventWatches,
}

impl EventCacheStoreLockGuard {
    /// Forward to [`CrossProcessLockGuard::clear_dirty`].
    ///
    /// This is an associated method to avoid colliding with the [`Deref`]
    /// implementation.
    pub fn clear_dirty(this: &Self) {
        this.cross_process_lock_guard.clear_dirty();
    }

    /// Forward to [`CrossProcessLockGuard::is_dirty`].
    ///
    /// This is an associated method to avoid colliding with the [`Deref`]
    /// implementation.
    pub fn is_dirty(this: &Self) -> bool {
        this.cross_process_lock_guard.is_dirty()
    }

    /// Watch the stored events of a room, see [`StoredEventWatch`].
    ///
    /// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
    pub fn watch_events(&self, room_id: &RoomId) -> StoredEventWatch {
        self.watches.create(room_id)
    }
}

/// The methods of [`EventCacheStore`] that change the stored events.
///
/// They take precedence over the ones reached with [`Deref`], so that every
/// write made with a guard is reported to the [`StoredEventWatch`]es.
///
/// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
impl EventCacheStoreLockGuard {
    /// See [`EventCacheStore::handle_linked_chunk_updates`].
    pub async fn handle_linked_chunk_updates(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        updates: Vec<Update<Event, Gap>>,
    ) -> Result<()> {
        let _report = self
            .watches
            .report(Some(linked_chunk_id.room_id()), WrittenEvents::from_updates(&updates));
        self.store.handle_linked_chunk_updates(linked_chunk_id, updates).await
    }

    /// See [`EventCacheStore::persist_deferred_search`].
    pub async fn persist_deferred_search(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        updates: Vec<Update<Event, Gap>>,
        deferred: Vec<OwnedEventId>,
    ) -> Result<()> {
        let _report = self
            .watches
            .report(Some(linked_chunk_id.room_id()), WrittenEvents::from_updates(&updates));
        self.store.persist_deferred_search(linked_chunk_id, updates, deferred).await
    }

    /// See [`EventCacheStore::save_event`].
    pub async fn save_event(&self, room_id: &RoomId, event: Event) -> Result<()> {
        let _report = self.watches.report(Some(room_id), WrittenEvents::from_event(&event));
        self.store.save_event(room_id, event).await
    }

    /// See [`EventCacheStore::clear_all_events`].
    pub async fn clear_all_events(&self, room_id: Option<&RoomId>) -> Result<()> {
        let _report = self.watches.report(room_id, WrittenEvents::All);
        self.store.clear_all_events(room_id).await
    }
}

#[cfg(not(tarpaulin_include))]
impl fmt::Debug for EventCacheStoreLockGuard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("EventCacheStoreLockGuard").finish_non_exhaustive()
    }
}

impl Deref for EventCacheStoreLockGuard {
    type Target = DynEventCacheStore;

    fn deref(&self) -> &Self::Target {
        self.store.as_ref()
    }
}

/// Event cache store specific error type.
#[derive(Clone, Debug, thiserror::Error)]
pub enum EventCacheStoreError {
    /// An error happened in the underlying database backend.
    #[error(transparent)]
    Backend(Arc<dyn std::error::Error + Send + Sync>),

    /// The store is locked with a passphrase and an incorrect passphrase was
    /// given.
    #[error("The event cache store failed to be unlocked")]
    Locked,

    /// An unencrypted store was tried to be unlocked with a passphrase.
    #[error("The event cache store is not encrypted but tried to be opened with a passphrase")]
    Unencrypted,

    /// The store failed to encrypt or decrypt some data.
    #[error("Error encrypting or decrypting data from the event cache store: {0}")]
    Encryption(#[from] Arc<StoreEncryptionError>),

    /// The store failed to encode or decode some data.
    #[error("Error encoding or decoding data from the event cache store: {0}")]
    Codec(#[from] Utf8Error),

    /// The store failed to serialize or deserialize some data.
    #[error("Error serializing or deserializing data from the event cache store: {0}")]
    Serialization(#[from] Arc<serde_json::Error>),

    /// The database format has changed in a backwards incompatible way.
    #[error(
        "The database format of the event cache store changed in an incompatible way, \
         current version: {0}, latest version: {1}"
    )]
    UnsupportedDatabaseVersion(usize, usize),

    /// The store contains invalid data.
    #[error("The store contains invalid data: {details}")]
    InvalidData {
        /// Details why the data contained in the store was invalid.
        details: String,
    },
}

impl EventCacheStoreError {
    /// Create a new [`Backend`][Self::Backend] error.
    ///
    /// Shorthand for `EventCacheStoreError::Backend(Box::new(error))`.
    #[inline]
    pub fn backend<E>(error: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::Backend(Arc::new(error))
    }
}

impl From<EventCacheStoreError> for CrossProcessLockError {
    fn from(value: EventCacheStoreError) -> Self {
        Self::TryLock(Arc::new(value))
    }
}

/// An `EventCacheStore` specific result type.
pub type Result<T, E = EventCacheStoreError> = std::result::Result<T, E>;

/// A type that wraps the [`EventCacheStore`] but implements [`TryLock`] to make
/// it usable inside the cross process lock.
#[derive(Clone, Debug)]
struct LockableEventCacheStore(Arc<DynEventCacheStore>);

impl TryLock for LockableEventCacheStore {
    type LockError = EventCacheStoreError;

    async fn try_lock(
        &self,
        lease_duration_ms: u32,
        key: &str,
        holder: &str,
    ) -> std::result::Result<Option<CrossProcessLockGeneration>, Self::LockError> {
        self.0.try_take_leased_lock(lease_duration_ms, key, holder).await
    }
}

/// Helper to extract the relation information from an event.
///
/// If the event isn't in relation to another event, then this will return
/// `None`. Otherwise, returns both the event ID this event relates to, and the
/// kind of relation as a string (e.g. `m.replace`).
pub fn extract_event_relation(event: &Raw<AnySyncTimelineEvent>) -> Option<(OwnedEventId, String)> {
    #[derive(serde::Deserialize)]
    struct RelatesTo {
        event_id: OwnedEventId,
        rel_type: String,
    }

    #[derive(serde::Deserialize)]
    struct EventContent {
        #[serde(rename = "m.relates_to")]
        rel: Option<RelatesTo>,
    }

    match event.get_field::<EventContent>("content") {
        Ok(event_content) => {
            event_content.and_then(|c| c.rel).map(|rel| (rel.event_id, rel.rel_type))
        }
        Err(err) => {
            trace!("when extracting relation data from an event: {err}");
            None
        }
    }
}
