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

//! The event cache is an abstraction layer, sitting between the Rust SDK and a
//! final client, that acts as a global observer of all the rooms, gathering and
//! inferring some extra useful information about each room. In particular, this
//! doesn't require subscribing to a specific room to get access to this
//! information.
//!
//! It's intended to be fast, robust and easy to maintain, having learned from
//! previous endeavours at implementing middle to high level features elsewhere
//! in the SDK, notably in the UI's Timeline object.
//!
//! See the [github issue](https://github.com/matrix-org/matrix-rust-sdk/issues/3058) for more
//! details about the historical reasons that led us to start writing this.

#![forbid(missing_docs)]

use std::{
    collections::{HashMap, HashSet},
    fmt,
    num::NonZeroUsize,
    ops::Deref,
    sync::{
        Arc, OnceLock, RwLock as StdRwLock, RwLockReadGuard, RwLockWriteGuard,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use matrix_sdk_base::{
    cross_process_lock::{CrossProcessLockError, MappedCrossProcessLockState},
    event_cache::{
        store::{
            EventCacheStoreError, EventCacheStoreLock,
            read_attribution::{PersistedReadContext, PersistedReadOrigin, with_read_origin},
        },
        thread::ThreadInfo,
    },
    linked_chunk::lazy_loader::LazyLoaderError,
    sync::RoomUpdates,
    task_monitor::BackgroundTaskHandle,
};
use ruma::{EventId, OwnedEventId, OwnedRoomId, RoomId};
use tokio::sync::{
    OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock,
    broadcast::{Receiver, Sender, channel},
    mpsc,
};
use tracing::{info, instrument, trace, warn};

use crate::{
    Client,
    client::{ClientInner, WeakClient},
    event_cache::caches::room::LinkedChunkUpdateSender,
    paginators::PaginatorError,
};

pub(crate) mod back_pagination_queue;
mod caches;
mod deduplicator;
pub mod focused_diagnostics;
mod history_activity;
mod persistence;
#[cfg(feature = "e2e-encryption")]
mod redecryptor;
mod search_backfill;
mod states;
mod tasks;

#[cfg(feature = "e2e-encryption")]
pub use redecryptor::{
    DecryptionRetryRequest, RedecryptorReport, RoomKeyLateDecryptionCounters,
    RoomKeyLateDecryptionDiagnostics,
};
pub use tokio_stream::wrappers::errors::BroadcastStreamRecvError;

pub use self::{
    back_pagination_queue::BackPaginationQueue,
    caches::{
        TimelineVectorDiffs,
        event_focused::{EventFocusThreadMode, EventFocusedCache, EventFocusedCacheKey},
        pagination::{BackPaginationOutcome, PaginationStatus},
        pinned_events::PinnedEventsCache,
        room::{
            EventLocalWindow,
            RFindMapOutcome,
            RoomEventCache,
            RoomEventCacheGenericUpdate,
            RoomEventCacheUpdate,
            RoomHistoryTrimOptions,
            RoomHistoryTrimOutcome,
            RoomHistoryTrimRefusal,
            RoomTimelineSyncObservation,
            // Matrix desktop fork patch surface: persisted gap inspection/repair
            // and live-tail refresh are not part of upstream matrix-sdk.
            pagination::{
                RoomLiveTailRefreshCancellation, RoomLiveTailRefreshDiagnostics,
                RoomLiveTailRefreshOutcome, RoomLiveTailRefreshResult, RoomPagination,
                RoomTimelineContinuity, RoomTimelineGapDescriptor, RoomTimelineGapHandle,
                RoomTimelineGapInspection, RoomTimelineGapInspectionDiagnostics,
                RoomTimelineGapProjectionId, RoomTimelineGapRepairBudget,
                RoomTimelineGapRepairOutcome, RoomTimelineGapRepairResult,
            },
            stored_gap::{RoomStoredGap, RoomStoredGapOutcome, RoomStoredGapTransition},
        },
        subscriber::Subscriber,
        thread::{ThreadEventCache, ThreadEventCacheUpdate, pagination::ThreadPagination},
    },
    history_activity::{
        HistoryActivity, HistoryPaginationCounts, ReceiptOnlyThreadCounts, RoomHistoryActivity,
        ThreadReceiptActivity,
    },
    search_backfill::SearchBackfillStrategy,
};
use self::{
    caches::{Caches, room::RoomEventCacheLinkedChunkUpdate, subscriber::AutoShrinkMessage},
    states::StateLock,
};

/// An error observed in the [`EventCache`].
#[derive(thiserror::Error, Clone, Debug)]
pub enum EventCacheError {
    /// Room cache is not found.
    #[error("Room cache `{room_id}` is not found.")]
    RoomNotFound {
        /// The room ID.
        room_id: OwnedRoomId,
    },

    /// Thread cache is not found.
    #[error("Thread cache `{thread_id}` of room `{room_id}` is not found.")]
    ThreadNotFound {
        /// The room ID of the thread.
        room_id: OwnedRoomId,

        /// The thread root event ID.
        thread_id: OwnedEventId,
    },

    /// Pinned-events cache are not found.
    #[error("Pinned-events cache for room `{room_id}` are not found.")]
    PinnedEventsNotFound {
        /// The room ID of the pinned-events.
        room_id: OwnedRoomId,
    },

    /// Event-focused cache is not found.
    #[error("Event-focused cache `{event_focused_id:?}` of room `{room_id}` is not found.")]
    EventFocusedNotFound {
        /// The room ID of the thread.
        room_id: OwnedRoomId,

        /// The thread root event ID.
        event_focused_id: EventFocusedCacheKey,
    },

    /// A new cache was inserted at an occupied place, i.e. where an existing
    /// cache state was present.
    #[error("The state of a cache is not found")]
    CacheStateAlreadyExists,

    /// An error has been observed while back- or forward- paginating.
    #[error(transparent)]
    PaginationError(Arc<crate::Error>),

    /// An error has been observed while initiating an event-focused timeline.
    #[error(transparent)]
    InitialPaginationError(#[from] PaginatorError),

    /// An error happening when interacting with storage.
    #[error(transparent)]
    Storage(#[from] EventCacheStoreError),

    /// An error happening when attempting to (cross-process) lock storage.
    #[error(transparent)]
    LockingStorage(#[from] CrossProcessLockError),

    /// The [`EventCache`] owns a weak reference to the [`Client`] it pertains
    /// to. It's possible this weak reference points to nothing anymore, at
    /// times where we try to use the client.
    #[error("The owning client of the event cache has been dropped.")]
    ClientDropped,

    /// An error happening when interacting with the [`LinkedChunk`]'s lazy
    /// loader.
    ///
    /// [`LinkedChunk`]: matrix_sdk_common::linked_chunk::LinkedChunk
    #[error(transparent)]
    LinkedChunkLoader(#[from] LazyLoaderError),

    /// An error happened when trying to load pinned events; none of them could
    /// be loaded, which would otherwise result in an empty pinned events list,
    /// incorrectly.
    #[error("Unable to load any of the pinned events.")]
    UnableToLoadPinnedEvents,

    /// A cached event cannot be decoded to establish its redaction state.
    #[error("invalid cached event")]
    InvalidCachedEvent,

    /// An error happened when reading the metadata of a linked chunk, upon
    /// reload.
    #[error("the linked chunk metadata is invalid: {details}")]
    InvalidLinkedChunkMetadata {
        /// A string containing details about the error.
        details: String,
    },
}

/// A result using the [`EventCacheError`].
pub type Result<T> = std::result::Result<T, EventCacheError>;

/// Hold handles to the tasks spawn by a [`EventCache`].
pub struct EventCacheDropHandles {
    /// Task that listens to updates to the user's ignored list.
    ignore_user_list_update_task: BackgroundTaskHandle,

    /// The task used to automatically shrink the linked chunks.
    auto_shrink_linked_chunk_task: BackgroundTaskHandle,

    /// A background task listening to room and send queue updates, and
    /// automatically subscribing the user to threads when needed, based on the
    /// semantics of MSC4306.
    ///
    /// One important constraint is that there is only one such task per
    /// [`EventCache`], so it does listen to _all_ rooms at the same time.
    thread_subscriber_task: BackgroundTaskHandle,

    /// A background task listening to room updates, and automatically handling
    /// search index operations add/remove/edit depending on the event type.
    ///
    /// One important constraint is that there is only one such task per
    /// [`EventCache`], so it does listen to _all_ rooms at the same time.
    #[cfg(feature = "experimental-search")]
    search_indexing_task: BackgroundTaskHandle,

    /// The task used to automatically redecrypt UTDs.
    #[cfg(feature = "e2e-encryption")]
    redecryptor: OnceLock<redecryptor::Redecryptor>,

    /// Whether [`EventCacheDropHandles::abort_all`] has been called, in which
    /// case no task must be spawned anymore.
    is_shut_down: AtomicBool,
}

impl EventCacheDropHandles {
    fn new(
        event_cache_inner: &Arc<EventCacheInner>,
        event_cache_config: RwLockReadGuard<'_, EventCacheConfig>,
        auto_shrink_receiver: mpsc::Receiver<AutoShrinkMessage>,
        #[cfg(feature = "experimental-search")] search_index_receiver: mpsc::UnboundedReceiver<(
            OwnedRoomId,
            Vec<matrix_sdk_base::event_cache::Event>,
        )>,
        client: Client,
    ) -> Self {
        let task_monitor = client.task_monitor();

        let ignore_user_list_update_task = task_monitor
            .spawn_infinite_task(
                "event_cache::ignore_user_list_update_task",
                tasks::ignore_user_list_update_task(
                    event_cache_inner.clone(),
                    client.subscribe_to_ignore_user_list_changes(),
                ),
            )
            .abort_on_drop();

        let auto_shrink_linked_chunk_task = task_monitor
            .spawn_infinite_task(
                "event_cache::auto_shrink_linked_chunk_task",
                PersistedReadContext::root(PersistedReadOrigin::Maintenance).scope(
                    tasks::auto_shrink_linked_chunk_task(
                        Arc::downgrade(event_cache_inner),
                        auto_shrink_receiver,
                    ),
                ),
            )
            .abort_on_drop();

        let thread_subscriber_task = client
            .task_monitor()
            .spawn_infinite_task(
                "event_cache::thread_subscriber",
                tasks::thread_subscriber_task(
                    event_cache_inner.client.clone(),
                    event_cache_inner.linked_chunk_update_sender.clone(),
                    event_cache_inner.thread_subscriber_sender.clone(),
                ),
            )
            .abort_on_drop();

        #[cfg(feature = "experimental-search")]
        let search_indexing_task = client
            .task_monitor()
            .spawn_infinite_task(
                "event_cache::search_indexing",
                PersistedReadContext::root(PersistedReadOrigin::LiveIndexing).scope(
                    tasks::search_indexing_task(
                        event_cache_inner.client.clone(),
                        search_index_receiver,
                        event_cache_inner.live_search_batching,
                    ),
                ),
            )
            .abort_on_drop();

        if event_cache_inner.enable_automatic_back_pagination {
            // Deferred initialization of the shared back-pagination queue.
            trace!("spawning the back-pagination queue");
            let max_concurrent = event_cache_config.max_concurrent_back_paginations;

            event_cache_inner.back_pagination_queue.get_or_init(|| {
                BackPaginationQueue::new(
                    Arc::downgrade(event_cache_inner),
                    max_concurrent,
                    task_monitor,
                )
            });
        } else {
            trace!("back-pagination queue is disabled");
        }

        Self {
            ignore_user_list_update_task,
            auto_shrink_linked_chunk_task,
            // It is initialised with `EventCache::initialise_redecryptor`. See this method to learn
            // more.
            #[cfg(feature = "e2e-encryption")]
            redecryptor: OnceLock::new(),
            thread_subscriber_task,
            #[cfg(feature = "experimental-search")]
            search_indexing_task,
            is_shut_down: AtomicBool::new(false),
        }
    }

    /// Abort all the tasks, and prevent new ones from being spawned.
    fn abort_all(&self) {
        self.is_shut_down.store(true, Ordering::SeqCst);

        self.ignore_user_list_update_task.abort();
        self.auto_shrink_linked_chunk_task.abort();
        self.thread_subscriber_task.abort();

        #[cfg(feature = "experimental-search")]
        self.search_indexing_task.abort();

        #[cfg(feature = "e2e-encryption")]
        if let Some(redecryptor) = self.redecryptor.get() {
            redecryptor.abort();
        }
    }
}

impl fmt::Debug for EventCacheDropHandles {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventCacheDropHandles").finish_non_exhaustive()
    }
}

/// An event cache, providing lots of useful functionality for clients.
///
/// Cloning is shallow, and thus is cheap to do.
///
/// See also the module-level comment.
#[derive(Clone)]
pub struct EventCache {
    /// Reference to the inner cache.
    //
    // It's behind an `Arc` to provide a cheap clone.
    inner: Arc<EventCacheInner>,

    /// Handles to keep alive the tasks listening to updates.
    //
    // It's behind an `Arc` because this value is cloned and returned to callers
    // of some methods.
    drop_handles: Arc<EventCacheDropHandles>,
}

impl fmt::Debug for EventCache {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventCache").finish_non_exhaustive()
    }
}

/// Content-free, cumulative work done to keep the unread counts of the rooms
/// (Koushi #2724). It counts operations, not time.
///
/// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EventCacheUnreadWork {
    /// Events whose content was parsed: once when an event becomes resident or
    /// is replaced, and once when it's added to partial counts.
    pub events_parsed: u64,
    /// Resident events whose facts were visited to select a receipt, to count
    /// after it, or to apply the classification of a relation target.
    pub events_visited: u64,
    /// Relation targets looked up in the store.
    pub target_lookups: u64,
    /// Times the index had to start again from the resident events, because it
    /// didn't match them anymore.
    pub rebuilds: u64,
}

impl EventCacheUnreadWork {
    fn add(&mut self, other: &Self) {
        self.events_parsed += other.events_parsed;
        self.events_visited += other.events_visited;
        self.target_lookups += other.target_lookups;
        self.rebuilds += other.rebuilds;
    }
}

/// Content-free counts of one room's resident room-timeline linked chunk.
///
/// Covers the in-memory linked chunk only; thread, pinned-events and
/// event-focused caches are separate owners and are not counted.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EventCacheRoomMemoryCounters {
    /// Resident chunk nodes (a resident empty sentinel counts as one).
    pub chunks: u64,
    /// Resident items across all items chunks; this is a resident length, not
    /// a deduplicated event count.
    pub events: u64,
    /// Resident gap chunks.
    pub gap_chunks: u64,
    /// Active subscribers.
    pub subscribers: u64,
    /// #2614: the resident history was unloaded to an empty sentinel; the
    /// store keeps every chunk.
    pub history_unloaded: bool,
    /// #2614: the embedder retains this room's resident history.
    pub history_retained: bool,
    /// #2614: embedder work holds at least one pin on this room's resident
    /// history (it never unloads while pinned).
    pub history_pinned: bool,
    /// #2724: work done for the unread counts since the room was opened.
    pub unread_work: EventCacheUnreadWork,
}

/// Content-free aggregate snapshot of the event cache's resident room-timeline
/// linked chunks.
///
/// Observation-only: the count never reloads state from the store and never
/// initializes lazily-created chunk links, so sampling cannot change the
/// residency it measures. Scope is room-timeline linked chunks only; thread,
/// pinned-events and event-focused caches are not included.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EventCacheMemoryDiagnostics {
    /// Rooms with a resident room-timeline linked chunk.
    pub rooms: u64,
    /// Resident chunk nodes across those rooms (a resident empty sentinel
    /// counts as one chunk).
    pub chunks: u64,
    /// Resident gap chunks.
    pub gap_chunks: u64,
    /// Resident items across those rooms' items chunks; resident lengths, not
    /// deduplicated event counts.
    pub events: u64,
    /// Rooms with a resident linked chunk and zero active subscribers.
    pub zero_subscriber_rooms: u64,
    /// Of those, rooms that also hold resident events.
    pub zero_subscriber_rooms_with_events: u64,
    /// #2614: whether unretained room history is unloaded.
    pub unload_unretained_history: bool,
    /// #2614: rooms whose resident history is an empty unloaded sentinel
    /// (counted in `rooms` and `chunks`, never in `events`).
    pub unloaded_rooms: u64,
    /// #2614: rooms the embedder marked as retained.
    pub retained_rooms: u64,
    /// #2614: rooms not retained by the embedder that still hold resident
    /// events, with or without a subscriber.
    pub unretained_rooms_with_events: u64,
    /// #2614: of those, rooms with no subscriber (idle payload that the
    /// policy should have unloaded once work settled).
    pub unretained_idle_rooms_with_events: u64,
    /// #2614: resident events held by rooms not retained by the embedder
    /// (pinned rooms excluded, see `pinned_events`).
    pub unretained_events: u64,
    /// #2614: rooms with at least one embedder pin (temporary work).
    pub pinned_rooms: u64,
    /// #2614: resident events of pinned rooms the embedder does not retain.
    pub pinned_events: u64,
    /// #2614: lifetime count of history unloads.
    pub history_unloads: u64,
    /// #2614: lifetime count of rehydrations from the store after an unload.
    pub history_rehydrations: u64,
    /// #2724: work done for the unread counts of those rooms since they were
    /// opened.
    pub unread_work: EventCacheUnreadWork,
}

/// Local per-room search-indexing gate (#2780).
///
/// The embedder updates the disabled room set as its local preference and
/// Space graph change. Live indexing drops newly searchable roots while a room
/// is disabled, still applying redactions (and converting edits to removals so
/// obsolete content stays absent), while the crawler checks the same policy
/// under the index writer lock before committing a page.
#[cfg(feature = "experimental-search")]
#[derive(Debug, Default)]
pub struct SearchIndexingPolicy {
    /// One lock for the hold and the disabled rooms, so no reader can combine
    /// the hold of one policy with the rooms of another.
    state: StdRwLock<SearchIndexingState>,
    /// Held while `state` changes, and by the search worker from its last look
    /// at a room until it has acknowledged that room's deferred messages.
    ///
    /// A leaf lock for whoever changes the policy. The worker takes it after
    /// the index writer lock and before the event cache store lock.
    acknowledgement: tokio::sync::Mutex<()>,
    blocked_work: AtomicBool,
    rejected_crawl_pages: AtomicU64,
    skipped_live_batches: AtomicU64,
    skipped_live_events: AtomicU64,
}

#[cfg(feature = "experimental-search")]
#[derive(Debug, Default)]
struct SearchIndexingState {
    block_all: bool,
    disabled_rooms: HashSet<OwnedRoomId>,
}

/// What the policy says about one room at one moment.
#[cfg(feature = "experimental-search")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RoomSearchIndexing {
    /// New content is indexed.
    Allowed,
    /// The room is disabled by name: its deferred messages may be dropped.
    Excluded,
    /// The hold is active: nothing is indexed and every queue is kept.
    Held,
}

/// Content-free aggregate counters for the local search-indexing policy
/// (#2780).
#[cfg(feature = "experimental-search")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SearchIndexingPolicyDiagnostics {
    /// Rooms whose effective local indexing policy is disabled.
    pub excluded_rooms: u64,
    /// Crawl pages rejected because the room became disabled before commit.
    pub rejected_crawl_pages: u64,
    /// Live search batches whose new content was skipped while disabled.
    pub skipped_live_batches: u64,
    /// Live timeline events whose new content was skipped while disabled.
    pub skipped_live_events: u64,
}

#[cfg(feature = "experimental-search")]
impl SearchIndexingPolicy {
    /// A policy without disabled rooms, held from the start if `block_all`.
    pub(crate) fn new(block_all: bool) -> Self {
        Self {
            state: StdRwLock::new(SearchIndexingState { block_all, ..Default::default() }),
            ..Default::default()
        }
    }

    /// Replace the disabled-room set and clear the conservative startup hold.
    ///
    /// Waits for an acknowledgement in progress, like [`Self::set_block_all`].
    pub async fn set_disabled_rooms(&self, rooms: impl IntoIterator<Item = OwnedRoomId>) {
        let disabled_rooms = rooms.into_iter().collect();
        let _acknowledgement = self.acknowledgement.lock().await;
        *self.state.write().unwrap_or_else(|e| e.into_inner()) =
            SearchIndexingState { block_all: false, disabled_rooms };
    }

    /// Hold all new searchable content until the joined Space graph is known.
    ///
    /// Waits for an acknowledgement in progress. Once this returns, no deferred
    /// message is acknowledged until the hold is cleared.
    pub async fn set_block_all(&self, block: bool) {
        let _acknowledgement = self.acknowledgement.lock().await;
        let mut state = self.state.write().unwrap_or_else(|e| e.into_inner());
        state.block_all = block;
        if block {
            state.disabled_rooms.clear();
        }
    }

    /// Keep the policy as it is until the guard is dropped, so that what
    /// [`Self::room`] says still applies when the caller acts on it.
    pub(crate) async fn pin(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.acknowledgement.lock().await
    }

    /// Whether the conservative startup hold is active.
    pub(crate) fn is_block_all(&self) -> bool {
        self.state.read().unwrap_or_else(|e| e.into_inner()).block_all
    }

    /// Remember that live or deferred work was skipped while the startup hold
    /// was active, so the embedder can schedule a catch-up after release.
    pub(crate) fn mark_blocked_work(&self) {
        self.blocked_work.store(true, Ordering::Release);
    }

    /// Take and clear whether work was skipped while the startup hold was
    /// active.
    pub fn take_blocked_work(&self) -> bool {
        self.blocked_work.swap(false, Ordering::AcqRel)
    }

    /// Whether new searchable content may be indexed for `room_id`.
    pub fn allows_room(&self, room_id: &RoomId) -> bool {
        self.room(room_id) == RoomSearchIndexing::Allowed
    }

    /// Classify `room_id` from one snapshot of the policy. A caller that acts
    /// on more than one answer must ask once and keep the result.
    pub(crate) fn room(&self, room_id: &RoomId) -> RoomSearchIndexing {
        let state = self.state.read().unwrap_or_else(|e| e.into_inner());
        if state.block_all {
            RoomSearchIndexing::Held
        } else if state.disabled_rooms.contains(room_id) {
            RoomSearchIndexing::Excluded
        } else {
            RoomSearchIndexing::Allowed
        }
    }

    /// Count one crawl page whose new content was rejected by this policy.
    pub fn record_rejected_crawl_page(&self) {
        self.rejected_crawl_pages.fetch_add(1, Ordering::Relaxed);
    }

    /// Count a live batch whose new content was skipped by this policy.
    pub(crate) fn record_skipped_live_batch(&self, events: u64) {
        self.skipped_live_batches.fetch_add(1, Ordering::Relaxed);
        self.skipped_live_events.fetch_add(events, Ordering::Relaxed);
    }

    /// Snapshot the content-free policy counters.
    pub fn diagnostics(&self) -> SearchIndexingPolicyDiagnostics {
        SearchIndexingPolicyDiagnostics {
            excluded_rooms: self
                .state
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .disabled_rooms
                .len() as u64,
            rejected_crawl_pages: self.rejected_crawl_pages.load(Ordering::Relaxed),
            skipped_live_batches: self.skipped_live_batches.load(Ordering::Relaxed),
            skipped_live_events: self.skipped_live_events.load(Ordering::Relaxed),
        }
    }
}

/// How long the search worker coalesces newly received room messages.
#[cfg(feature = "experimental-search")]
#[derive(Clone, Copy, Debug)]
pub struct LiveSearchBatching {
    /// Delay from the first waiting message for an ordinary room.
    pub normal: std::time::Duration,
    /// Delay from the first waiting message for a low-priority room.
    pub low_priority: std::time::Duration,
}

impl EventCache {
    /// Create a new [`EventCache`] for the given client.
    pub(crate) fn new(
        client: &Arc<ClientInner>,
        event_cache_store: EventCacheStoreLock,
        enable_automatic_back_pagination: bool,
        #[cfg(feature = "experimental-search")] live_search_batching: Option<LiveSearchBatching>,
    ) -> Self {
        let (generic_update_sender, _) = channel(128);
        #[cfg(feature = "experimental-search")]
        let (search_index_sender, search_index_receiver) = mpsc::unbounded_channel();
        let linked_chunk_update_sender = LinkedChunkUpdateSender::new(
            #[cfg(feature = "experimental-search")]
            search_index_sender,
        );
        #[cfg(feature = "experimental-search")]
        let linked_chunk_update_sender = linked_chunk_update_sender
            .with_search_indexing_policy(client.search_indexing_policy.clone());

        #[cfg(feature = "experimental-search")]
        let linked_chunk_update_sender =
            linked_chunk_update_sender.with_deferred_search(live_search_batching.is_some());

        let weak_client = WeakClient::from_inner(client);
        let client =
            weak_client.get().expect("Unreachable: `client` is still alive, it can be upgraded");

        let (auto_shrink_sender, auto_shrink_receiver) = mpsc::channel(32);

        let (thread_subscriber_sender, _thread_subscriber_receiver) = channel(128);

        #[cfg(feature = "e2e-encryption")]
        let redecryption_channels = redecryptor::RedecryptorChannels::new();

        let inner = Arc::new(EventCacheInner {
            client: weak_client,
            config: StdRwLock::new(EventCacheConfig::default()),
            state: StateLock::new(event_cache_store),
            by_room: Default::default(),
            auto_shrink_sender,
            #[cfg(feature = "experimental-search")]
            live_search_batching,
            generic_update_sender,
            linked_chunk_update_sender,
            #[cfg(feature = "e2e-encryption")]
            redecryption_channels,
            enable_automatic_back_pagination,
            back_pagination_queue: OnceLock::new(),
            thread_subscriber_sender,
            history_activity: Default::default(),
        });

        let drop_handles = Arc::new(EventCacheDropHandles::new(
            &inner,
            inner.config.read().unwrap(),
            auto_shrink_receiver,
            #[cfg(feature = "experimental-search")]
            search_index_receiver,
            client,
        ));

        Self { inner, drop_handles }
    }

    /// Get a read-only handle to the global configuration of the
    /// [`EventCache`].
    pub fn config(&self) -> RwLockReadGuard<'_, EventCacheConfig> {
        self.inner.config.read().unwrap()
    }

    /// Get a writable handle to the global configuration of the [`EventCache`].
    pub fn config_mut(&self) -> RwLockWriteGuard<'_, EventCacheConfig> {
        self.inner.config.write().unwrap()
    }

    /// Durations for the live search queue, if batching is configured.
    #[cfg(feature = "experimental-search")]
    pub fn live_search_batching(&self) -> Option<LiveSearchBatching> {
        self.inner.live_search_batching
    }

    /// Initialise `Redecryptor`, aka R2D2.
    ///
    /// The `EventCache` is built when the `Client` is built. When a `Client` is
    /// built, the `OlmMachine` does not exist. Thus, `Redecryptor` will fail to
    /// start because it needs an `OlmMachine`. That's why this method exists:
    /// once the `OlmMachine` is created, this method is called to build
    /// `Redecryptor`. This usually happens in [`Client::activate`].
    ///
    /// This method initialises `Redecryptor` only once. Calling it several
    /// times will have no effect.
    ///
    /// It returns an error if the `Client` has been dropped.
    #[cfg(feature = "e2e-encryption")]
    pub(crate) fn initialise_redecryptor(&self) -> Result<()> {
        if self.drop_handles.is_shut_down.load(Ordering::SeqCst) {
            tracing::debug!("The event cache has been shut down, not starting the redecryptor");
            return Ok(());
        }

        let client = self.inner.client()?;
        let receiver =
            self.inner.redecryption_channels.decryption_request_receiver.lock().take().expect(
                "We should have initialized the channel an subscribing should happen only once",
            );

        self.drop_handles.redecryptor.get_or_init(|| {
            redecryptor::Redecryptor::new(
                &client,
                Arc::downgrade(&self.inner),
                receiver,
                &self.inner.linked_chunk_update_sender,
                self.inner.redecryption_channels.late_decryption_counters.clone(),
            )
        });

        Ok(())
    }

    /// Stop all the background work of the event cache, for good.
    ///
    /// This is meant to be called once the session has ended, e.g. after a
    /// logout: the automatic back-paginations, the redecryption of UTDs, the
    /// search indexing and the other background tasks would otherwise keep
    /// running, and keep the [`Client`] alive, for a session that can't make
    /// any request anymore.
    ///
    /// The event cache can still be read, but nothing will update it in the
    /// background anymore.
    pub(crate) fn shut_down(&self) {
        info!("Shutting down the event cache");

        if let Some(back_pagination_queue) = self.inner.back_pagination_queue.get() {
            back_pagination_queue.shut_down();
        }

        self.drop_handles.abort_all();
    }

    /// Subscribes to updates that a thread subscription has been sent.
    ///
    /// For testing purposes only.
    #[cfg(feature = "testing")]
    pub fn subscribe_thread_subscriber_updates(&self) -> Receiver<()> {
        self.inner.thread_subscriber_sender.subscribe()
    }

    /// Handle [`RoomUpdates`], i.e. the entry point of the `EventCache` for
    /// receiving new updates.
    ///
    /// This method is `pub` because the `testing` feature is turned on.
    #[cfg(feature = "testing")]
    pub async fn handle_room_updates(&self, updates: RoomUpdates) -> Result<()> {
        with_read_origin(PersistedReadOrigin::Sync, self.inner.handle_room_updates(updates)).await
    }

    /// Handle [`RoomUpdates`], i.e. the entry point of the `EventCache` for
    /// receiving new updates.
    ///
    /// This method is `pub(crate)` because the `testing` feature is turned off.
    #[cfg(not(feature = "testing"))]
    pub(crate) async fn handle_room_updates(&self, updates: RoomUpdates) -> Result<()> {
        with_read_origin(PersistedReadOrigin::Sync, self.inner.handle_room_updates(updates)).await
    }

    /// Snapshot the privacy-safe late-decryption state of the redecryptor.
    ///
    /// The counters include room-key broadcasts observed, redecryption
    /// attempts and their outcomes (matched-event buckets, succeeded, still
    /// undecryptable, failed, store-update failures), stream lag and stream
    /// recreation. No identifiers or key material are included.
    #[cfg(feature = "e2e-encryption")]
    pub fn room_key_receive_diagnostics(&self) -> RoomKeyLateDecryptionDiagnostics {
        let counters = self
            .inner
            .redecryption_channels
            .late_decryption_counters
            .lock()
            .map(|guard| *guard)
            .unwrap_or_default();
        let redecryptor_alive = self
            .drop_handles
            .redecryptor
            .get()
            .is_some_and(|redecryptor| !redecryptor.is_finished());
        RoomKeyLateDecryptionDiagnostics { counters, subscribed: true, redecryptor_alive }
    }

    /// Return a room-specific view over the [`EventCache`].
    /// Content-free aggregate snapshot of the resident room-timeline linked
    /// chunks.
    ///
    /// Observation-only: never reloads from the store and never initializes
    /// lazily-created chunk links; see [`EventCacheMemoryDiagnostics`].
    pub async fn memory_diagnostics(&self) -> EventCacheMemoryDiagnostics {
        self.inner.state.in_memory_counters().await
    }

    /// Unload, from memory only, the room-timeline history of every room the
    /// embedder does not retain (see [`Self::set_room_history_retained`]) once
    /// it has no subscriber and no running pagination (Koushi #2614).
    ///
    /// The store keeps every chunk: the next write access to an unloaded room
    /// (sync, pagination, subscription, redecryption, …) first reloads its last
    /// persisted chunk, exactly as after an auto-shrink, and the work is
    /// followed by a new unload while the room is still not retained. Disabled
    /// by default, which keeps upstream behaviour. Returns the number of rooms
    /// unloaded by this call.
    ///
    /// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
    pub async fn set_unload_unretained_room_history(&self, enabled: bool) -> Result<u64> {
        self.inner.state.set_unload_unretained_history(enabled).await
    }

    /// Mark whether the embedder retains `room_id`'s resident history
    /// (Koushi #2614). Releasing a room unloads it now when eligible. A room
    /// without a cache yet is unaffected and starts unretained when created.
    /// Returns whether the room was unloaded by this call.
    ///
    /// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
    pub async fn set_room_history_retained(
        &self,
        room_id: &RoomId,
        retained: bool,
    ) -> Result<bool> {
        self.inner.state.set_room_history_retained(room_id, retained).await
    }

    /// What paginating did to the history of the recently active rooms (Koushi
    /// #2900). Counts only, taken from work that happens anyway; the rows are
    /// bounded and live as long as this process.
    ///
    /// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
    pub fn history_activity(&self) -> HistoryActivity {
        self.inner.history_activity.snapshot()
    }

    /// Pin `room_id`'s resident history for embedder work that must keep it
    /// between its own steps, such as a network history crawl whose
    /// back-pagination position lives in the resident linked chunk (Koushi
    /// #2614). Pins are counted; each must be released with
    /// [`Self::unpin_room_history`]. Returns `false` when the room has no
    /// cache yet (create it with [`Self::room`] first).
    ///
    /// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
    pub async fn pin_room_history(&self, room_id: &RoomId) -> Result<bool> {
        self.inner.state.change_room_history_pin(room_id, true).await
    }

    /// Release one pin taken by [`Self::pin_room_history`]; the last release
    /// unloads the room now when it is unretained and idle (Koushi #2614).
    ///
    /// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
    pub async fn unpin_room_history(&self, room_id: &RoomId) -> Result<bool> {
        self.inner.state.change_room_history_pin(room_id, false).await
    }

    /// Unload every eligible unretained room now (Koushi #2614), for tests
    /// that need a cold cache. Returns the number of rooms unloaded.
    ///
    /// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub async fn unload_unretained_room_histories(&self) -> Result<u64> {
        self.inner.state.unload_unretained_history(None).await
    }

    /// Return a room-specific view over the [`EventCache`].
    pub async fn room(
        &self,
        room_id: &RoomId,
    ) -> Result<(RoomEventCache, Arc<EventCacheDropHandles>)> {
        let drop_handles = self.drop_handles.clone();

        let caches_for_room = self.inner.all_caches_for_room(room_id).await?;

        Ok((caches_for_room.room().clone(), drop_handles))
    }

    /// Return a thread-specific view over the [`EventCache`].
    ///
    /// Note: it is impossible to know if `thread_id` represents a valid thread
    /// identifier. It means it's possible to create a [`ThreadEventCache`] for
    /// an event that is not a thread root.
    pub async fn thread(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
    ) -> Result<(ThreadEventCache, Arc<EventCacheDropHandles>)> {
        let drop_handles = self.drop_handles.clone();

        let caches_for_room = self.inner.all_caches_for_room(room_id).await?;

        Ok((caches_for_room.thread(thread_id.to_owned()).await?.deref().clone(), drop_handles))
    }

    /// Return a pinned-events-specific view over the [`EventCache`].
    pub async fn pinned_events(
        &self,
        room_id: &RoomId,
    ) -> Result<(PinnedEventsCache, Arc<EventCacheDropHandles>)> {
        let drop_handles = self.drop_handles.clone();

        let caches_for_room = self.inner.all_caches_for_room(room_id).await?;

        Ok((caches_for_room.pinned_events().await?.clone(), drop_handles))
    }

    /// Return an event-focused view over the [`EventCache`].
    pub async fn event_focused(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
        thread_mode: EventFocusThreadMode,
        number_of_initial_events: u16,
    ) -> Result<(EventFocusedCache, Arc<EventCacheDropHandles>)> {
        let drop_handles = self.drop_handles.clone();

        let caches_for_room = self.inner.all_caches_for_room(room_id).await?;

        Ok((
            caches_for_room
                .event_focused(event_id.to_owned(), thread_mode, number_of_initial_events)
                .await?
                .deref()
                .clone(),
            drop_handles,
        ))
    }

    /// Get the [`ThreadInfo`] of a thread, if any.
    pub async fn thread_info(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
    ) -> Result<Option<ThreadInfo>> {
        let Some(client) = self.inner.client.get() else {
            return Ok(None);
        };

        // We can go directly on the store. I don't think we need to go through
        // the `State`, as the data cannot be outdated/dirty: the store
        // is the source of truth.
        let store = match client.event_cache_store().lock().await? {
            MappedCrossProcessLockState::Clean(store)
            | MappedCrossProcessLockState::Dirty(store) => store,
        };

        Ok(store.load_thread_info(room_id, thread_id, false).await?)
    }

    /// Forget all caches related to a single room.
    ///
    /// This will notify any live observers that the room has been cleared.
    pub async fn forget_room(&self, room_id: &RoomId) -> Result<()> {
        self.inner.forget_room(room_id).await
    }

    /// Cleanly clear all the rooms' event caches.
    ///
    /// This will notify any live observers that the room has been cleared.
    pub async fn clear_all_rooms(&self) -> Result<()> {
        self.inner.clear_all_rooms().await
    }

    /// Subscribe to room _generic_ updates.
    ///
    /// If one wants to listen what has changed in a specific room for example,
    /// the [`RoomEventCache::subscribe`] is recommended. However, the
    /// [`Subscriber`] type triggers side-effects.
    ///
    /// If one wants to get a high-overview, generic, updates for rooms, and
    /// without side-effects, this method is recommended. Also, dropping the
    /// receiver of this channel will not trigger any side-effect.
    pub fn subscribe_to_room_generic_updates(&self) -> Receiver<RoomEventCacheGenericUpdate> {
        self.inner.generic_update_sender.subscribe()
    }

    /// Returns the shared [`BackPaginationQueue`], if enabled at construction
    /// with [`ClientBuilder::with_enable_automatic_back_pagination`].
    ///
    /// [`ClientBuilder::with_enable_automatic_back_pagination`]: crate::ClientBuilder::with_enable_automatic_back_pagination
    pub fn back_pagination_queue(&self) -> Option<BackPaginationQueue> {
        self.inner.back_pagination_queue.get().cloned()
    }
}

/// Global configuration for the [`EventCache`], applied to every single room.
#[derive(Clone, Copy, Debug)]
pub struct EventCacheConfig {
    /// Maximum number of concurrent /event requests when loading pinned events.
    pub max_pinned_events_concurrent_requests: usize,

    /// Maximum number of pinned events to load, for any room.
    pub max_pinned_events_to_load: usize,

    /// The maximum number of back-paginations the background queue runs at
    /// once, across all rooms and use cases. Bounds server load.
    ///
    /// Defaults to
    /// [`EventCacheConfig::DEFAULT_MAX_CONCURRENT_BACK_PAGINATIONS`].
    pub max_concurrent_back_paginations: NonZeroUsize,
}

impl EventCacheConfig {
    /// The default maximum number of pinned events to load.
    pub const DEFAULT_MAX_EVENTS_TO_LOAD: usize = 128;

    /// The default maximum number of concurrent requests to perform when
    /// loading the pinned events.
    pub const DEFAULT_MAX_CONCURRENT_REQUESTS: usize = 8;

    /// The default maximum number of concurrent background back-paginations
    /// (see also [`EventCacheConfig::max_concurrent_back_paginations`]).
    pub const DEFAULT_MAX_CONCURRENT_BACK_PAGINATIONS: NonZeroUsize = NonZeroUsize::new(3).unwrap();
}

impl Default for EventCacheConfig {
    fn default() -> Self {
        Self {
            max_pinned_events_concurrent_requests: Self::DEFAULT_MAX_CONCURRENT_REQUESTS,
            max_pinned_events_to_load: Self::DEFAULT_MAX_EVENTS_TO_LOAD,
            max_concurrent_back_paginations: Self::DEFAULT_MAX_CONCURRENT_BACK_PAGINATIONS,
        }
    }
}

type CachesByRoom = HashMap<OwnedRoomId, Caches>;

struct EventCacheInner {
    /// A weak reference to the inner client, useful when trying to get a handle
    /// on the owning client.
    client: WeakClient,

    /// Global configuration for the event cache.
    config: StdRwLock<EventCacheConfig>,
    #[cfg(feature = "experimental-search")]
    live_search_batching: Option<LiveSearchBatching>,

    /// Lock around the state of the Event Cache, containing all the cache
    /// states.
    state: StateLock,

    /// See [`EventCache::history_activity`].
    history_activity: history_activity::HistoryActivityLedger,

    /// Lazily-filled cache of live [`RoomEventCache`], once per room.
    //
    // It's behind an `Arc` to get owned locks.
    by_room: Arc<RwLock<CachesByRoom>>,

    /// A sender for notifications that a room _may_ need to be auto-shrunk.
    ///
    /// Needs to live here, so it may be passed to each [`RoomEventCache`]
    /// instance.
    ///
    /// See doc comment of [`tasks::auto_shrink_linked_chunk_task`].
    auto_shrink_sender: mpsc::Sender<AutoShrinkMessage>,

    /// A sender for room generic update.
    ///
    /// See doc comment of [`RoomEventCacheGenericUpdate`] and
    /// [`EventCache::subscribe_to_room_generic_updates`].
    generic_update_sender: Sender<RoomEventCacheGenericUpdate>,

    /// A sender for a persisted linked chunk update.
    ///
    /// This is used to notify that some linked chunk has persisted some updates
    /// to a store, during sync or a back-pagination of _any_ linked chunk. This
    /// can be used by observers to look for new events.
    ///
    /// See doc comment of [`RoomEventCacheLinkedChunkUpdate`].
    linked_chunk_update_sender: LinkedChunkUpdateSender,

    /// A test helper receiver that will be emitted every time the thread
    /// subscriber task subscribed to a new thread.
    ///
    /// This is helpful for tests to coordinate that a new thread subscription
    /// has been sent or not.
    thread_subscriber_sender: Sender<()>,

    #[cfg(feature = "e2e-encryption")]
    redecryption_channels: redecryptor::RedecryptorChannels,

    /// Whether to spawn the [`BackPaginationQueue`] at subscription time; set
    /// once, at construction, via
    /// [`ClientBuilder::with_enable_automatic_back_pagination`].
    ///
    /// [`ClientBuilder::with_enable_automatic_back_pagination`]: crate::ClientBuilder::with_enable_automatic_back_pagination
    enable_automatic_back_pagination: bool,

    /// State for the automatic pagination mechanism.
    ///
    /// Deferred initialization: spawned at subscription time, if
    /// `enable_automatic_back_pagination` is set.
    back_pagination_queue: OnceLock<BackPaginationQueue>,
}

impl EventCacheInner {
    fn client(&self) -> Result<Client> {
        self.client.get().ok_or(EventCacheError::ClientDropped)
    }

    /// Clear a single room's data.
    async fn forget_room(&self, room_id: &RoomId) -> Result<()> {
        // The constraints are very similar to what we do in `clear_all_rooms`.
        // See this information to understand them.

        let mut caches_for_all_rooms = self.by_room.write().await;

        // Clear the room's stored events and remove its underlying state
        self.state.clear_and_remove(&caches_for_all_rooms, room_id).await?;

        // Finally, we forget the corresponding caches.
        caches_for_all_rooms.remove(room_id);

        Ok(())
    }

    /// Clears all the rooms' data.
    async fn clear_all_rooms(&self) -> Result<()> {
        // Okay, here's where things get delicate.
        //
        // On the one hand, `by_room` may include storage for _some_ caches that
        // we know about, but not _all_ of them. Any cache that hasn't been
        // loaded in the client, or touched by a sync, will remain unloaded in
        // memory, so it will be missing from `self.by_room`. As a result, we
        // need to make sure that we're hitting the storage backend to _really_
        // clear all the caches, including those that haven't been loaded yet.
        //
        // On the other hand, one must NOT clear the `by_room` map, because if
        // someone subscribed to a cache update, they would never get any new
        // update for that cache, since re-creating the cache would create a
        // new, unrelated sender.
        //
        // So we need to _keep_ the caches in `by_room` alive, while clearing
        // them in the store backend.
        //
        // As a result, for a short while, the in-memory linked chunks will be
        // desynchronised from the storage. We need to be careful then. During
        // that short while, we don't want _anyone_ to touch the linked chunks
        // (be it in memory or in the storage).
        //
        // And since that requirement applies to _any_ cache in `by_room` at the
        // same time, we'll have to take the lock for _all_ the live caches and
        // for the states, so as to properly clear the underlying storage.

        // We acquire an exclusive access to `by_room`.
        let caches_for_all_rooms = self.by_room.write().await;

        // Then, we can clear and reload the states for all the rooms.
        self.state.clear_and_reload(&caches_for_all_rooms, None).await?;

        Ok(())
    }

    /// Handles a single set of room updates at once.
    #[instrument(skip(self, updates))]
    async fn handle_room_updates(&self, updates: RoomUpdates) -> Result<()> {
        // NOTE: We tried to make this concurrent at some point, but it turned
        // out to be a performance regression, even for large sync updates.
        // Lacking time to investigate, this code remains sequential for now.
        // See also https://github.com/matrix-org/matrix-rust-sdk/pull/5426.

        // Left rooms.
        for (room_id, left_room_update) in updates.left {
            trace!(?room_id, "Handling a `LeftRoomUpdate`");

            let Some(caches) = self.all_caches_for_synced_room(&room_id).await? else {
                continue;
            };
            caches.handle_left_room_update(left_room_update).await?;
            drop(caches);
            // #2614: sync work for an unretained room is transient. A failed
            // unload must not drop the rest of the sync response.
            if let Err(err) = self.state.unload_unretained_history(Some(&room_id)).await {
                warn!(%room_id, ?err, "Failed to unload unretained room history");
            }
        }

        // Joined rooms.
        for (room_id, joined_room_update) in updates.joined {
            trace!(?room_id, "Handling a `JoinedRoomUpdate`");

            let Some(caches) = self.all_caches_for_synced_room(&room_id).await? else {
                continue;
            };
            caches.handle_joined_room_update(joined_room_update).await?;
            drop(caches);
            // #2614: sync work for an unretained room is transient, also when
            // the room never had a subscriber whose drop would shrink it. A
            // failed unload must not drop the rest of the sync response.
            if let Err(err) = self.state.unload_unretained_history(Some(&room_id)).await {
                warn!(%room_id, ?err, "Failed to unload unretained room history");
            }
        }

        // Invited rooms.
        //
        // We don't handle `updates.invite` because they contain stripped-state
        // events, which is not handled by the Event Cache for the moment.

        Ok(())
    }

    /// Same as [`Self::all_caches_for_room`], for a room named by a sync
    /// response: returns `None` if the client doesn't know the room.
    ///
    /// The receipts and typing extensions of sliding sync are independent of
    /// the rooms of the response, so a server can name a room there that the
    /// client has never been told about. Failing for it would fail the whole
    /// response: the other rooms' updates would be skipped, the sync position
    /// would not move, and the server would send the same response again.
    ///
    /// Any other error, including a missing cache for a room the client does
    /// know, is still returned.
    async fn all_caches_for_synced_room(
        &self,
        room_id: &RoomId,
    ) -> Result<Option<OwnedRwLockReadGuard<CachesByRoom, Caches>>> {
        match self.all_caches_for_room(room_id).await {
            Ok(caches) => Ok(Some(caches)),
            Err(EventCacheError::RoomNotFound { .. })
                if self.client.get().is_some_and(|client| client.get_room(room_id).is_none()) =>
            {
                // No identifier here: this ends up in diagnostics.
                warn!("Ignoring a sync update for an unknown room");
                Ok(None)
            }
            Err(err) => Err(err),
        }
    }

    /// Return all the event caches associated to a specific room.
    async fn all_caches_for_room(
        &self,
        room_id: &RoomId,
    ) -> Result<OwnedRwLockReadGuard<CachesByRoom, Caches>> {
        // Fast path: the entry exists; let's acquire a read lock, it's cheaper
        // than a write lock.
        match OwnedRwLockReadGuard::try_map(self.by_room.clone().read_owned().await, |by_room| {
            by_room.get(room_id)
        }) {
            Ok(caches) => Ok(caches),

            Err(by_room_guard) => {
                // Slow-path: the entry doesn't exist; let's acquire a write
                // lock.
                drop(by_room_guard);
                let by_room_guard = self.by_room.clone().write_owned().await;

                // In the meanwhile, some other caller might have obtained write
                // access and done the same, so check for existence again.
                let mut by_room_guard =
                    match OwnedRwLockWriteGuard::try_downgrade_map(by_room_guard, |by_room| {
                        by_room.get(room_id)
                    }) {
                        Ok(caches) => return Ok(caches),
                        Err(by_room_guard) => by_room_guard,
                    };

                let caches = Caches::new(
                    &self.client,
                    room_id,
                    self.generic_update_sender.clone(),
                    self.linked_chunk_update_sender.clone(),
                    self.auto_shrink_sender.clone(),
                    &self.state,
                    self.back_pagination_queue.get().cloned(),
                )
                .await?;

                by_room_guard.insert(room_id.to_owned(), caches);

                Ok(OwnedRwLockWriteGuard::try_downgrade_map(by_room_guard, |by_room| {
                    by_room.get(room_id)
                })
                .expect("`Caches` has just been inserted"))
            }
        }
    }
}

/// Indicate where events are coming from.
#[derive(Debug, Clone)]
pub enum EventsOrigin {
    /// Events are coming from a sync.
    Sync,

    /// Events are coming from pagination.
    Pagination,

    /// The cause of the change is purely internal to the cache.
    Cache,

    /// The oldest events have been unloaded from memory, and nothing else
    /// happened to them: they are still in the store, and still part of the
    /// room. See [`RoomEventCache::trim_history`].
    ///
    /// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
    Evicted,

    /// Events were published by one actor-owned targeted gap repair.
    GapRepair {
        /// Generation of the application timeline actor that owns the repair.
        actor_generation: u64,
        /// Actor-local generation of the targeted repair operation.
        repair_generation: u64,
        /// One-based publication index within the repair operation.
        projection_batch: u32,
    },
}

#[cfg(test)]
mod tests {
    use std::{ops::Not, sync::Arc, time::Duration};

    use assert_matches::assert_matches;
    use futures_util::FutureExt as _;
    use matrix_sdk_base::{
        RoomState,
        cross_process_lock::CrossProcessLockConfig,
        event_cache::store::{EventCacheStore, MemoryStore},
        linked_chunk::{ChunkIdentifier, LinkedChunkId, Position, Update},
        store::StoreConfig,
        sync::{JoinedRoomUpdate, LeftRoomUpdate, RoomUpdates, Timeline},
    };
    use matrix_sdk_test::{
        JoinedRoomBuilder, SyncResponseBuilder, async_test, event_factory::EventFactory,
    };
    use ruma::{event_id, room_id, user_id};
    use tokio::time::sleep;

    use super::{EventCacheError, RoomEventCacheGenericUpdate};
    use crate::test_utils::{
        assert_event_matches_msg, client::MockClientBuilder, logged_in_client,
    };

    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_logout_shuts_down_the_event_cache() {
        use std::ops::ControlFlow;

        use matrix_sdk_common::timeout::timeout;

        use super::back_pagination_queue::{
            BackPaginationQueueError, BackPaginationRequest, Priority,
        };
        use crate::test_utils::mocks::MatrixMockServer;

        let server = MatrixMockServer::new().await;
        let client = server
            .client_builder()
            .on_builder(|builder| builder.with_enable_automatic_back_pagination(true))
            .build()
            .await;

        server.mock_logout().ok().mock_once().mount().await;

        let event_cache = client.event_cache().unwrap();
        let back_pagination_queue = event_cache
            .back_pagination_queue()
            .expect("the back-pagination queue should be enabled");
        let drop_handles = event_cache.drop_handles.clone();

        assert!(drop_handles.ignore_user_list_update_task.is_finished().not());

        client.logout().await.unwrap();

        // All the background tasks are aborted…
        timeout(
            async {
                while !(drop_handles.ignore_user_list_update_task.is_finished()
                    && drop_handles.auto_shrink_linked_chunk_task.is_finished()
                    && drop_handles.thread_subscriber_task.is_finished())
                {
                    sleep(Duration::from_millis(10)).await;
                }
            },
            Duration::from_secs(5),
        )
        .await
        .expect("the event cache tasks should be aborted after a logout");

        #[cfg(feature = "experimental-search")]
        assert!(drop_handles.search_indexing_task.is_finished());

        // … and the back-pagination queue doesn't accept new requests anymore.
        timeout(
            async {
                loop {
                    let request = BackPaginationRequest {
                        room_id: room_id!("!galette:saucisse.bzh").to_owned(),
                        priority: Priority::Normal,
                        stop: Box::new(|_| ControlFlow::Continue(())),
                        batch_size: 10,
                        max_batches: None,
                    };

                    if let Err(BackPaginationQueueError::ShutDown) =
                        back_pagination_queue.enqueue(request)
                    {
                        break;
                    }

                    sleep(Duration::from_millis(10)).await;
                }
            },
            Duration::from_secs(5),
        )
        .await
        .expect("the back-pagination queue should be shut down after a logout");
    }

    #[async_test]
    async fn test_get_event_by_id() {
        let client = logged_in_client(None).await;
        let room_id1 = room_id!("!galette:saucisse.bzh");
        let room_id2 = room_id!("!crepe:saucisse.bzh");

        client.base_client().get_or_create_room(room_id1, RoomState::Joined);
        client.base_client().get_or_create_room(room_id2, RoomState::Joined);

        let event_cache = client.event_cache().unwrap();

        // Insert two rooms with a few events.
        let f = EventFactory::new().room(room_id1).sender(user_id!("@ben:saucisse.bzh"));

        let eid1 = event_id!("$1");
        let eid2 = event_id!("$2");
        let eid3 = event_id!("$3");

        let joined_room_update1 = JoinedRoomUpdate {
            timeline: Timeline {
                events: vec![
                    f.text_msg("hey").event_id(eid1).into(),
                    f.text_msg("you").event_id(eid2).into(),
                ],
                ..Default::default()
            },
            ..Default::default()
        };

        let joined_room_update2 = JoinedRoomUpdate {
            timeline: Timeline {
                events: vec![f.text_msg("bjr").event_id(eid3).into()],
                ..Default::default()
            },
            ..Default::default()
        };

        let mut updates = RoomUpdates::default();
        updates.joined.insert(room_id1.to_owned(), joined_room_update1);
        updates.joined.insert(room_id2.to_owned(), joined_room_update2);

        // Have the event cache handle them.
        event_cache.inner.handle_room_updates(updates).await.unwrap();

        // We can find the events in a single room.
        let (room_event_cache, _drop_handles) = event_cache.room(room_id1).await.unwrap();

        let found1 = room_event_cache.find_event(eid1).await.unwrap().unwrap();
        assert_event_matches_msg(&found1, "hey");

        let found2 = room_event_cache.find_event(eid2).await.unwrap().unwrap();
        assert_event_matches_msg(&found2, "you");

        // Retrieving the event with id3 from the room which doesn't contain it
        // will fail…
        assert!(room_event_cache.find_event(eid3).await.unwrap().is_none());
    }

    /// Koushi #2894: an update for a room the client doesn't know must not
    /// prevent the other rooms from receiving theirs.
    #[async_test]
    async fn test_room_updates_skip_unknown_rooms_only() {
        let client = logged_in_client(None).await;
        // Sorted before the known rooms, so it is handled first.
        let unknown = room_id!("!a-unknown:saucisse.bzh");
        let joined = room_id!("!b-joined:saucisse.bzh");
        let left = room_id!("!c-left:saucisse.bzh");

        client.base_client().get_or_create_room(joined, RoomState::Joined);
        client.base_client().get_or_create_room(left, RoomState::Left);

        let event_cache = client.event_cache().unwrap();
        let f = EventFactory::new().sender(user_id!("@ben:saucisse.bzh"));
        let timeline = |room_id, event_id| Timeline {
            events: vec![f.text_msg("hey").room(room_id).event_id(event_id).into()],
            ..Default::default()
        };

        let mut updates = RoomUpdates::default();
        updates.joined.insert(unknown.to_owned(), JoinedRoomUpdate::default());
        updates.joined.insert(
            joined.to_owned(),
            JoinedRoomUpdate { timeline: timeline(joined, event_id!("$1")), ..Default::default() },
        );
        updates.left.insert(unknown.to_owned(), LeftRoomUpdate::default());
        updates.left.insert(
            left.to_owned(),
            LeftRoomUpdate { timeline: timeline(left, event_id!("$2")), ..Default::default() },
        );

        event_cache.inner.handle_room_updates(updates).await.unwrap();

        for (room_id, event_id) in [(joined, event_id!("$1")), (left, event_id!("$2"))] {
            let (room_event_cache, _drop_handles) = event_cache.room(room_id).await.unwrap();
            assert!(room_event_cache.find_event(event_id).await.unwrap().is_some());
        }

        // Skipping the update doesn't create anything for the unknown room.
        assert!(client.get_room(unknown).is_none());
        assert_matches!(event_cache.room(unknown).await, Err(EventCacheError::RoomNotFound { .. }));
    }

    #[async_test]
    async fn test_generic_update_when_loading_rooms() {
        // Create 2 rooms. One of them has data in the event cache storage.
        let user = user_id!("@mnt_io:matrix.org");

        let room_id_0 = room_id!("!raclette:patate.ch");
        let room_id_1 = room_id!("!fondue:patate.ch");

        let event_factory = EventFactory::new().room(room_id_0).sender(user);

        let event_cache_store = MemoryStore::new();
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id_0),
                vec![
                    // Non-empty items chunk.
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(0), 0),
                        items: vec![
                            event_factory
                                .text_msg("hello")
                                .sender(user)
                                .event_id(event_id!("$ev0"))
                                .into_event(),
                        ],
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder(move |builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::MultiProcess {
                        holder_name: "foo".to_owned(),
                    })
                    .event_cache_store(event_cache_store),
                )
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        client.base_client().get_or_create_room(room_id_0, RoomState::Joined);
        client.base_client().get_or_create_room(room_id_1, RoomState::Joined);

        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();

        // Room 0 has initial data, so it must trigger a generic update.
        {
            let _room_event_cache = event_cache.room(room_id_0).await.unwrap();

            assert_matches!(
                generic_stream.recv().await,
                Ok(RoomEventCacheGenericUpdate { room_id }) => {
                    assert_eq!(room_id, room_id_0);
                }
            );
        }

        // Room 1 has NO initial data, so nothing should happen.
        {
            let _room_event_cache = event_cache.room(room_id_1).await.unwrap();

            assert!(generic_stream.recv().now_or_never().is_none());
        }
    }

    #[async_test]
    async fn test_generic_update_when_paginating_room() {
        // Create 1 room, with 4 chunks in the event cache storage.
        let user = user_id!("@mnt_io:matrix.org");
        let room_id = room_id!("!raclette:patate.ch");

        let event_factory = EventFactory::new().room(room_id).sender(user);

        let event_cache_store = MemoryStore::new();
        event_cache_store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id),
                vec![
                    // Empty chunk.
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(0),
                        next: None,
                    },
                    // Empty chunk.
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(0)),
                        new: ChunkIdentifier::new(1),
                        next: None,
                    },
                    // Non-empty items chunk.
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(1)),
                        new: ChunkIdentifier::new(2),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(2), 0),
                        items: vec![
                            event_factory
                                .text_msg("hello")
                                .sender(user)
                                .event_id(event_id!("$ev0"))
                                .into_event(),
                        ],
                    },
                    // Non-empty items chunk.
                    Update::NewItemsChunk {
                        previous: Some(ChunkIdentifier::new(2)),
                        new: ChunkIdentifier::new(3),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(ChunkIdentifier::new(3), 0),
                        items: vec![
                            event_factory
                                .text_msg("world")
                                .sender(user)
                                .event_id(event_id!("$ev1"))
                                .into_event(),
                        ],
                    },
                ],
            )
            .await
            .unwrap();

        let client = MockClientBuilder::new(None)
            .on_builder(move |builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::MultiProcess {
                        holder_name: "foo".to_owned(),
                    })
                    .event_cache_store(event_cache_store),
                )
            })
            .build()
            .await;

        let event_cache = client.event_cache().unwrap();

        client.base_client().get_or_create_room(room_id, RoomState::Joined);

        let mut generic_stream = event_cache.subscribe_to_room_generic_updates();

        // Room is initialised, it gets one event in the timeline.
        let (room_event_cache, _) = event_cache.room(room_id).await.unwrap();

        assert_matches!(
            generic_stream.recv().await,
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) => {
                assert_eq!(room_id, expected_room_id);
            }
        );

        let pagination = room_event_cache.pagination();

        // Paginate, it gets one new event in the timeline.
        let pagination_outcome = pagination.run_backwards_once(1).await.unwrap();

        assert_eq!(pagination_outcome.events.len(), 1);
        assert!(pagination_outcome.reached_start.not());
        assert_matches!(
            generic_stream.recv().await,
            Ok(RoomEventCacheGenericUpdate { room_id: expected_room_id }) => {
                assert_eq!(room_id, expected_room_id);
            }
        );

        // Paginate, it gets zero new event in the timeline.
        let pagination_outcome = pagination.run_backwards_once(1).await.unwrap();

        assert!(pagination_outcome.events.is_empty());
        assert!(pagination_outcome.reached_start.not());
        assert!(generic_stream.recv().now_or_never().is_none());

        // Paginate once more. Just checking our scenario is correct.
        let pagination_outcome = pagination.run_backwards_once(1).await.unwrap();

        assert!(pagination_outcome.reached_start);
        assert!(generic_stream.recv().now_or_never().is_none());
    }

    #[async_test]
    async fn test_for_room_when_room_is_not_found() {
        let client = logged_in_client(None).await;
        let room_id = room_id!("!raclette:patate.ch");

        let event_cache = client.event_cache().unwrap();

        // Room doesn't exist. It returns an error.
        assert_matches!(
            event_cache.room(room_id).await,
            Err(EventCacheError::RoomNotFound { room_id: not_found_room_id }) => {
                assert_eq!(room_id, not_found_room_id);
            }
        );

        // Now create the room.
        client.base_client().get_or_create_room(room_id, RoomState::Joined);

        // Room exists. Everything fine.
        assert!(event_cache.room(room_id).await.is_ok());
    }

    /// Test that the event cache does not create reference cycles or tasks that
    /// retain its reference indefinitely, preventing it from being deallocated.
    #[cfg(not(target_family = "wasm"))]
    #[async_test]
    async fn test_no_refcycle_event_cache_tasks() {
        let client = MockClientBuilder::new(None).build().await;

        // Wait for the init tasks to die.
        sleep(Duration::from_secs(1)).await;

        let event_cache_weak = Arc::downgrade(&client.event_cache().unwrap().inner);
        assert_eq!(event_cache_weak.strong_count(), 2);

        {
            let room_id = room_id!("!room:example.org");

            // Have the client know the room.
            let response = SyncResponseBuilder::default()
                .add_joined_room(JoinedRoomBuilder::new(room_id))
                .build_sync_response();
            client.inner.base_client.receive_sync_response(response).await.unwrap();

            let (_room_event_cache, _drop_handles) =
                client.event_cache().unwrap().room(room_id).await.unwrap();
        }

        drop(client);

        // Give a bit of time for background tasks to die.
        sleep(Duration::from_secs(1)).await;

        // No strong counts should exist now that the Client has been dropped.
        assert_eq!(
            event_cache_weak.strong_count(),
            0,
            "Too many strong references to the event cache {}",
            event_cache_weak.strong_count()
        );
    }

    #[async_test]
    async fn test_event_cache_memory_diagnostics_counts_rooms_events_and_subscribers() {
        let client = logged_in_client(None).await;
        let room_id1 = room_id!("!galette:saucisse.bzh");
        let room_id2 = room_id!("!crepe:saucisse.bzh");

        client.base_client().get_or_create_room(room_id1, RoomState::Joined);
        client.base_client().get_or_create_room(room_id2, RoomState::Joined);

        let event_cache = client.event_cache().unwrap();

        let f = EventFactory::new().room(room_id1).sender(user_id!("@ben:saucisse.bzh"));

        let eid1 = event_id!("$1");
        let eid2 = event_id!("$2");
        let eid3 = event_id!("$3");

        let joined_room_update1 = JoinedRoomUpdate {
            timeline: Timeline {
                events: vec![
                    f.text_msg("hey").event_id(eid1).into(),
                    f.text_msg("you").event_id(eid2).into(),
                ],
                ..Default::default()
            },
            ..Default::default()
        };

        let joined_room_update2 = JoinedRoomUpdate {
            timeline: Timeline {
                events: vec![f.text_msg("bjr").event_id(eid3).into()],
                ..Default::default()
            },
            ..Default::default()
        };

        let mut updates = RoomUpdates::default();
        updates.joined.insert(room_id1.to_owned(), joined_room_update1);
        updates.joined.insert(room_id2.to_owned(), joined_room_update2);

        // Have the event cache handle them.
        event_cache.inner.handle_room_updates(updates).await.unwrap();

        let diagnostics = event_cache.memory_diagnostics().await;
        assert_eq!(diagnostics.rooms, 2);
        assert_eq!(diagnostics.events, 3);
        assert!(diagnostics.chunks >= 2, "each room owns at least one resident chunk");
        assert_eq!(diagnostics.zero_subscriber_rooms, 2);
        assert_eq!(diagnostics.zero_subscriber_rooms_with_events, 2);

        // Subscribing one room removes it from the zero-subscriber classes.
        let room = client.get_room(room_id1).unwrap();
        let (room_event_cache, _drop_handles) = event_cache.room(room.room_id()).await.unwrap();
        let _subscriber = room_event_cache.subscribe().await.unwrap();

        let diagnostics = event_cache.memory_diagnostics().await;
        assert_eq!(diagnostics.zero_subscriber_rooms, 1);
        assert_eq!(diagnostics.zero_subscriber_rooms_with_events, 1);

        // Sampling must not shrink or reload anything: the counts stay stable.
        let diagnostics = event_cache.memory_diagnostics().await;
        assert_eq!(diagnostics.rooms, 2);
        assert_eq!(diagnostics.events, 3);
    }

    /// Dropping the future creating a room's caches must not leave the room
    /// state half-created, which would make every later attempt fail.
    #[async_test]
    async fn test_cancelled_caches_creation_can_be_retried() {
        let client = logged_in_client(None).await;
        let room_id_a = room_id!("!a:saucisse.bzh");
        let room_id_b = room_id!("!b:saucisse.bzh");

        client.base_client().get_or_create_room(room_id_a, RoomState::Joined);
        client.base_client().get_or_create_room(room_id_b, RoomState::Joined);

        let event_cache = client.event_cache().unwrap();

        let (room_a, _drop_handles) = event_cache.room(room_id_a).await.unwrap();

        // Hold the state write lock so that creating room B's caches waits on
        // it.
        let guard = room_a.state().write().await.unwrap();

        let mut create_b = Box::pin(event_cache.room(room_id_b));
        assert!(create_b.as_mut().now_or_never().is_none());

        // Queue another writer behind room B's creation.
        let mut other_writer = Box::pin(room_a.state().write());
        assert!(other_writer.as_mut().now_or_never().is_none());

        // Room B's creation gets the lock and inserts its state. If anything
        // still has to wait after that (behind the other writer), cancel it
        // there.
        drop(guard);
        let _ = create_b.as_mut().now_or_never();
        drop(create_b);
        drop(other_writer);

        // Creating room B's caches again works.
        event_cache.room(room_id_b).await.unwrap();
    }
}

#[cfg(all(test, feature = "experimental-search"))]
mod search_indexing_policy_tests {
    use std::sync::{
        Barrier,
        atomic::{AtomicBool, Ordering},
    };

    use futures_executor::block_on;
    use futures_util::FutureExt as _;
    use ruma::room_id;

    use super::{RoomSearchIndexing, SearchIndexingPolicy};

    #[test]
    fn a_policy_can_be_held_from_the_start() {
        let room = room_id!("!room:example.invalid");
        assert_eq!(SearchIndexingPolicy::new(true).room(room), RoomSearchIndexing::Held);
        assert_eq!(SearchIndexingPolicy::new(false).room(room), RoomSearchIndexing::Allowed);
    }

    /// What the worker read under the pin stays true until it drops the pin.
    #[test]
    fn a_pinned_policy_does_not_change() {
        let policy = SearchIndexingPolicy::default();
        let room = room_id!("!pinned:example.invalid");
        policy.set_disabled_rooms([room.to_owned()]).now_or_never().unwrap();

        let pin = policy.pin().now_or_never().unwrap();
        let mut hold = Box::pin(policy.set_block_all(true));
        assert!(hold.as_mut().now_or_never().is_none());
        assert_eq!(policy.room(room), RoomSearchIndexing::Excluded);
        drop(pin);
        hold.now_or_never().unwrap();
        assert_eq!(policy.room(room), RoomSearchIndexing::Held);

        let pin = policy.pin().now_or_never().unwrap();
        let mut release = Box::pin(policy.set_disabled_rooms([]));
        assert!(release.as_mut().now_or_never().is_none());
        assert_eq!(policy.room(room), RoomSearchIndexing::Held);
        drop(pin);
        release.now_or_never().unwrap();
        assert_eq!(policy.room(room), RoomSearchIndexing::Allowed);
    }

    #[test]
    fn a_hold_is_never_an_exclusion() {
        let policy = SearchIndexingPolicy::default();
        let excluded = room_id!("!excluded:example.invalid");
        let other = room_id!("!other:example.invalid");
        assert_eq!(policy.room(excluded), RoomSearchIndexing::Allowed);

        block_on(policy.set_disabled_rooms([excluded.to_owned()]));
        assert_eq!(policy.room(excluded), RoomSearchIndexing::Excluded);
        assert_eq!(policy.room(other), RoomSearchIndexing::Allowed);
        assert_eq!(policy.diagnostics().excluded_rooms, 1);

        block_on(policy.set_block_all(true));
        assert_eq!(policy.room(excluded), RoomSearchIndexing::Held);
        assert_eq!(policy.room(other), RoomSearchIndexing::Held);
        assert_eq!(policy.diagnostics().excluded_rooms, 0);

        block_on(policy.set_disabled_rooms([excluded.to_owned()]));
        assert_eq!(policy.room(excluded), RoomSearchIndexing::Excluded);
        assert_eq!(policy.room(other), RoomSearchIndexing::Allowed);
    }

    /// Both transitions between an exclusion and the hold, observed while they
    /// happen: once the hold is visible the room is held, and as long as the
    /// room is not yet released from the hold it is not excluded.
    #[test]
    fn a_policy_transition_never_shows_an_exclusion_under_a_hold() {
        const ROUNDS: usize = 5_000;
        let policy = SearchIndexingPolicy::default();
        let room = room_id!("!transition:example.invalid");
        let round = Barrier::new(2);
        let done = AtomicBool::new(false);
        std::thread::scope(|scope| {
            // Readers that keep the writer waiting for the lock widen the time
            // between two separate updates.
            for _ in 0..2 {
                scope.spawn(|| {
                    while !done.load(Ordering::Relaxed) {
                        let _ = policy.room(room);
                    }
                });
            }
            let writer = scope.spawn(|| {
                for _ in 0..ROUNDS {
                    block_on(policy.set_disabled_rooms([room.to_owned()]));
                    round.wait();
                    block_on(policy.set_block_all(true));
                    round.wait();
                    block_on(policy.set_disabled_rooms([room.to_owned()]));
                    round.wait();
                }
            });
            let mut torn = 0;
            for _ in 0..ROUNDS {
                round.wait();
                while !policy.is_block_all() {}
                torn += usize::from(policy.room(room) != RoomSearchIndexing::Held);
                round.wait();
                while policy.room(room) != RoomSearchIndexing::Excluded {}
                torn += usize::from(policy.is_block_all());
                round.wait();
            }
            writer.join().unwrap();
            done.store(true, Ordering::Relaxed);
            assert_eq!(torn, 0, "an exclusion was visible while the hold was active");
        });
    }
}
