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

//! This module handles the state of the [`EventCache`].

use std::{
    collections::HashMap,
    fmt,
    ops::{Deref, DerefMut},
    sync::Arc,
};

use itertools::Either;
use matrix_sdk_base::{
    event_cache::store::{EventCacheStoreLock, EventCacheStoreLockGuard, EventCacheStoreLockState},
    timer,
    tracing_timer::TracingTimer,
};
use ruma::{OwnedEventId, OwnedRoomId, RoomId};
use tokio::sync::{Mutex, RwLock, RwLockMappedWriteGuard, RwLockReadGuard, RwLockWriteGuard};
use tracing::{instrument, trace};

use super::{
    CachesByRoom, EventCacheError, EventsOrigin, Result,
    caches::{
        TimelineVectorDiffs,
        event_focused::{EventFocusedCacheKey, EventFocusedCacheState},
        pinned_events::PinnedEventsCacheState,
        room::{self, RoomEventCacheState},
        thread::{self, ThreadEventCacheState},
    },
};

pub(in super::super) mod selectors;

/// The type containing all the states, for real.
pub struct State {
    store: EventCacheStoreLock,
    by_room: HashMap<OwnedRoomId, StateForRoom>,
    /// Koushi #2614 resident-history policy and counters.
    history_policy: HistoryResidencyPolicy,
}

/// Koushi #2614: whether room-timeline history the embedder does not retain is
/// unloaded from memory, and lifetime counters of what that did.
///
/// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
#[derive(Debug, Default)]
struct HistoryResidencyPolicy {
    unload_unretained: bool,
    unloads: u64,
    rehydrations: u64,
}

#[derive(Default)]
pub(super) struct StateForRoom {
    room: Option<RoomEventCacheState>,
    threads: HashMap<OwnedEventId, ThreadEventCacheState>,
    pinned_events: Option<PinnedEventsCacheState>,
    event_focused: HashMap<EventFocusedCacheKey, EventFocusedCacheState>,
}

/// State for the entire Event Cache.
///
/// This aims at containing all the inner mutable states that ought to be
/// updated, behind a per-process lock and a cross-process lock.
///
/// This type can be cloned at low-cost. It will do a shallow clone.
#[derive(Clone)]
pub struct StateLock {
    inner: Arc<StateLockInner>,
}

struct StateLockInner {
    /// The per-process lock around the real state.
    locked_state: RwLock<State>,

    /// A lock taken to avoid multiple attempts to upgrade from a read lock to a
    /// write lock.
    ///
    /// Please see inline comment of [`Self::read`] to understand why it exists.
    state_lock_upgrade_mutex: Mutex<()>,

    /// Koushi #2614: mirror of `HistoryResidencyPolicy::unload_unretained`,
    /// read without the state and store locks so the policy costs nothing
    /// while it is disabled (upstream default).
    unload_unretained_hint: std::sync::atomic::AtomicBool,
}

impl StateLock {
    /// Construct a new [`EventCacheStateLock`].
    pub fn new(store: EventCacheStoreLock) -> Self {
        Self {
            inner: Arc::new(StateLockInner {
                locked_state: RwLock::new(State {
                    store,
                    by_room: HashMap::new(),
                    history_policy: HistoryResidencyPolicy::default(),
                }),
                state_lock_upgrade_mutex: Mutex::new(()),
                unload_unretained_hint: std::sync::atomic::AtomicBool::new(false),
            }),
        }
    }

    /// Lock this [`StateLock`] with per-thread shared access.
    ///
    /// This method locks the per-thread lock over the state, and then locks the
    /// cross-process lock over the store. It returns an RAII guard which will
    /// drop the read access to the state and to the store when dropped.
    ///
    /// If the cross-process lock over the store is dirty (see
    /// [`EventCacheStoreLockState`]), the state is reloaded.
    #[instrument(skip_all)]
    pub(super) async fn read<'state>(&'state self) -> Result<StateLockReadGuard<'state, State>> {
        trace!("Acquiring the lock");
        let tracing_timer = timer!("`read` lock");

        // Only one call at a time to `read` is allowed.
        //
        // Why? Because in case the cross-process lock over the store is dirty,
        // we need to upgrade the read lock over the state to a write lock.
        //
        // ## Upgradable read lock
        //
        // One may argue that this upgrades can be done with an
        // _upgradable read lock_ [^1] [^2]. We don't want to use this solution:
        // an upgradable read lock is basically a mutex because we are losing
        // the shared access property, i.e. having multiple read locks at the
        // same time. This is an important property to hold for performance
        // concerns.
        //
        // ## Downgradable write lock
        //
        // One may also argue we could first obtain a write lock over the state
        // from the beginning, thus removing the need to upgrade the read lock
        // to a write lock. The write lock is then downgraded to a read lock
        // once the dirty is cleaned up. It can potentially create a deadlock in
        // the following situation:
        //
        // - `read` is called once, it takes a write lock, then downgrades it to
        //   a read lock: the guard is kept alive somewhere,
        // - `read` is called again, and waits to obtain the write lock, which
        //   is impossible as long as the guard from the previous call is not
        //   dropped.
        //
        // ## “Atomic” read and write
        //
        // One may finally argue to first obtain a read lock over the state,
        // then drop it if the cross-process lock over the store is dirty, and
        // immediately obtain a write lock (which can later be downgraded to a
        // read lock). The problem is that this write lock is async: anything
        // can happen between the drop and the new lock acquisition, and it's
        // not possible to pause the runtime in the meantime.
        //
        // ## Semaphore with 1 permit, aka a mutex
        //
        // The chosen idea is to allow only one execution at a time of this
        // method: it becomes a critical section. That way we are free to
        // “upgrade” the read lock by dropping it and obtaining a new write
        // lock. All callers to this method are waiting, so nothing can happen
        // in the meantime.
        //
        // Note that it doesn't conflict with the `write` method because this
        // latter immediately obtains a write lock, which avoids any conflict
        // with this method.
        //
        // [^1]: https://docs.rs/lock_api/0.4.14/lock_api/struct.RwLock.html#method.upgradable_read
        // [^2]: https://docs.rs/async-lock/3.4.1/async_lock/struct.RwLock.html#method.upgradable_read
        let _state_lock_upgrade_guard = self.inner.state_lock_upgrade_mutex.lock().await;

        // Obtain a read lock.
        let state_guard = self.inner.locked_state.read().await;

        Ok(match state_guard.store.lock().await? {
            EventCacheStoreLockState::Clean(store_guard) => {
                trace!("Lock acquired (from clean)");

                StateLockReadGuard {
                    state: StateLockReadGuardKind::Owned(state_guard),
                    store: store_guard,
                    tracing_timer: Some(tracing_timer),
                }
            }
            EventCacheStoreLockState::Dirty(store_guard) => {
                // Drop the read lock, and take a write lock to modify the
                // state. This is safe because only one reader at a time (see
                // `Self::state_lock_upgrade_mutex`) is allowed.
                drop(state_guard);

                let mut guard = ReloadableStateLockWriteGuard {
                    state: self.inner.locked_state.write().await,
                    store: store_guard,
                    tracing_timer,
                };

                // Reload the state.
                guard.reload(ReloadPreprocessing::None, None).await?;

                // All good now, mark the cross-process lock as non-dirty.
                EventCacheStoreLockGuard::clear_dirty(&guard.store);

                trace!("Lock acquired (from dirty)");

                // Downgrade the write guard to a read guard, and map it into a
                // cache state.
                guard.downgrade()
            }
        })
    }

    /// Snapshot the resident room-timeline linked-chunk structure.
    ///
    /// In-memory only: unlike [`Self::read`] / [`Self::write`], this never
    /// acquires the cross-process store lock, so a dirty store cannot trigger a
    /// reload (reload unloads and re-hydrates history), and it never
    /// initializes the lazily-created sentinel chunk of a linked chunk. A
    /// diagnostic sample is therefore observation-only.
    pub(in super::super) async fn in_memory_counters(
        &self,
    ) -> crate::event_cache::EventCacheMemoryDiagnostics {
        let state = self.inner.locked_state.read().await;
        let mut counters = crate::event_cache::EventCacheMemoryDiagnostics {
            unload_unretained_history: state.history_policy.unload_unretained,
            history_unloads: state.history_policy.unloads,
            history_rehydrations: state.history_policy.rehydrations,
            ..Default::default()
        };
        for room_state in state.by_room.values() {
            if let Some(room) = &room_state.room {
                let room_counters = room.memory_counters();
                counters.rooms += 1;
                if room_counters.history_unloaded {
                    counters.unloaded_rooms += 1;
                }
                if room_counters.history_pinned {
                    counters.pinned_rooms += 1;
                }
                if room_counters.history_retained {
                    counters.retained_rooms += 1;
                } else if room_counters.history_pinned {
                    counters.pinned_events =
                        counters.pinned_events.saturating_add(room_counters.events);
                } else if room_counters.events > 0 {
                    counters.unretained_rooms_with_events += 1;
                    counters.unretained_events =
                        counters.unretained_events.saturating_add(room_counters.events);
                    if room_counters.subscribers == 0 {
                        counters.unretained_idle_rooms_with_events += 1;
                    }
                }
                counters.chunks = counters.chunks.saturating_add(room_counters.chunks);
                counters.events = counters.events.saturating_add(room_counters.events);
                counters.gap_chunks = counters.gap_chunks.saturating_add(room_counters.gap_chunks);
                counters.unread_work.add(&room_counters.unread_work);
                if room_counters.subscribers == 0 {
                    counters.zero_subscriber_rooms += 1;
                    if room_counters.events > 0 {
                        counters.zero_subscriber_rooms_with_events += 1;
                    }
                }
            }
        }
        counters
    }

    /// Lock this [`StateLock`] with exclusive per-thread write access.
    ///
    /// This method locks the per-thread lock over the state, and then locks the
    /// cross-process lock over the store. It returns an RAII guard which will
    /// drop the write access to the state and to the store when dropped.
    ///
    /// If the cross-process lock over the store is dirty (see
    /// [`EventCacheStoreLockState`]), the state is reloaded automatically.
    #[instrument(skip_all)]
    async fn write<'state>(&'state self) -> Result<ReloadableStateLockWriteGuard<'state>> {
        trace!("Acquiring lock");
        let tracing_timer = timer!("`write` lock");

        let state_guard = self.inner.locked_state.write().await;

        Ok(match state_guard.store.lock().await? {
            EventCacheStoreLockState::Clean(store_guard) => {
                trace!("Lock acquired (from clean)");

                ReloadableStateLockWriteGuard {
                    state: state_guard,
                    store: store_guard,
                    tracing_timer,
                }
            }
            EventCacheStoreLockState::Dirty(store_guard) => {
                let mut guard = ReloadableStateLockWriteGuard {
                    state: state_guard,
                    store: store_guard,
                    tracing_timer,
                };

                // Reload the state.
                guard.reload(ReloadPreprocessing::None, None).await?;

                // All good now, mark the cross-process lock as non-dirty.
                EventCacheStoreLockGuard::clear_dirty(&guard.store);

                trace!("Lock acquired (from dirty)");

                guard
            }
        })
    }

    /// Enable or disable unloading of room-timeline history the embedder does
    /// not retain (#2614). Enabling it unloads every eligible room now;
    /// disabling it leaves unloaded rooms to rehydrate on their next write
    /// access. Returns the number of rooms unloaded by this call.
    ///
    /// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
    pub(super) async fn set_unload_unretained_history(&self, enabled: bool) -> Result<u64> {
        let mut guard = self.write().await?;
        guard.state.history_policy.unload_unretained = enabled;
        self.inner.unload_unretained_hint.store(enabled, std::sync::atomic::Ordering::Release);
        if enabled { guard.unload_eligible_rooms(None).await } else { Ok(0) }
    }

    /// Mark a room's resident history as retained (or not) by the embedder
    /// (#2614). Releasing a room unloads it now when it is eligible. Returns
    /// whether the room was unloaded by this call.
    ///
    /// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
    pub(super) async fn set_room_history_retained(
        &self,
        room_id: &RoomId,
        retained: bool,
    ) -> Result<bool> {
        let mut guard = self.write().await?;
        let Some(room) = guard.state.by_room.get_mut(room_id).and_then(|state| state.room.as_mut())
        else {
            return Ok(false);
        };
        room.set_history_retained(retained);
        if retained {
            return Ok(false);
        }
        Ok(guard.unload_eligible_rooms(Some(room_id)).await? > 0)
    }

    /// Add or remove one embedder pin on a room's resident history (#2614).
    /// Removing the last pin unloads the room now when it is eligible.
    /// Returns `false` when the room has no cache (nothing to pin).
    ///
    /// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
    pub(super) async fn change_room_history_pin(
        &self,
        room_id: &RoomId,
        pin: bool,
    ) -> Result<bool> {
        let mut guard = self.write().await?;
        let Some(room) = guard.state.by_room.get_mut(room_id).and_then(|state| state.room.as_mut())
        else {
            return Ok(false);
        };
        room.change_history_pin(pin);
        if !pin {
            guard.unload_eligible_rooms(Some(room_id)).await?;
        }
        Ok(true)
    }

    /// Unload one room (or every room) whose history is not retained, has no
    /// subscriber and no running pagination, when the policy is enabled
    /// (#2614). Returns the number of rooms unloaded.
    ///
    /// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
    pub(super) async fn unload_unretained_history(&self, room_id: Option<&RoomId>) -> Result<u64> {
        // Disabled (the upstream default): take neither the state nor the
        // store lock.
        if !self.inner.unload_unretained_hint.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(0);
        }
        let mut guard = self.write().await?;
        guard.unload_eligible_rooms(room_id).await
    }

    /// Clear and reload all states —in-memory and in-store— for all rooms if
    /// `room` is `None`, otherwise for a single room.
    ///
    /// The `caches_for_all_rooms_exclusive_lock_guard` argument ensures an
    /// exclusive lock over all the caches has been acquired. This is required
    /// to ensure safety for this method.
    #[instrument(skip_all)]
    pub(super) async fn clear_and_reload(
        &self,
        _caches_for_all_rooms_exclusive_lock_guard: &RwLockWriteGuard<'_, CachesByRoom>,
        room_id: Option<&RoomId>,
    ) -> Result<()> {
        let tracing_timer = timer!("`clear_and_reload` lock");

        let state_guard = self.inner.locked_state.write().await;

        let mut guard = match state_guard.store.lock().await? {
            EventCacheStoreLockState::Clean(store_guard)
            | EventCacheStoreLockState::Dirty(store_guard) => ReloadableStateLockWriteGuard {
                state: state_guard,
                store: store_guard,
                tracing_timer,
            },
        };

        // Clear all the events.
        guard.store.clear_all_events(room_id).await?;

        // At this point, all the affected in-memory `LinkedChunk`s are
        // desynchronised from the storage. Resynchronise them manually
        // by reloading them.
        guard.reload(ReloadPreprocessing::ForgetAll, room_id).await?;

        if EventCacheStoreLockGuard::is_dirty(&guard.store) {
            // All good because the state has been reloaded, mark the
            // cross-process lock as non-dirty.
            EventCacheStoreLockGuard::clear_dirty(&guard.store);
        }

        Ok(())
    }

    /// Clear all stored events and remove the cached state for a single room.
    ///
    /// The `caches_for_all_rooms_exclusive_lock_guard` argument ensures an
    /// exclusive lock over all the caches has been acquired. This is required
    /// to ensure safety for this method.
    #[instrument(skip_all)]
    pub(super) async fn clear_and_remove(
        &self,
        _caches_for_all_rooms_exclusive_lock_guard: &RwLockWriteGuard<'_, CachesByRoom>,
        room_id: &RoomId,
    ) -> Result<()> {
        let tracing_timer = timer!("`clear_and_remove` lock");

        let state_guard = self.inner.locked_state.write().await;

        let mut guard = match state_guard.store.lock().await? {
            EventCacheStoreLockState::Clean(store_guard)
            | EventCacheStoreLockState::Dirty(store_guard) => ReloadableStateLockWriteGuard {
                state: state_guard,
                store: store_guard,
                tracing_timer,
            },
        };

        // Clear all the events.
        guard.store.clear_all_events(Some(room_id)).await?;

        // Remove the state.
        guard.state.by_room.remove(room_id);

        if EventCacheStoreLockGuard::is_dirty(&guard.store) {
            // All good because everything has been removed.
            EventCacheStoreLockGuard::clear_dirty(&guard.store);
        }

        Ok(())
    }

    /// Insert a new cache state at location `cache_state_selector` if none
    /// exists.
    ///
    /// This method calls [`Self::write`] to acquire an exclusive access to the
    /// [`State`] in order to insert the cache.
    #[instrument(skip_all)]
    pub(super) async fn try_insert_once_with<Selector, Constructor>(
        &self,
        cache_state_selector: Selector,
        cache_constructor: Constructor,
    ) -> Result<CacheStateLock<Selector>>
    where
        Selector: selectors::CacheState,
        Constructor: AsyncFnOnce(EventCacheStoreLockGuard) -> Result<Selector::Item>,
    {
        let stage = super::focused_diagnostics::Stage::new("state_lock");
        let state = self.write().await;
        stage.finish(state.is_ok());
        let mut state = state?;
        let cache_state = cache_constructor(state.store).await?;

        cache_state_selector
            .insert_once(&mut state.state, cache_state)
            .then(|| CacheStateLock::new(cache_state_selector, self.clone()))
            .ok_or_else(|| EventCacheError::CacheStateAlreadyExists)
    }
}

impl fmt::Debug for StateLock {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("StateLock").finish_non_exhaustive()
    }
}

/// The read lock guard returned by [`StateLock::read`].
pub struct StateLockReadGuard<'state, S> {
    /// The per-thread read lock guard over the state `S`.
    pub state: StateLockReadGuardKind<'state, S>,

    /// The cross-process lock guard over the store.
    pub store: EventCacheStoreLockGuard,

    /// The [`timer!`] value, used to compute the time the lock is live.
    tracing_timer: Option<TracingTimer>,
}

impl<'state> StateLockReadGuard<'state, State> {
    /// Try to map this read lock guard over a [`State`] to over a
    /// [`selectors::CacheState::Item`].
    ///
    /// In other words, it returns a subset of the state, selected by
    /// `cache_state_selector`.
    fn try_map_into_cache_state<'selector, Selector>(
        self,
        cache_state_selector: &'selector Selector,
    ) -> Result<StateLockReadGuard<'state, Selector::Item>>
    where
        Selector: selectors::CacheState,
        EventCacheError: From<&'selector Selector>,
    {
        Ok(StateLockReadGuard {
            state: match self.state {
                StateLockReadGuardKind::Reference(state) => StateLockReadGuardKind::Reference(
                    cache_state_selector
                        .select(state)
                        .ok_or_else(|| EventCacheError::from(cache_state_selector))?,
                ),

                StateLockReadGuardKind::Owned(state) => StateLockReadGuardKind::Owned(
                    RwLockReadGuard::try_map(state, |state| cache_state_selector.select(state))
                        .map_err(|_| EventCacheError::from(cache_state_selector))?,
                ),
            },
            store: self.store,
            tracing_timer: self.tracing_timer,
        })
    }
}

impl<'state> StateLockReadGuard<'state, StateForRoom> {
    /// Project the current read lock guard onto the room cache state.
    pub(super) fn room(&'state self) -> Option<StateLockReadGuard<'state, RoomEventCacheState>> {
        self.state.room.as_ref().map(|room| StateLockReadGuard {
            state: StateLockReadGuardKind::Reference(room),
            store: self.store.clone(),
            tracing_timer: None,
        })
    }

    /// Project the current read lock guard onto all thread cache states.
    pub(super) fn threads(
        &'state self,
    ) -> StateLockReadGuard<'state, HashMap<OwnedEventId, ThreadEventCacheState>> {
        StateLockReadGuard {
            state: StateLockReadGuardKind::Reference(&self.state.threads),
            store: self.store.clone(),
            tracing_timer: None,
        }
    }
}

impl<'state> StateLockReadGuard<'state, HashMap<OwnedEventId, ThreadEventCacheState>> {
    /// Project the current read lock guard onto all thread cache states via an
    /// iterator.
    pub(super) fn values(
        &'state self,
    ) -> impl Iterator<Item = StateLockReadGuard<'state, ThreadEventCacheState>> {
        self.state.values().map(|item| StateLockReadGuard {
            state: StateLockReadGuardKind::Reference(item),
            store: self.store.clone(),
            tracing_timer: None,
        })
    }
}

impl<'state, S> Deref for StateLockReadGuard<'state, S> {
    type Target = S;

    fn deref(&self) -> &Self::Target {
        &self.state
    }
}

/// The kind of guard [`StateLockReadGuard`] owns.
pub enum StateLockReadGuardKind<'state, S> {
    /// A read lock over the state is acquired, and this is a reference to a
    /// cache (sub-)state.
    ///
    /// This is useful if one needs to run operations over multiple cache
    /// (sub-)states without mapping the read lock guard over the state (because
    /// it would consume it).
    Reference(&'state S),

    /// The read lock over the state `S` is acquired, and this is a mapped guard
    /// to a cache (sub-)state.
    Owned(RwLockReadGuard<'state, S>),
}

impl<'state, S> Deref for StateLockReadGuardKind<'state, S> {
    type Target = S;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Reference(state) => state,
            Self::Owned(state) => state.deref(),
        }
    }
}

/// Private type to hold a “reloadable” write lock guard around the state and
/// the store.
///
/// This type aims at being transient: either it maps to a
/// [`StateLockReadGuard`] with [`Self::downgrade`], or it maps to a
/// [`StateLockWriteGuard`] with [`Self::try_map_into_cache_state`]. Its main
/// goal remains to provide the [`Self::reload`] method to reload all the state
/// of the Event Cache.
struct ReloadableStateLockWriteGuard<'state> {
    /// The per-thread read lock guard over the state `S`.
    state: RwLockWriteGuard<'state, State>,

    /// The cross-process lock guard over the store.
    store: EventCacheStoreLockGuard,

    /// The [`timer!`] value, used to compute the time the lock is live.
    tracing_timer: TracingTimer,
}

impl<'state> ReloadableStateLockWriteGuard<'state> {
    /// Try to map this write lock guard over a [`State`] to over a
    /// [`selectors::CacheState::Item`].
    ///
    /// In other words, it returns a subset of the state, selected by
    /// `cache_state_selector`.
    fn try_map_into_cache_state<'selector, Selector>(
        self,
        cache_state_selector: &'selector Selector,
    ) -> Result<StateLockWriteGuard<'state, Selector::Item>>
    where
        Selector: selectors::CacheState,
        EventCacheError: From<&'selector Selector>,
    {
        Ok(StateLockWriteGuard {
            state: StateLockWriteGuardKind::Owned(
                RwLockWriteGuard::try_map(self.state, |state| {
                    cache_state_selector.select_mut(state)
                })
                .map_err(|_| EventCacheError::from(cache_state_selector))?,
            ),
            store: self.store,
            _tracing_timer: Some(self.tracing_timer),
        })
    }

    /// Synchronously downgrades a write lock into a read lock.
    ///
    /// The per-thread/state lock is downgraded atomically, without allowing any
    /// writers to take exclusive access of the lock in the meantime.
    ///
    /// It returns an RAII guard which will drop the read access to the state
    /// and to the store when dropped.
    fn downgrade(self) -> StateLockReadGuard<'state, State> {
        StateLockReadGuard {
            state: StateLockReadGuardKind::Owned(self.state.downgrade()),
            store: self.store,
            tracing_timer: Some(self.tracing_timer),
        }
    }

    /// Reload the last persisted chunk of an unloaded room (#2614).
    async fn rehydrate_room(&mut self, room_id: &RoomId) -> Result<()> {
        let Some(room_state) =
            self.state.by_room.get_mut(room_id).and_then(|state| state.room.as_mut())
        else {
            return Ok(());
        };
        if !room_state.history_unloaded() {
            return Ok(());
        }
        let mut room_state = StateLockWriteGuard {
            state: StateLockWriteGuardKind::Reference(room_state),
            store: self.store.clone(),
            _tracing_timer: None,
        };
        let rehydrated = room_state.rehydrate_if_unloaded().await?;
        drop(room_state);
        if rehydrated {
            self.state.history_policy.rehydrations += 1;
        }
        Ok(())
    }

    /// Unload eligible rooms when the policy is enabled (#2614).
    async fn unload_eligible_rooms(&mut self, room_id: Option<&RoomId>) -> Result<u64> {
        if !self.state.history_policy.unload_unretained {
            return Ok(0);
        }
        let mut unloaded = 0;
        let rooms = if let Some(room_id) = room_id {
            Either::Left(self.state.by_room.get_mut(room_id).into_iter())
        } else {
            Either::Right(self.state.by_room.values_mut())
        };
        for StateForRoom { room, .. } in rooms {
            let Some(room_state) = room.as_mut() else { continue };
            if !room_state.can_unload_history() {
                continue;
            }
            let mut room_state = StateLockWriteGuard {
                state: StateLockWriteGuardKind::Reference(room_state),
                store: self.store.clone(),
                _tracing_timer: None,
            };
            if room_state.unload_history().await? {
                unloaded += 1;
            }
        }
        self.state.history_policy.unloads += unloaded;
        Ok(unloaded)
    }

    async fn reload(
        &mut self,
        preprocessing: ReloadPreprocessing,
        room_id: Option<&RoomId>,
    ) -> Result<()> {
        trace!("Reloading the state");

        let rooms = if let Some(room_id) = room_id {
            Either::Left(
                self.state.by_room.get_mut(room_id).into_iter().map(move |state| (room_id, state)),
            )
        } else {
            Either::Right(
                self.state.by_room.iter_mut().map(|(event_id, state)| (event_id.as_ref(), state)),
            )
        };

        for (room_id, StateForRoom { room, threads, pinned_events, event_focused }) in rooms {
            // Room.
            if let Some(room_state) = room {
                let mut room_state = StateLockWriteGuard {
                    state: StateLockWriteGuardKind::Reference(room_state),
                    store: self.store.clone(),
                    _tracing_timer: None,
                };

                let updates_as_vector_diffs = room_state.reload(preprocessing).await?;
                room_state.update_sender.send(
                    room::RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                        diffs: updates_as_vector_diffs,
                        origin: EventsOrigin::Cache,
                    }),
                    Some(room::RoomEventCacheGenericUpdate { room_id: room_id.to_owned() }),
                );
            }

            // Threads.
            for thread_state in threads.values_mut() {
                let mut thread_state = StateLockWriteGuard {
                    state: StateLockWriteGuardKind::Reference(thread_state),
                    store: self.store.clone(),
                    _tracing_timer: None,
                };

                let (updates_as_vector_diffs, thread_summary) =
                    thread_state.reload(preprocessing).await?;
                thread_state.update_sender.send(
                    thread::ThreadEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                        diffs: updates_as_vector_diffs,
                        origin: EventsOrigin::Cache,
                    }),
                    Some(room::RoomEventCacheGenericUpdate { room_id: room_id.to_owned() }),
                );
                thread_state
                    .update_sender
                    .send(thread::ThreadEventCacheUpdate::UpdateSummary(thread_summary), None);
            }

            // Pinned events.
            if let Some(pinned_events_state) = pinned_events {
                let mut pinned_events_state = StateLockWriteGuard {
                    state: StateLockWriteGuardKind::Reference(pinned_events_state),
                    store: self.store.clone(),
                    _tracing_timer: None,
                };

                let updates_as_vector_diffs = pinned_events_state.reload(preprocessing).await?;
                pinned_events_state.update_sender.send(TimelineVectorDiffs {
                    diffs: updates_as_vector_diffs,
                    origin: EventsOrigin::Cache,
                });
            }

            // Event-focused.
            for event_focused_state in event_focused.values_mut() {
                let mut event_focused_state = StateLockWriteGuard {
                    state: StateLockWriteGuardKind::Reference(event_focused_state),
                    store: self.store.clone(),
                    _tracing_timer: None,
                };

                let updates_as_vector_diffs = event_focused_state.reload(preprocessing).await?;
                let _ = event_focused_state.update_sender.send(TimelineVectorDiffs {
                    diffs: updates_as_vector_diffs,
                    origin: EventsOrigin::Cache,
                });
            }
        }

        Ok(())
    }
}

/// The write lock guard returned by [`StateLock::write`].
pub struct StateLockWriteGuard<'state, S> {
    /// The per-thread write lock guard over the state `S`.
    pub state: StateLockWriteGuardKind<'state, S>,

    /// The cross-process lock guard over the store.
    pub store: EventCacheStoreLockGuard,

    /// The [`timer!`] value, used to compute the time the lock is live.
    _tracing_timer: Option<TracingTimer>,
}

impl<'state, S> Deref for StateLockWriteGuard<'state, S> {
    type Target = S;

    fn deref(&self) -> &Self::Target {
        &self.state
    }
}

impl<'state, S> DerefMut for StateLockWriteGuard<'state, S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.state
    }
}

/// The kind of guard [`StateLockWriteGuard`] owns.
pub enum StateLockWriteGuardKind<'state, S> {
    /// A write lock over the state is acquired, and this is a reference to a
    /// cache (sub-)state.
    ///
    /// This is useful if one needs to run operations over multiple cache
    /// (sub-)states without mapping the write lock guard over the state
    /// (because it would consume it).
    Reference(&'state mut S),

    /// The write lock over the state `S` is acquired, and this is a mapped
    /// guard to a cache (sub-)state.
    Owned(RwLockMappedWriteGuard<'state, S>),
}

impl<'state, S> Deref for StateLockWriteGuardKind<'state, S> {
    type Target = S;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Reference(state) => state,
            Self::Owned(state) => state.deref(),
        }
    }
}

impl<'state, S> DerefMut for StateLockWriteGuardKind<'state, S> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        match self {
            Self::Reference(state) => state,
            Self::Owned(state) => state.deref_mut(),
        }
    }
}

/// A wrapper around [`State`] with a [`CacheStateSelector`], facilitating the
/// embedding of these API in a single type.
pub struct CacheStateLock<Selector> {
    cache_state_selector: Selector,
    state_lock: StateLock,
}

impl<Selector> CacheStateLock<Selector>
where
    Selector: selectors::CacheState,
{
    pub(super) fn new(cache_state_selector: Selector, state_lock: StateLock) -> Self {
        Self { cache_state_selector, state_lock }
    }
}

// Fallible methods.
impl<Selector> CacheStateLock<Selector>
where
    Selector: selectors::CacheState,
    EventCacheError: for<'a> From<&'a Selector>,
{
    /// Lock this [`CacheStateLock`] by locking the full [`State`] with
    /// per-thread shared access.
    ///
    /// This method locks the per-thread lock over the state, and then locks the
    /// cross-process lock over the store. It returns an RAII guard which will
    /// drop the read access to the state and to the store when dropped.
    ///
    /// If the cross-process lock over the store is dirty (see
    /// [`EventCacheStoreLockState`]), the state is reloaded.
    pub async fn read(&self) -> Result<StateLockReadGuard<'_, Selector::Item>> {
        self.state_lock.read().await?.try_map_into_cache_state(&self.cache_state_selector)
    }

    /// Lock this [`CacheStateLock`] by locking the full [`State`] with
    /// exclusive per-thread write access.
    ///
    /// This method locks the per-thread lock over the state, and then locks the
    /// cross-process lock over the store. It returns an RAII guard which will
    /// drop the write access to the state and to the store when dropped.
    ///
    /// If the cross-process lock over the store is dirty (see
    /// [`EventCacheStoreLockState`]), the state is reloaded.
    pub async fn write(&self) -> Result<StateLockWriteGuard<'_, Selector::Item>> {
        let mut guard = self.state_lock.write().await?;
        // #2614: a room whose resident history was unloaded reloads its last
        // persisted chunk before any writer touches the linked chunk.
        if let Some(room_id) = self.cache_state_selector.room_to_rehydrate() {
            guard.rehydrate_room(room_id).await?;
        }
        guard.try_map_into_cache_state(&self.cache_state_selector)
    }

    /// Shortcut to reload (with no preprocessing) the state cache just for
    /// test.
    #[cfg(test)]
    pub async fn reload_no_preprocessing(&self) -> Result<()> {
        self.state_lock.write().await?.reload(ReloadPreprocessing::None, None).await
    }
}

/// Kind of pre-processing to do when reloading a cache.
#[derive(Clone, Copy)]
pub enum ReloadPreprocessing {
    /// Erase all events before reloading.
    ForgetAll,

    /// Do nothing before reloading.
    None,
}
