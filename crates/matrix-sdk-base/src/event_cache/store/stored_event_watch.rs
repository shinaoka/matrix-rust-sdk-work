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

//! Invalidation of what a cache remembers about events it read from the store.
//!
//! A cache may keep a fact about a stored event that is not in its linked
//! chunk. Any other cache, or a caller holding the store lock, can then change
//! that event without a linked chunk update the first cache could see. The
//! writes made with an [`EventCacheStoreLockGuard`] are therefore reported to
//! the [`StoredEventWatch`]es of the room.
//!
//! The writes of another process are not reported: they make the cross-process
//! lock dirty, and a dirty lock reloads every cache.
//!
//! Matrix desktop fork patch surface: not part of upstream matrix-sdk.
//!
//! [`EventCacheStoreLockGuard`]: super::EventCacheStoreLockGuard

use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::{Arc, Mutex, Weak},
};

use matrix_sdk_common::linked_chunk::Update;
use ruma::{EventId, OwnedEventId, OwnedRoomId, RoomId};

use super::super::{Event, Gap};

/// Reports which of the watched events of a room may have changed in the store.
pub struct StoredEventWatch {
    state: Arc<Mutex<WatchState>>,
}

#[derive(Default)]
struct WatchState {
    /// Events nobody has written since [`StoredEventWatch::watch`].
    watched: HashSet<OwnedEventId>,

    /// Events that were watched, and have been written since.
    ///
    /// An event moves here from [`Self::watched`], so both are bounded by the
    /// number of calls to [`StoredEventWatch::watch`].
    changed: Vec<OwnedEventId>,
}

#[cfg(not(tarpaulin_include))]
impl fmt::Debug for StoredEventWatch {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("StoredEventWatch").finish_non_exhaustive()
    }
}

impl StoredEventWatch {
    /// Watch an event, whether it is stored or not, until its next write.
    ///
    /// This must be called _before_ reading the event, so that a concurrent
    /// write is reported.
    pub fn watch(&self, event_id: OwnedEventId) {
        self.state.lock().unwrap().watched.insert(event_id);
    }

    /// Stop watching an event.
    pub fn unwatch(&self, event_id: &EventId) {
        self.state.lock().unwrap().watched.remove(event_id);
    }

    /// Stop watching every event.
    pub fn unwatch_all(&self) {
        *self.state.lock().unwrap() = WatchState::default();
    }

    /// Take the events which were written since they were watched. They are not
    /// watched anymore.
    pub fn take_changed(&self) -> Vec<OwnedEventId> {
        std::mem::take(&mut self.state.lock().unwrap().changed)
    }
}

/// The watches of each room, dropped by their owners.
type WatchesByRoom = HashMap<OwnedRoomId, Vec<Weak<Mutex<WatchState>>>>;

/// All the live [`StoredEventWatch`]es of a store.
#[derive(Clone, Default)]
pub(super) struct StoredEventWatches {
    by_room: Arc<Mutex<WatchesByRoom>>,
}

impl StoredEventWatches {
    pub(super) fn create(&self, room_id: &RoomId) -> StoredEventWatch {
        let state = Arc::new(Mutex::new(WatchState::default()));

        let mut by_room = self.by_room.lock().unwrap();
        by_room.retain(|_, watches| {
            watches.retain(|watch| watch.strong_count() > 0);
            !watches.is_empty()
        });
        by_room.entry(room_id.to_owned()).or_default().push(Arc::downgrade(&state));

        StoredEventWatch { state }
    }

    /// Report a write until the returned value is dropped: once now, and once
    /// when it's dropped.
    ///
    /// The second report covers an event read while it was being written. It
    /// happens on drop because a cancelled write may still be applied.
    pub(super) fn report(&self, room_id: Option<&RoomId>, events: WrittenEvents) -> WriteReport {
        let report = WriteReport {
            watches: match room_id {
                Some(room_id) => {
                    self.by_room.lock().unwrap().get(room_id).cloned().unwrap_or_default()
                }
                None => self.by_room.lock().unwrap().values().flatten().cloned().collect(),
            },
            events,
        };
        report.send();
        report
    }
}

/// The events affected by a write.
pub(super) enum WrittenEvents {
    These(Vec<OwnedEventId>),
    /// The write may remove events without naming them.
    All,
}

impl WrittenEvents {
    pub(super) fn from_event(event: &Event) -> Self {
        Self::These(event.event_id().map(ToOwned::to_owned).into_iter().collect())
    }

    pub(super) fn from_updates(updates: &[Update<Event, Gap>]) -> Self {
        let mut ids = Vec::new();

        for update in updates {
            match update {
                Update::PushItems { items, .. } => {
                    ids.extend(
                        items.iter().filter_map(|event| event.event_id()).map(ToOwned::to_owned),
                    );
                }
                Update::ReplaceItem { item, .. } => {
                    ids.extend(item.event_id().map(ToOwned::to_owned));
                }
                // Some stores forget an event that leaves its linked chunk.
                Update::RemoveItem { .. } | Update::DetachLastItems { .. } | Update::Clear => {
                    return Self::All;
                }
                // Only an empty chunk or a gap is removed from the store.
                Update::RemoveChunk(_)
                | Update::NewItemsChunk { .. }
                | Update::NewGapChunk { .. }
                | Update::StartReattachItems
                | Update::EndReattachItems => {}
            }
        }

        Self::These(ids)
    }
}

/// See [`StoredEventWatches::report`].
#[must_use]
pub(super) struct WriteReport {
    watches: Vec<Weak<Mutex<WatchState>>>,
    events: WrittenEvents,
}

impl WriteReport {
    fn send(&self) {
        for watch in self.watches.iter().filter_map(Weak::upgrade) {
            let Ok(mut state) = watch.lock() else { continue };
            let WatchState { watched, changed } = &mut *state;

            match &self.events {
                WrittenEvents::These(ids) => {
                    changed.extend(ids.iter().filter_map(|id| watched.take(id)));
                }
                WrittenEvents::All => changed.extend(watched.drain()),
            }
        }
    }
}

impl Drop for WriteReport {
    fn drop(&mut self) {
        self.send();
    }
}

#[cfg(test)]
mod tests {
    use matrix_sdk_common::{
        cross_process_lock::CrossProcessLockConfig,
        linked_chunk::{ChunkIdentifier, LinkedChunkId, Position, Update},
    };
    use matrix_sdk_test::{async_test, event_factory::EventFactory};
    use ruma::{event_id, room_id, user_id};

    use super::super::{EventCacheStoreLock, MemoryStore};

    #[async_test]
    async fn test_every_write_of_the_guard_is_reported_once() {
        let room_id = room_id!("!a:example.invalid");
        let other_room_id = room_id!("!b:example.invalid");
        let target = event_id!("$target");
        let f = EventFactory::new().sender(user_id!("@alice:example.invalid"));
        let event = f.text_msg("target").event_id(target).into_event();
        let unrelated = f.text_msg("unrelated").event_id(event_id!("$unrelated")).into_event();

        let lock =
            EventCacheStoreLock::new(MemoryStore::new(), CrossProcessLockConfig::SingleProcess);
        let state = lock.lock().await.unwrap();
        let guard = state.as_clean().unwrap();
        let watch = guard.watch_events(room_id);

        // Neither another event nor another room is reported.
        watch.watch(target.to_owned());
        guard.save_event(room_id, unrelated).await.unwrap();
        guard.save_event(other_room_id, event.clone()).await.unwrap();
        guard.clear_all_events(Some(other_room_id)).await.unwrap();
        assert!(watch.take_changed().is_empty());

        // The event is reported, whatever its linked chunk.
        guard.save_event(room_id, event.clone()).await.unwrap();
        assert_eq!(watch.take_changed(), [target]);
        guard.save_event(room_id, event.clone()).await.unwrap();
        assert!(watch.take_changed().is_empty(), "it is not watched anymore");

        let chunk = ChunkIdentifier::new(0);
        let updates = vec![
            Update::NewItemsChunk { previous: None, new: chunk, next: None },
            Update::PushItems { at: Position::new(chunk, 0), items: vec![event.clone()] },
        ];
        let thread = LinkedChunkId::Thread(room_id, event_id!("$root"));
        watch.watch(target.to_owned());
        guard.handle_linked_chunk_updates(thread, updates.clone()).await.unwrap();
        assert_eq!(watch.take_changed(), [target]);

        watch.watch(target.to_owned());
        guard
            .persist_deferred_search(LinkedChunkId::Room(room_id), updates, Vec::new())
            .await
            .unwrap();
        assert_eq!(watch.take_changed(), [target]);

        // A removal doesn't name the events.
        watch.watch(target.to_owned());
        guard.handle_linked_chunk_updates(thread, vec![Update::Clear]).await.unwrap();
        assert_eq!(watch.take_changed(), [target]);

        for cleared in [Some(room_id), None] {
            watch.watch(target.to_owned());
            guard.clear_all_events(cleared).await.unwrap();
            assert_eq!(watch.take_changed(), [target]);
        }

        watch.watch(target.to_owned());
        watch.unwatch(target);
        guard.save_event(room_id, event).await.unwrap();
        assert!(watch.take_changed().is_empty());
    }
}
