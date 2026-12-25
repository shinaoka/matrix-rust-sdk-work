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

//! Koushi #2713: the oldest events of a displayed room leave memory, and only
//! memory.
//!
//! No test mocks a homeserver: any request for the history would fail.

use std::{collections::HashSet, ops::Range};

use assert_matches::assert_matches;
use matrix_sdk_base::{
    RoomState,
    event_cache::store::ControlledMemoryStore,
    linked_chunk::LinkedChunkId,
    store::StoreConfig,
    sync::{JoinedRoomUpdate, RoomUpdates, Timeline},
};
use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
use matrix_sdk_test::{async_test, event_factory::EventFactory};
use ruma::{
    EventId, OwnedEventId, RoomId, events::room::message::RoomMessageEventContentWithoutRelation,
    room_id, user_id,
};

use super::{
    RoomEventCache, RoomEventCacheUpdate, RoomHistoryTrimOptions, RoomHistoryTrimOutcome,
    RoomHistoryTrimRefusal,
};
use crate::{
    Client,
    event_cache::{EventFocusThreadMode, EventsOrigin, PaginationStatus, TimelineVectorDiffs},
    test_utils::client::MockClientBuilder,
};

/// Five chunks.
const HISTORY: usize = 5 * CHUNK;
const CHUNK: usize = 128;

fn room() -> &'static RoomId {
    room_id!("!trim:example.invalid")
}

fn event_id(index: usize) -> OwnedEventId {
    OwnedEventId::try_from(format!("$e{index}:example.invalid")).unwrap()
}

fn ids(range: Range<usize>) -> Vec<OwnedEventId> {
    range.map(event_id).collect()
}

fn options(keep_from: usize) -> RoomHistoryTrimOptions {
    RoomHistoryTrimOptions {
        trim_above_events: 300,
        keep_events: 200,
        max_estimated_bytes: usize::MAX,
        estimated_bytes_per_event: 1,
        estimated_bytes_per_json_byte: 0,
        keep_from: event_id(keep_from),
    }
}

async fn client(store: &ControlledMemoryStore) -> Client {
    let store = store.clone();
    let client = MockClientBuilder::new(None)
        .on_builder(move |builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::multi_process("history-trim"))
                    .event_cache_store(store),
            )
        })
        .build()
        .await;
    client.base_client().get_or_create_room(room(), RoomState::Joined);
    client.event_cache().unwrap();
    client
}

/// Receive the whole history by sync. The last event edits the first one.
async fn sync_history(client: &Client) -> RoomEventCache {
    let f = EventFactory::new().room(room()).sender(user_id!("@peer:example.invalid"));
    let mut events = (0..HISTORY - 1)
        .map(|n| f.text_msg(format!("synthetic {n}")).event_id(event_id(n)).into_event())
        .collect::<Vec<_>>();
    events.push(
        f.text_msg("* edited")
            .edit(event_id(0), RoomMessageEventContentWithoutRelation::text_plain("edited"))
            .event_id(event_id(HISTORY - 1))
            .into_event(),
    );

    let mut updates = RoomUpdates::default();
    updates.joined.insert(
        room().to_owned(),
        JoinedRoomUpdate {
            timeline: Timeline { limited: false, prev_batch: None, events },
            ..Default::default()
        },
    );
    let event_cache = client.event_cache().unwrap();
    event_cache.handle_room_updates(updates).await.unwrap();
    event_cache.room(room()).await.unwrap().0
}

async fn loaded(cache: &RoomEventCache) -> Vec<OwnedEventId> {
    let events = cache.events().await.unwrap();
    events.iter().map(|event| event.event_id().unwrap().to_owned()).collect()
}

async fn stored_events(cache: &RoomEventCache) -> usize {
    let state = cache.inner.state.read().await.unwrap();
    let metadata = state.store.load_all_chunks_metadata(LinkedChunkId::Room(room())).await.unwrap();
    metadata.iter().map(|chunk| chunk.num_items).sum()
}

async fn order_of(cache: &RoomEventCache, id: &EventId) -> Option<usize> {
    let state = cache.inner.state.read().await.unwrap();
    let linked_chunk = state.room_linked_chunk();
    let (position, _) = linked_chunk.revents().find(|(_, event)| event.event_id() == Some(id))?;
    linked_chunk.event_order(position)
}

#[async_test]
async fn test_trim_keeps_the_tail_and_the_store() {
    let client = client(&ControlledMemoryStore::new()).await;
    let cache = sync_history(&client).await;
    let (events, mut subscriber) = cache.subscribe().await.unwrap();
    assert_eq!(events.len(), HISTORY);

    // The whole room is loaded, and known to be.
    let page = cache.pagination().run_backwards_once(20).await.unwrap();
    assert!(page.reached_start);
    let mut status = cache.pagination().status();
    assert_eq!(status.next_now(), PaginationStatus::Idle { hit_timeline_start: true });
    let last_order = order_of(&cache, &event_id(HISTORY - 2)).await;

    let kept = 3 * CHUNK..HISTORY;
    assert_eq!(
        cache.trim_history(&options(HISTORY - 1)).await.unwrap(),
        RoomHistoryTrimOutcome::Trimmed { events: kept.start }
    );

    assert_eq!(loaded(&cache).await, ids(kept.clone()));
    assert_eq!(stored_events(&cache).await, HISTORY);
    assert_eq!(status.next_now(), PaginationStatus::Idle { hit_timeline_start: false });
    assert_eq!(order_of(&cache, &event_id(HISTORY - 2)).await, last_order);

    // The subscriber follows with plain removals, which say what they are.
    let update = subscriber.recv().await.unwrap();
    assert_matches!(
        update,
        RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
            diffs,
            origin: EventsOrigin::Evicted,
        }) => {
            let mut followed = events.into_iter().collect();
            for diff in diffs {
                diff.apply(&mut followed);
            }
            let followed = followed.iter().map(|event| event.event_id().unwrap().to_owned());
            assert_eq!(followed.collect::<Vec<_>>(), ids(kept));
        }
    );

    // Nothing more to trim.
    assert_eq!(
        cache.trim_history(&options(HISTORY - 1)).await.unwrap(),
        RoomHistoryTrimOutcome::WithinLimits
    );

    // Scrolling back reads the store, to the start of the room.
    for remaining in (0..3).rev() {
        let page = cache.pagination().run_backwards_once(20).await.unwrap();
        assert_eq!(page.events.len(), CHUNK);
        assert_eq!(page.reached_start, remaining == 0);
    }
    assert_eq!(loaded(&cache).await, ids(0..HISTORY));
    assert_eq!(order_of(&cache, &event_id(HISTORY - 2)).await, last_order);
}

#[async_test]
async fn test_trim_keeps_what_is_needed() {
    let client = client(&ControlledMemoryStore::new()).await;
    let cache = sync_history(&client).await;
    let refused = |reason| RoomHistoryTrimOutcome::Refused(reason);

    assert_eq!(
        cache.trim_history(&options(HISTORY + 7)).await.unwrap(),
        refused(RoomHistoryTrimRefusal::NeededEventNotLoaded)
    );
    // The chunk before the one of the oldest needed event is kept too.
    assert_eq!(
        cache.trim_history(&options(CHUNK)).await.unwrap(),
        refused(RoomHistoryTrimRefusal::AllNeeded)
    );
    assert_eq!(
        cache.trim_history(&options(2 * CHUNK)).await.unwrap(),
        RoomHistoryTrimOutcome::Trimmed { events: CHUNK }
    );

    // The byte ceiling trims below the number of events to keep, but not what
    // is needed.
    let mut small = options(HISTORY - 1);
    small.trim_above_events = usize::MAX;
    small.max_estimated_bytes = 10;
    assert_eq!(
        cache.trim_history(&small).await.unwrap(),
        RoomHistoryTrimOutcome::Trimmed { events: 2 * CHUNK }
    );
    assert_eq!(loaded(&cache).await, ids(3 * CHUNK..HISTORY));
}

/// One chunk less would be enough for the byte ceiling.
#[async_test]
async fn test_a_trim_for_the_size_also_goes_down_to_the_events_to_keep() {
    let client = client(&ControlledMemoryStore::new()).await;
    let cache = sync_history(&client).await;

    let mut options = options(HISTORY - 1);
    options.trim_above_events = HISTORY;
    options.max_estimated_bytes = HISTORY - 1;
    assert_eq!(
        cache.trim_history(&options).await.unwrap(),
        RoomHistoryTrimOutcome::Trimmed { events: 3 * CHUNK }
    );
    assert_eq!(loaded(&cache).await, ids(3 * CHUNK..HISTORY));
}

#[async_test]
async fn test_trim_is_refused_while_the_history_is_used() {
    let client = client(&ControlledMemoryStore::new()).await;
    let cache = sync_history(&client).await;
    let event_cache = client.event_cache().unwrap();

    {
        let _pagination = cache.inner.pagination_operation_lock.read().await;
        assert_eq!(
            cache.trim_history(&options(HISTORY - 1)).await.unwrap(),
            RoomHistoryTrimOutcome::Refused(RoomHistoryTrimRefusal::Paginating)
        );
    }

    event_cache.pin_room_history(room()).await.unwrap();
    assert_eq!(
        cache.trim_history(&options(HISTORY - 1)).await.unwrap(),
        RoomHistoryTrimOutcome::Refused(RoomHistoryTrimRefusal::Pinned)
    );
    assert_eq!(loaded(&cache).await.len(), HISTORY);
}

#[async_test]
async fn test_trim_is_refused_when_the_store_misses_events() {
    let store = ControlledMemoryStore::new();
    let client = client(&store).await;

    // The room goes on in memory when the store fails.
    store.fail_writes();
    let f = EventFactory::new().room(room()).sender(user_id!("@peer:example.invalid"));
    let (cache, _handles) = client.event_cache().unwrap().room(room()).await.unwrap();
    {
        let mut state = cache.inner.state.write().await.unwrap();
        state.room_linked_chunk_mut().push_events(
            (0..HISTORY).map(|n| f.text_msg("synthetic").event_id(event_id(n)).into_event()),
        );
    }

    // First, the queued changes can't be written.
    cache.trim_history(&options(HISTORY - 1)).await.unwrap_err();
    assert_eq!(loaded(&cache).await.len(), HISTORY);

    // Then the store works again, but the changes are lost.
    store.stop_failing_writes();
    assert_eq!(
        cache.trim_history(&options(HISTORY - 1)).await.unwrap(),
        RoomHistoryTrimOutcome::Refused(RoomHistoryTrimRefusal::NotStored)
    );
    assert_eq!(loaded(&cache).await.len(), HISTORY);
}

#[async_test]
async fn test_jump_to_a_trimmed_event_reads_the_store() {
    let client = client(&ControlledMemoryStore::new()).await;
    let cache = sync_history(&client).await;
    cache.trim_history(&options(HISTORY - 1)).await.unwrap();

    let (focused, _handles) = client
        .event_cache()
        .unwrap()
        .event_focused(
            room(),
            &event_id(CHUNK + 1),
            EventFocusThreadMode::Automatic { hide_threaded_events: false },
            20,
        )
        .await
        .unwrap();

    // The chunk of the event and its neighbours, and the edit of the first
    // event, that is much newer.
    let focused_ids = async || {
        let events = focused.events().await.unwrap();
        events.iter().map(|event| event.event_id().unwrap().to_owned()).collect::<Vec<_>>()
    };
    let mut expected = ids(0..3 * CHUNK);
    expected.push(event_id(HISTORY - 1));
    assert_eq!(focused_ids().await, expected);
    assert!(focused.hit_timeline_start().await.unwrap());
    assert!(!focused.hit_timeline_end().await.unwrap());

    // Going forward reaches the live end without a hole nor a duplicate.
    let page = focused.paginate_forwards(20).await.unwrap();
    assert_eq!(page.events.len(), CHUNK);
    assert!(!page.hit_end_of_timeline);
    let page = focused.paginate_forwards(20).await.unwrap();
    assert_eq!(page.events.len(), CHUNK - 1);
    assert!(page.hit_end_of_timeline);
    assert!(focused.hit_timeline_end().await.unwrap());

    let all = focused_ids().await;
    assert_eq!(all.len(), HISTORY);
    assert_eq!(all.iter().collect::<HashSet<_>>().len(), HISTORY);

    // The room itself didn't load anything.
    assert_eq!(loaded(&cache).await.len(), 2 * CHUNK);
}

#[async_test]
async fn test_jump_near_the_live_end_goes_back_in_the_store() {
    let client = client(&ControlledMemoryStore::new()).await;
    let cache = sync_history(&client).await;
    cache.trim_history(&options(HISTORY - 1)).await.unwrap();

    // This event is loaded, but what precedes its run is not.
    let window =
        cache.find_event_local_window(&event_id(HISTORY - 2)).await.unwrap().expect("a window");
    assert_eq!(window.events.len(), 2 * CHUNK);
    assert_eq!(window.target_index, 2 * CHUNK - 2);
    assert!(window.prev_token.is_none() && window.older_in_store.is_some());
    assert!(window.next_token.is_none() && window.newer_in_store.is_none());

    let (focused, _handles) = client
        .event_cache()
        .unwrap()
        .event_focused(
            room(),
            &event_id(HISTORY - 2),
            EventFocusThreadMode::Automatic { hide_threaded_events: false },
            20,
        )
        .await
        .unwrap();
    for remaining in (0..3).rev() {
        let page = focused.paginate_backwards(20).await.unwrap();
        assert_eq!(page.events.len(), CHUNK);
        assert_eq!(page.hit_end_of_timeline, remaining == 0);
    }
    let events = focused.events().await.unwrap();
    let focused_ids =
        events.iter().map(|event| event.event_id().unwrap().to_owned()).collect::<Vec<_>>();
    assert_eq!(focused_ids, ids(0..HISTORY));
}

/// Every 50th event is a reply in the thread of the first one, but none is in
/// the second chunk. The last event edits the first reply.
async fn sync_thread(client: &Client) -> (RoomEventCache, Vec<OwnedEventId>) {
    let f = EventFactory::new().room(room()).sender(user_id!("@peer:example.invalid"));
    let root = event_id(0);
    let is_reply = |n: usize| n > 0 && n.is_multiple_of(50) && !(CHUNK..2 * CHUNK).contains(&n);
    let mut events = (0..HISTORY - 1)
        .map(|n| {
            let event = f.text_msg(format!("synthetic {n}")).event_id(event_id(n));
            if is_reply(n) {
                event.in_thread(&root, &root).into_event()
            } else {
                event.into_event()
            }
        })
        .collect::<Vec<_>>();
    events.push(
        f.text_msg("* edited")
            .edit(event_id(50), RoomMessageEventContentWithoutRelation::text_plain("edited"))
            .event_id(event_id(HISTORY - 1))
            .into_event(),
    );
    let mut updates = RoomUpdates::default();
    updates.joined.insert(
        room().to_owned(),
        JoinedRoomUpdate {
            timeline: Timeline { limited: false, prev_batch: None, events },
            ..Default::default()
        },
    );
    let event_cache = client.event_cache().unwrap();
    event_cache.handle_room_updates(updates).await.unwrap();
    let thread = (0..HISTORY - 1).filter(|n| *n == 0 || is_reply(*n)).map(event_id).collect();
    (event_cache.room(room()).await.unwrap().0, thread)
}

#[async_test]
async fn test_jump_to_a_trimmed_thread_reply_reads_the_store() {
    let client = client(&ControlledMemoryStore::new()).await;
    let (cache, thread) = sync_thread(&client).await;
    cache.trim_history(&options(HISTORY - 1)).await.unwrap();
    let focus = async |target: usize| {
        let (focused, _handles) = client
            .event_cache()
            .unwrap()
            .event_focused(
                room(),
                &event_id(target),
                EventFocusThreadMode::Automatic { hide_threaded_events: true },
                20,
            )
            .await
            .unwrap();
        focused
    };
    let events_of = async |focused: &crate::event_cache::EventFocusedCache| {
        let events = focused.events().await.unwrap();
        events.iter().map(|event| event.event_id().unwrap().to_owned()).collect::<Vec<_>>()
    };

    // The root is in the same chunk: this is the start of the thread. The edit
    // comes with the reply, and nothing else of the room does.
    let focused = focus(50).await;
    assert_eq!(focused.thread_root().await.unwrap(), Some(event_id(0)));
    assert_eq!(
        events_of(&focused).await,
        [event_id(0), event_id(50), event_id(100), event_id(HISTORY - 1)]
    );
    assert!(focused.hit_timeline_start().await.unwrap());
    while !focused.paginate_forwards(20).await.unwrap().hit_end_of_timeline {}
    let mut all = events_of(&focused).await;
    all.retain(|id| *id != event_id(HISTORY - 1));
    assert_eq!(all, thread);

    // Going back to the root passes a chunk without any reply in one page.
    let focused = focus(450).await;
    assert_eq!(events_of(&focused).await, [300, 350, 400, 450, 500, 550, 600].map(event_id));
    assert!(!focused.hit_timeline_start().await.unwrap());
    let page = focused.paginate_backwards(20).await.unwrap();
    assert_eq!(page.events.len(), 4, "the root, two replies and an edit");
    assert!(page.hit_end_of_timeline);
    let mut all = events_of(&focused).await;
    all.retain(|id| *id != event_id(HISTORY - 1));
    assert_eq!(all, thread);
}
