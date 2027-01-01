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

//! Koushi #2724 and #2900: gaps that are resolved where they are stored, and
//! the counts of what that and ordinary paginations did.

use std::sync::Arc;

use matrix_sdk_base::{
    RoomState,
    event_cache::{Event, Gap, store::MemoryStore},
    linked_chunk::{ChunkContent, LinkedChunkId},
    store::StoreConfig,
    sync::{JoinedRoomUpdate, RoomUpdates, Timeline},
};
use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
use matrix_sdk_test::{async_test, event_factory::EventFactory};
use ruma::{OwnedEventId, RoomId, room_id, user_id};

use super::{
    RoomEventCache,
    pagination::{
        RoomTimelineGapProjectionId, RoomTimelineGapRepairBudget, RoomTimelineGapRepairOutcome,
    },
    stored_gap::{RoomStoredGap, RoomStoredGapOutcome, RoomStoredGapTransition},
};
use crate::{
    Client,
    event_cache::HistoryPaginationCounts,
    test_utils::mocks::{MatrixMockServer, RoomMessagesResponseTemplate},
};

fn test_room_id() -> &'static RoomId {
    room_id!("!stored-gap:example.invalid")
}

/// What the store holds, oldest first: `Ok(number)` for an event, `Err(token)`
/// for a gap.
type Stored = Vec<Result<usize, String>>;

struct Fixture {
    server: MatrixMockServer,
    store: Arc<MemoryStore>,
    client: Client,
}

fn event_id(n: usize) -> OwnedEventId {
    OwnedEventId::try_from(format!("$e{n}:example.invalid")).unwrap()
}

fn event(n: usize) -> Event {
    EventFactory::new()
        .room(test_room_id())
        .sender(user_id!("@peer:example.invalid"))
        .text_msg(format!("synthetic {n}"))
        .event_id(event_id(n))
        .into_event()
}

fn gap(token: &str) -> Result<usize, String> {
    Err(token.to_owned())
}

fn numbers(range: impl IntoIterator<Item = usize>) -> Stored {
    range.into_iter().map(Ok).collect()
}

impl Fixture {
    async fn new() -> Self {
        let server = MatrixMockServer::new().await;
        let store = Arc::new(MemoryStore::new());
        let client = Self::client(&server, store.clone()).await;
        Self { server, store, client }
    }

    async fn client(server: &MatrixMockServer, store: Arc<MemoryStore>) -> Client {
        let client = server
            .client_builder()
            .on_builder(|builder| {
                builder.store_config(
                    StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                        .event_cache_store(store),
                )
            })
            .build()
            .await;
        client.event_cache().unwrap().set_unload_unretained_room_history(true).await.unwrap();
        client.base_client().get_or_create_room(test_room_id(), RoomState::Joined);
        client
    }

    async fn sync(&self, prev_batch: Option<&str>, events: impl IntoIterator<Item = usize>) {
        let mut updates = RoomUpdates::default();
        updates.joined.insert(
            test_room_id().to_owned(),
            JoinedRoomUpdate {
                timeline: Timeline {
                    limited: prev_batch.is_some(),
                    prev_batch: prev_batch.map(ToOwned::to_owned),
                    events: events.into_iter().map(event).collect(),
                },
                ..Default::default()
            },
        );
        self.client.event_cache().unwrap().handle_room_updates(updates).await.unwrap();
    }

    /// The server answers `from` with `events` (newest first) and `end`.
    async fn answer(&self, from: &str, events: &[usize], end: Option<&str>) {
        let mut response = RoomMessagesResponseTemplate::default().events(
            events.iter().map(|n| event(*n).raw().clone().cast_unchecked()).collect::<Vec<_>>(),
        );
        if let Some(end) = end {
            response = response.end_token(end);
        }
        self.server.mock_room_messages().match_from(from).ok(response).mount().await;
    }

    async fn requests(&self) -> usize {
        self.server.server().received_requests().await.unwrap().len()
    }

    async fn room(&self) -> RoomEventCache {
        self.client.event_cache().unwrap().room(test_room_id()).await.unwrap().0
    }

    async fn chunks(&self) -> Vec<matrix_sdk_base::linked_chunk::RawChunk<Event, Gap>> {
        use matrix_sdk_base::event_cache::store::EventCacheStore as _;
        let chunks = self.store.load_all_chunks(LinkedChunkId::Room(test_room_id())).await.unwrap();
        super::pagination::order_persisted_chunks(chunks).unwrap()
    }

    async fn stored(&self) -> Stored {
        let mut stored = Vec::new();
        for chunk in self.chunks().await {
            match chunk.content {
                ChunkContent::Gap(gap) => stored.push(Err(gap.token)),
                ChunkContent::Items(events) => stored.extend(events.iter().map(|event| {
                    let id = event.event_id().unwrap().to_string();
                    Ok(id[2..].split(':').next().unwrap().parse().unwrap())
                })),
            }
        }
        stored
    }

    /// The most recent gap, or the one with `token`.
    async fn gap(&self, token: Option<&str>) -> RoomStoredGap {
        self.chunks()
            .await
            .iter()
            .rev()
            .filter(|chunk| match &chunk.content {
                ChunkContent::Gap(gap) => token.is_none_or(|token| gap.token == token),
                ChunkContent::Items(_) => false,
            })
            .find_map(RoomStoredGap::from_chunk)
            .unwrap()
    }

    async fn resolve(&self) -> RoomStoredGapOutcome {
        let gap = self.gap(None).await;
        self.room().await.pagination().resolve_stored_gap(&gap, 200).await.unwrap()
    }

    /// The room as an ordinary pagination of a new client on the same store
    /// shows it, without a request.
    async fn assert_reloads_as(&self, expected: std::ops::Range<usize>) {
        let server = MatrixMockServer::new().await;
        let client = Self::client(&server, self.store.clone()).await;
        let (room, _handles) = client.event_cache().unwrap().room(test_room_id()).await.unwrap();
        let (_, _subscriber) = room.subscribe().await.unwrap();
        while !room.pagination().run_backwards_once(100).await.unwrap().reached_start {}
        let events = room.events().await.unwrap();
        let ids = events.iter().map(|event| event.event_id().unwrap().to_owned());
        assert_eq!(ids.collect::<Vec<_>>(), expected.map(event_id).collect::<Vec<_>>());
    }
}

/// `older` below a gap `g`, `newer` above it, and nothing in memory.
async fn gapped(older: std::ops::Range<usize>, newer: std::ops::Range<usize>) -> Fixture {
    let fixture = Fixture::new().await;
    fixture.sync(None, older).await;
    fixture.sync(Some("g"), newer).await;
    fixture
}

#[async_test]
async fn test_new_events_take_the_place_of_a_gap_far_above_which_nothing_is_loaded() {
    let fixture = gapped(0..10, 400..900).await;
    let answer = (10..400).rev().collect::<Vec<_>>();
    fixture.answer("g", &answer[..200], Some("h")).await;
    fixture.answer("h", &answer[200..], Some("i")).await;
    fixture.answer("i", &[9, 8, 7], Some("j")).await;

    let first = fixture.resolve().await;
    assert_eq!(first.transition, RoomStoredGapTransition::Advanced);
    assert_eq!(
        first.counts,
        HistoryPaginationCounts {
            attempts: 1,
            server_requests: 1,
            server_events: 200,
            new_events: 200,
            token_moved: 1,
            gap_advanced: 1,
            ..Default::default()
        }
    );
    let mut expected = numbers(0..10);
    expected.push(gap("h"));
    expected.extend(numbers(200..900));
    assert_eq!(fixture.stored().await, expected);

    assert_eq!(fixture.resolve().await.transition, RoomStoredGapTransition::Advanced);
    // Known events from below the gap: the history is continuous.
    let last = fixture.resolve().await;
    assert_eq!(last.transition, RoomStoredGapTransition::Closed);
    assert_eq!((last.counts.duplicate_events, last.counts.new_events), (3, 0));
    assert_eq!(fixture.stored().await, numbers(0..900));

    let memory = fixture.client.event_cache().unwrap().memory_diagnostics().await;
    assert_eq!((memory.events, memory.unloaded_rooms), (0, 1), "nothing stays in memory");
    // Sync goes on with identifiers of its own.
    fixture.sync(None, 900..1_200).await;
    assert_eq!(fixture.stored().await, numbers(0..1_200));
    fixture.assert_reloads_as(0..1_200).await;
}

#[async_test]
async fn test_an_answer_that_overlaps_the_history_below_keeps_every_event_once() {
    let fixture = gapped(0..300, 310..700).await;
    fixture.answer("g", &(290..310).rev().collect::<Vec<_>>(), Some("h")).await;
    fixture.answer("h", &[289, 288], Some("i")).await;
    let outcome = fixture.resolve().await;
    assert_eq!(outcome.transition, RoomStoredGapTransition::Advanced);
    assert_eq!((outcome.counts.duplicate_events, outcome.counts.new_events), (10, 10));
    assert_eq!(fixture.resolve().await.transition, RoomStoredGapTransition::Closed);
    assert_eq!(fixture.stored().await, numbers(0..700));
    fixture.assert_reloads_as(0..700).await;
}

#[async_test]
async fn test_empty_answers() {
    let fixture = gapped(0..10, 20..400).await;
    let before = fixture.stored().await;
    fixture.answer("g", &[], Some("g")).await;
    let outcome = fixture.resolve().await;
    assert_eq!(outcome.transition, RoomStoredGapTransition::Unchanged);
    assert_eq!((outcome.counts.token_unmoved, outcome.counts.gap_unchanged), (1, 1));
    assert_eq!(fixture.stored().await, before);

    let fixture = gapped(0..10, 20..400).await;
    fixture.answer("g", &[], Some("h")).await;
    fixture.answer("h", &[], None).await;
    let outcome = fixture.resolve().await;
    assert_eq!(outcome.transition, RoomStoredGapTransition::Advanced);
    assert_eq!((outcome.counts.token_moved, outcome.counts.gap_advanced), (1, 1));
    assert_eq!(fixture.stored().await[10], gap("h"));
    let outcome = fixture.resolve().await;
    assert_eq!(outcome.transition, RoomStoredGapTransition::Closed);
    assert_eq!((outcome.counts.token_ended, outcome.counts.gap_closed), (1, 1));
}

#[async_test]
async fn test_known_events_from_above_the_gap_do_not_close_it() {
    let fixture = gapped(0..10, 20..400).await;
    fixture.answer("g", &[25, 24], Some("h")).await;
    fixture.answer("h", &[26], Some("h")).await;
    let outcome = fixture.resolve().await;
    assert_eq!(outcome.transition, RoomStoredGapTransition::Advanced);
    let mut expected = numbers(0..10);
    expected.push(gap("h"));
    expected.extend(numbers(20..400));
    assert_eq!(fixture.stored().await, expected, "and do not move");

    let outcome = fixture.resolve().await;
    assert_eq!(outcome.transition, RoomStoredGapTransition::Unchanged);
    assert_eq!(fixture.stored().await, expected);
}

#[async_test]
async fn test_a_failed_request_and_a_reset_write_nothing() {
    let fixture = gapped(0..10, 20..400).await;
    let before = fixture.stored().await;
    let failing = fixture.server.mock_room_messages().error500().mount_as_scoped().await;
    let outcome = fixture.resolve().await;
    assert_eq!(outcome.transition, RoomStoredGapTransition::RequestFailed);
    assert_eq!((outcome.counts.server_requests, outcome.counts.server_failures), (1, 1));
    assert_eq!(fixture.stored().await, before);
    drop(failing);

    // The room is reset while the request is under way.
    fixture
        .server
        .mock_room_messages()
        .match_from("g")
        .with_delay(std::time::Duration::from_millis(500))
        .ok(RoomMessagesResponseTemplate::default().events(vec![
            event(19).raw().clone().cast_unchecked::<ruma::events::AnyTimelineEvent>(),
        ]))
        .mount()
        .await;
    let stored_gap = fixture.gap(None).await;
    let pagination = fixture.room().await.pagination();
    let requests = fixture.requests().await;
    let (outcome, ()) =
        futures_util::future::join(pagination.resolve_stored_gap(&stored_gap, 200), async {
            while fixture.requests().await == requests {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            fixture.client.event_cache().unwrap().clear_all_rooms().await.unwrap();
            fixture.sync(None, 500..510).await;
        })
        .await;
    let outcome = outcome.unwrap();
    assert_eq!(outcome.transition, RoomStoredGapTransition::Stale);
    assert_eq!((outcome.counts.server_requests, outcome.counts.gap_invalidated), (1, 1));
    assert_eq!(fixture.stored().await, numbers(500..510));

    // A gap that is known to be gone is not asked for.
    let outcome = pagination.resolve_stored_gap(&stored_gap, 200).await.unwrap();
    assert_eq!(outcome.transition, RoomStoredGapTransition::Stale);
    assert_eq!(outcome.counts.server_requests, 0);
}

#[async_test]
async fn test_a_cancelled_request_does_not_hold_up_the_next_pagination() {
    let fixture = gapped(0..10, 20..60).await;
    let slow = fixture
        .server
        .mock_room_messages()
        .match_from("g")
        .with_delay(std::time::Duration::from_secs(60))
        .ok(RoomMessagesResponseTemplate::default())
        .mount_as_scoped()
        .await;
    let before = fixture.stored().await;
    let stored_gap = fixture.gap(None).await;
    let pagination = fixture.room().await.pagination();
    let requests = fixture.requests().await;
    tokio::select! {
        _ = pagination.resolve_stored_gap(&stored_gap, 200) => panic!("the server is slow"),
        _ = async {
            while fixture.requests().await == requests {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        } => {}
    }
    assert_eq!(fixture.stored().await, before);
    drop(slow);

    fixture.answer("g", &[19], None).await;
    let limit = std::time::Duration::from_secs(20);
    let outcome = tokio::time::timeout(limit, fixture.resolve()).await.unwrap();
    assert_eq!(outcome.transition, RoomStoredGapTransition::Closed);
}

#[async_test]
async fn test_a_displayed_room_sees_the_change() {
    // The gap is right above the loaded chunk, then loaded itself.
    for loaded in [false, true] {
        let fixture = gapped(0..10, 20..60).await;
        let room = fixture.room().await;
        let (events, _subscriber) = room.subscribe().await.unwrap();
        assert_eq!(events.len(), 40);
        if loaded {
            fixture.answer("g", &[19], Some("h")).await;
            room.pagination().run_backwards_once(100).await.unwrap();
        }
        let from = if loaded { "h" } else { "g" };
        // Event 30 is loaded, and the server has it below the gap.
        fixture.answer(from, &[18, 17, 30], Some("z")).await;
        assert_eq!(fixture.resolve().await.transition, RoomStoredGapTransition::Advanced);

        let mut expected = vec![30, 17, 18];
        expected.extend(loaded.then_some(19));
        expected.extend((20..60).filter(|n| *n != 30));
        let events = room.events().await.unwrap();
        let ids = events.iter().map(|event| event.event_id().unwrap().to_owned());
        assert_eq!(
            ids.collect::<Vec<_>>(),
            expected.iter().copied().map(event_id).collect::<Vec<_>>()
        );
        let mut stored = numbers(0..10);
        stored.push(gap("z"));
        stored.extend(numbers(expected));
        assert_eq!(fixture.stored().await, stored);
    }
}

#[async_test]
async fn test_a_loaded_duplicate_moves_below_a_gap_that_is_not_loaded() {
    let fixture = gapped(0..10, 20..400).await;
    let room = fixture.room().await;
    let (events, _subscriber) = room.subscribe().await.unwrap();
    let newest = events.len();
    assert!(newest < 128);
    fixture.answer("g", &[19, 399], Some("h")).await;
    assert_eq!(fixture.resolve().await.transition, RoomStoredGapTransition::Advanced);
    let mut expected = numbers(0..10);
    expected.push(gap("h"));
    expected.extend(numbers([399, 19]));
    expected.extend(numbers(20..399));
    assert_eq!(fixture.stored().await, expected);
    assert_eq!(room.events().await.unwrap().len(), newest - 1);
}

#[async_test]
async fn test_adjacent_gaps_are_resolved_one_by_one() {
    const GAPS: usize = 1_100;
    let fixture = Fixture::new().await;
    fixture.sync(None, 0..10).await;
    // Limited updates without an event to keep.
    for n in 0..GAPS {
        fixture.sync(Some(&format!("g{n}")), []).await;
    }
    fixture.sync(None, 20..300).await;

    let activity = fixture.client.event_cache().unwrap().history_activity();
    let [room] = activity.rooms.as_slice() else { panic!("one room: {activity:?}") };
    assert_eq!(
        (room.sync_gaps, room.sync_gaps_without_events, room.sync_adjacent_gaps),
        (GAPS as u64, GAPS as u64, GAPS as u64 - 1)
    );

    fixture
        .server
        .mock_room_messages()
        .ok(RoomMessagesResponseTemplate::default()
            .events(vec![event(9).raw().clone().cast_unchecked::<ruma::events::AnyTimelineEvent>()])
            .end_token("older"))
        .mount()
        .await;
    // The chunk above the gaps stays, so each one is a single read away.
    let chunks = fixture.chunks().await;
    let above =
        chunks.iter().rposition(|chunk| matches!(chunk.content, ChunkContent::Gap(_))).unwrap() + 1;
    let above = chunks[above].identifier;
    let pagination = fixture.room().await.pagination();
    for left in (0..GAPS).rev() {
        use matrix_sdk_base::event_cache::store::EventCacheStore as _;
        let gap = fixture
            .store
            .load_previous_chunk(LinkedChunkId::Room(test_room_id()), above)
            .await
            .unwrap()
            .unwrap();
        let gap = RoomStoredGap::from_chunk(&gap).unwrap();
        let outcome = pagination.resolve_stored_gap(&gap, 200).await.unwrap();
        assert_eq!(outcome.transition, RoomStoredGapTransition::Closed);
        if left % 100 == 0 {
            assert_eq!(fixture.stored().await.len(), 290 + left, "only one gap closes");
        }
    }
    let mut expected = numbers(0..10);
    expected.extend(numbers(20..300));
    assert_eq!(fixture.stored().await, expected);
}

#[async_test]
async fn test_targeted_repair_advances_a_gap_that_is_followed_by_a_gap() {
    let fixture = Fixture::new().await;
    fixture.sync(None, 0..10).await;
    fixture.sync(Some("a"), []).await;
    fixture.sync(Some("b"), 20..30).await;
    fixture.answer("a", &[], Some("older")).await;
    let room = fixture.room().await;
    let (_events, _subscriber) = room.subscribe().await.unwrap();
    let inspection = room.pagination().inspect_timeline_gaps().await.unwrap();
    let result = room
        .pagination()
        .repair_timeline_gap_with_projection(
            &inspection.gaps[0],
            RoomTimelineGapRepairBudget { event_limit: 20, cached_chunk_limit: 10 },
            RoomTimelineGapProjectionId { actor_generation: 1, repair_generation: 1 },
        )
        .await
        .unwrap();
    assert_eq!(result.outcome, RoomTimelineGapRepairOutcome::Progress { events: 0 });
    let mut expected = numbers(0..10);
    expected.extend([gap("older"), gap("b")]);
    expected.extend(numbers(20..30));
    assert_eq!(fixture.stored().await, expected);
}

#[async_test]
async fn test_ordinary_paginations_are_counted_per_room() {
    let fixture = gapped(0..10, 20..400).await;
    fixture.answer("g", &[19, 9], Some("h")).await;
    fixture.answer("h", &[8], Some("i")).await;
    let room = fixture.room().await;
    let (_, subscriber) = room.subscribe().await.unwrap();
    for _ in 0..3 {
        room.pagination().run_backwards_once(20).await.unwrap();
    }
    let counts = || fixture.client.event_cache().unwrap().history_activity().rooms[0].room;
    let first = counts();
    assert_eq!(
        (first.attempts, first.server_requests, first.stored_events),
        (3, 1, 20 + 380 - 20 - 124),
        "{first:?}"
    );
    assert_eq!((first.duplicate_events, first.new_events), (1, 1));
    assert_eq!((first.gap_advanced, first.token_moved, first.repeated_walks), (1, 1, 0));

    // The room leaves memory, and the next pagination reads the same again.
    drop(subscriber);
    fixture.client.event_cache().unwrap().unload_unretained_room_histories().await.unwrap();
    let (_, _subscriber) = room.subscribe().await.unwrap();
    room.pagination().run_backwards_once(20).await.unwrap();
    assert_eq!(counts().repeated_walks, 1, "{:?}", counts());
}
