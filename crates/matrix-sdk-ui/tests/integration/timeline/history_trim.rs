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

//! Koushi #2713: a live timeline follows a room whose oldest events leave
//! memory, and gets them back unchanged. Matrix desktop fork patch surface.

use std::time::Duration;

use matrix_sdk::{
    event_cache::{RoomHistoryTrimOptions, RoomHistoryTrimOutcome},
    test_utils::mocks::MatrixMockServer,
};
use matrix_sdk_test::{JoinedRoomBuilder, User, async_test, event_factory::EventFactory};
use matrix_sdk_ui::timeline::{RoomExt, Timeline};
use ruma::{OwnedEventId, events::room::message::RoomMessageEventContentWithoutRelation, room_id};
use tokio::time::{sleep, timeout};

const EVENTS: usize = 400;

fn event_id(index: usize) -> OwnedEventId {
    OwnedEventId::try_from(format!("$e{index}:example.org")).unwrap()
}

/// The identifiers of the event items, oldest first.
async fn event_items(timeline: &Timeline) -> Vec<OwnedEventId> {
    let items = timeline.items().await;
    items.iter().filter_map(|item| item.as_event()?.event_id().map(ToOwned::to_owned)).collect()
}

async fn wait_for_events(timeline: &Timeline, count: usize) {
    timeout(Duration::from_secs(10), async {
        while event_items(timeline).await.len() != count {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the timeline follows the event cache");
}

async fn body_and_reactions(timeline: &Timeline) -> (String, usize) {
    let item = timeline.item_by_event_id(&event_id(0)).await.expect("the first message");
    (item.content().as_message().unwrap().body().to_owned(), item.reactions().len())
}

#[async_test]
async fn test_trimmed_events_come_back_with_their_edits_and_reactions() {
    let room_id = room_id!("!trimmed:example.org");
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let room = server.sync_joined_room(&client, room_id).await;
    let timeline = room.timeline().await.unwrap();

    // The first message is edited right away, and gets a reaction much later.
    let f = EventFactory::new().room(room_id).sender(User::Alice);
    let mut events = (0..EVENTS)
        .map(|n| f.text_msg(format!("message {n}")).event_id(&event_id(n)).into_raw_sync())
        .collect::<Vec<_>>();
    events[1] = f
        .text_msg("* edited")
        .edit(&event_id(0), RoomMessageEventContentWithoutRelation::text_plain("edited"))
        .event_id(&event_id(1))
        .into_raw_sync();
    events[EVENTS - 1] = f
        .reaction(&event_id(0), "👍")
        .sender(User::Bob)
        .event_id(&event_id(EVENTS - 1))
        .into_raw_sync();
    server.sync_room(&client, JoinedRoomBuilder::new(room_id).add_timeline_bulk(events)).await;

    wait_for_events(&timeline, EVENTS - 2).await;
    while !timeline.paginate_backwards(20).await.unwrap() {}
    assert!(timeline.items().await[0].is_timeline_start());
    let before = event_items(&timeline).await;
    assert_eq!(body_and_reactions(&timeline).await, ("edited".to_owned(), 1));

    let (cache, _handles) = client.event_cache().unwrap().room(room_id).await.unwrap();
    let outcome = cache
        .trim_history(&RoomHistoryTrimOptions {
            trim_above_events: 300,
            keep_events: 100,
            max_estimated_bytes: usize::MAX,
            estimated_bytes_per_event: 0,
            estimated_bytes_per_json_byte: 0,
            keep_from: event_id(EVENTS - 1),
        })
        .await
        .unwrap();
    assert_eq!(outcome, RoomHistoryTrimOutcome::Trimmed { events: 256 });

    // The oldest item isn't the start of the room anymore.
    wait_for_events(&timeline, EVENTS - 256 - 1).await;
    let items = timeline.items().await;
    assert!(items.iter().all(|item| !item.is_timeline_start()));
    assert!(items[0].is_date_divider());

    // There is no mock for `/messages`: everything comes from the store.
    while !timeline.paginate_backwards(20).await.unwrap() {}
    wait_for_events(&timeline, EVENTS - 2).await;
    assert_eq!(event_items(&timeline).await, before);
    assert_eq!(body_and_reactions(&timeline).await, ("edited".to_owned(), 1));
    assert!(timeline.items().await[0].is_timeline_start());
}
