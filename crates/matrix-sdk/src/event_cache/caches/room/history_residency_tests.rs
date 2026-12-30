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
//
// Modified for the Koushi desktop fork (#2614 resident-history unload); see
// docs/upstream/matrix-rust-sdk-feedback.md in the Koushi repository.

//! Koushi #2614: room-timeline history the embedder does not retain is
//! unloaded from memory (including the last chunk) and rehydrated from the
//! store on the next write access.

use std::{sync::Arc, time::Duration};

use matrix_sdk_base::{
    RoomState,
    event_cache::store::MemoryStore,
    store::StoreConfig,
    sync::{JoinedRoomUpdate, RoomUpdates, Timeline},
};
use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
use matrix_sdk_test::{async_test, event_factory::EventFactory};
use ruma::{
    OwnedEventId, OwnedRoomId,
    events::{AnyRoomAccountDataEvent, AnySyncEphemeralRoomEvent},
    serde::Raw,
    user_id,
};
use serde_json::json;

use crate::{
    Client,
    test_utils::{
        client::MockClientBuilder,
        mocks::{MatrixMockServer, RoomMessagesResponseTemplate},
    },
};

async fn client_with_store() -> Client {
    client_on_store(Arc::new(MemoryStore::new())).await
}

async fn client_on_store(event_cache_store: Arc<MemoryStore>) -> Client {
    MockClientBuilder::new(None)
        .on_builder(move |builder| {
            builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::multi_process("history-residency"))
                    .event_cache_store(event_cache_store),
            )
        })
        .build()
        .await
}

fn room(index: usize) -> OwnedRoomId {
    OwnedRoomId::try_from(format!("!residency{index}:example.invalid")).unwrap()
}

fn event_id(room: usize, index: usize) -> OwnedEventId {
    OwnedEventId::try_from(format!("$r{room}e{index}:example.invalid")).unwrap()
}

/// Deliver `count` new events by sync to every room in `rooms`, as one
/// sync response, with a limited timeline the first time.
async fn sync_rooms(client: &Client, rooms: &[usize], first: usize, count: usize, limited: bool) {
    let mut updates = RoomUpdates::default();
    for &index in rooms {
        let room_id = room(index);
        let f = EventFactory::new().room(&room_id).sender(user_id!("@peer:example.invalid"));
        let events = (first..first + count)
            .map(|n| f.text_msg(format!("synthetic {n}")).event_id(event_id(index, n)).into_event())
            .collect();
        updates.joined.insert(
            room_id,
            JoinedRoomUpdate {
                timeline: Timeline {
                    limited,
                    prev_batch: limited.then(|| format!("prev-{index}")),
                    events,
                },
                ..Default::default()
            },
        );
    }
    client.event_cache().unwrap().handle_room_updates(updates).await.unwrap();
}

fn join(client: &Client, rooms: &[usize]) {
    for &index in rooms {
        client.base_client().get_or_create_room(&room(index), RoomState::Joined);
    }
}

#[async_test]
async fn test_never_subscribed_rooms_keep_their_tail_without_the_policy() {
    // Upstream behaviour (policy disabled): a room that only ever received
    // sync keeps its last chunk resident with no subscriber to drop.
    let client = client_with_store().await;
    let rooms: Vec<usize> = (0..8).collect();
    join(&client, &rooms);
    sync_rooms(&client, &rooms, 0, 3, true).await;

    let diagnostics = client.event_cache().unwrap().memory_diagnostics().await;
    assert_eq!(diagnostics.zero_subscriber_rooms_with_events, 8);
    assert_eq!(diagnostics.unretained_idle_rooms_with_events, 8);
    assert_eq!(diagnostics.unloaded_rooms, 0);
}

#[async_test]
async fn test_unretained_rooms_hold_no_payload_after_sync_and_restore_from_store() {
    let client = client_with_store().await;
    let event_cache = client.event_cache().unwrap();
    event_cache.set_unload_unretained_room_history(true).await.unwrap();
    let rooms: Vec<usize> = (0..120).collect();
    join(&client, &rooms);

    sync_rooms(&client, &rooms, 0, 3, true).await;
    let diagnostics = event_cache.memory_diagnostics().await;
    assert_eq!(diagnostics.rooms, 120);
    assert_eq!(diagnostics.events, 0, "{diagnostics:?}");
    assert_eq!(diagnostics.unloaded_rooms, 120);
    assert_eq!(diagnostics.unretained_rooms_with_events, 0);

    // Fresh traffic rehydrates transiently, then unloads again.
    sync_rooms(&client, &rooms, 3, 2, false).await;
    let diagnostics = event_cache.memory_diagnostics().await;
    assert_eq!(diagnostics.events, 0, "{diagnostics:?}");
    assert_eq!(diagnostics.history_rehydrations, 120);

    // The store keeps everything: a subscriber sees the persisted tail, with
    // the fresh events appended after the first ones.
    let (cache, _drop) = event_cache.room(&room(7)).await.unwrap();
    let (events, subscriber) = cache.subscribe().await.unwrap();
    let ids: Vec<_> = events.iter().filter_map(|event| event.event_id()).collect();
    let expected: Vec<_> = (0..5).map(|n| event_id(7, n)).collect();
    assert_eq!(ids, expected);

    // A finder for the latest event reads the persisted tail of an unloaded
    // room without making it resident.
    let (other, _drop) = event_cache.room(&room(8)).await.unwrap();
    let latest = other
        .rfind_map_event_until_gap_by(4, |event| event.event_id().map(ToOwned::to_owned))
        .await
        .unwrap();
    assert!(
        matches!(&latest, super::RFindMapOutcome::Found(id) if *id == event_id(8, 4)),
        "{latest:?}"
    );
    assert_eq!(event_cache.memory_diagnostics().await.events, 5);

    // Dropping the last subscriber of an unretained room unloads it again,
    // including the last chunk.
    drop(subscriber);
    wait_for_events(&client, 0).await;
}

#[async_test]
async fn test_retained_rooms_keep_their_tail_and_release_unloads() {
    let client = client_with_store().await;
    let event_cache = client.event_cache().unwrap();
    event_cache.set_unload_unretained_room_history(true).await.unwrap();
    let rooms: Vec<usize> = (0..4).collect();
    join(&client, &rooms);
    sync_rooms(&client, &rooms, 0, 3, true).await;

    assert!(!event_cache.set_room_history_retained(&room(1), true).await.unwrap());
    // A retained room rehydrates on its next write and then stays resident.
    sync_rooms(&client, &rooms, 3, 1, false).await;
    let diagnostics = event_cache.memory_diagnostics().await;
    assert_eq!(diagnostics.retained_rooms, 1);
    assert_eq!(diagnostics.events, 4, "{diagnostics:?}");
    assert_eq!(diagnostics.unretained_rooms_with_events, 0);

    // Releasing it unloads it immediately.
    assert!(event_cache.set_room_history_retained(&room(1), false).await.unwrap());
    assert_eq!(event_cache.memory_diagnostics().await.events, 0);
}

#[async_test]
async fn test_enabling_the_policy_unloads_existing_idle_rooms_only() {
    let client = client_with_store().await;
    let event_cache = client.event_cache().unwrap();
    let rooms: Vec<usize> = (0..3).collect();
    join(&client, &rooms);
    sync_rooms(&client, &rooms, 0, 2, true).await;

    let (cache, _drop) = event_cache.room(&room(0)).await.unwrap();
    let (_events, subscriber) = cache.subscribe().await.unwrap();
    assert_eq!(event_cache.set_unload_unretained_room_history(true).await.unwrap(), 2);
    let diagnostics = event_cache.memory_diagnostics().await;
    assert_eq!(diagnostics.events, 2, "a subscribed room keeps its working set");
    assert_eq!(diagnostics.unretained_idle_rooms_with_events, 0);
    drop(subscriber);
    wait_for_events(&client, 0).await;

    // Disabling it unloads nothing more and lets rooms load again.
    assert_eq!(event_cache.set_unload_unretained_room_history(false).await.unwrap(), 0);
    sync_rooms(&client, &rooms, 2, 1, false).await;
    assert_eq!(event_cache.memory_diagnostics().await.events, 9);
}

#[async_test]
async fn test_last_subscriber_drop_preserves_pinned_pagination_position() {
    let server = MatrixMockServer::new().await;
    let client = server.client_builder().build().await;
    let event_cache = client.event_cache().unwrap();
    event_cache.set_unload_unretained_room_history(true).await.unwrap();
    join(&client, &[0]);
    sync_rooms(&client, &[0], 2, 1, true).await;
    let room_id = room(0);
    let (cache, _handles) = event_cache.room(&room_id).await.unwrap();
    let (_, subscriber) = cache.subscribe().await.unwrap();
    assert!(event_cache.pin_room_history(&room_id).await.unwrap());

    let f = EventFactory::new().room(&room_id).sender(user_id!("@peer:example.invalid"));
    for (from, index, end) in [("prev-0", 1, Some("page-2")), ("page-2", 0, None)] {
        let mut response = RoomMessagesResponseTemplate::default()
            .events(vec![f.text_msg("older").event_id(event_id(0, index))]);
        response.end = end.map(str::to_owned);
        server.mock_room_messages().match_from(from).ok(response).mock_once().mount().await;
    }

    let page = cache.pagination().run_backwards_once(1).await.unwrap();
    assert_eq!(page.events[0].event_id(), Some(event_id(0, 1).as_ref()));
    drop(subscriber);
    // Run the same shrink operation as the drop-notification task, without
    // relying on that task being scheduled before the next pagination call.
    assert!(
        cache
            .state()
            .write()
            .await
            .unwrap()
            .auto_shrink_if_no_subscribers()
            .await
            .unwrap()
            .is_none()
    );
    let page = cache.pagination().run_backwards_once(1).await.unwrap();
    assert_eq!(page.events[0].event_id(), Some(event_id(0, 0).as_ref()));
    assert!(event_cache.unpin_room_history(&room_id).await.unwrap());
}

#[async_test]
async fn test_a_pinned_room_survives_sync_updates_and_the_last_unpin_unloads() {
    let client = client_with_store().await;
    let event_cache = client.event_cache().unwrap();
    event_cache.set_unload_unretained_room_history(true).await.unwrap();
    let rooms: Vec<usize> = (0..2).collect();
    join(&client, &rooms);
    sync_rooms(&client, &rooms, 0, 3, true).await;
    assert_eq!(event_cache.memory_diagnostics().await.events, 0);

    // Background back-pagination pins room 0 (twice: pins are counted). A
    // sync update rehydrates it and does not unload it again.
    let (_cache, _drop) = event_cache.room(&room(0)).await.unwrap();
    assert!(event_cache.pin_room_history(&room(0)).await.unwrap());
    assert!(event_cache.pin_room_history(&room(0)).await.unwrap());
    sync_rooms(&client, &rooms, 3, 1, false).await;
    let diagnostics = event_cache.memory_diagnostics().await;
    assert_eq!(diagnostics.pinned_rooms, 1, "{diagnostics:?}");
    assert_eq!(diagnostics.events, 4, "{diagnostics:?}");
    assert_eq!(diagnostics.pinned_events, 4, "{diagnostics:?}");
    assert_eq!(diagnostics.unretained_rooms_with_events, 0, "pins are not leaks");
    assert_eq!(event_cache.unload_unretained_room_histories().await.unwrap(), 0);

    // The first unpin keeps it; the last one unloads it now.
    event_cache.unpin_room_history(&room(0)).await.unwrap();
    assert_eq!(event_cache.memory_diagnostics().await.events, 4);
    event_cache.unpin_room_history(&room(0)).await.unwrap();
    let diagnostics = event_cache.memory_diagnostics().await;
    assert_eq!(diagnostics.events, 0, "{diagnostics:?}");
    assert_eq!(diagnostics.pinned_rooms, 0);
}

#[async_test]
async fn test_ignored_updates_do_not_rehydrate_an_unloaded_room() {
    let client = client_with_store().await;
    let event_cache = client.event_cache().unwrap();
    event_cache.set_unload_unretained_room_history(true).await.unwrap();
    join(&client, &[0]);
    sync_rooms(&client, &[0], 0, 3, true).await;
    let setup = event_cache.memory_diagnostics().await;
    assert_eq!(setup.events, 0, "{setup:?}");
    assert_eq!(setup.unloaded_rooms, 1, "{setup:?}");
    assert_eq!(setup.history_rehydrations, 0, "{setup:?}");

    let room_id = room(0);
    let peer = user_id!("@peer:example.invalid");

    // Typing alone is delivered as a joined update with no own receipt.
    let typing: Raw<AnySyncEphemeralRoomEvent> =
        Raw::new(&json!({"type": "m.typing", "content": {"user_ids": [peer]}}))
            .unwrap()
            .cast_unchecked();
    let mut updates = RoomUpdates::default();
    updates.joined.insert(
        room_id.clone(),
        JoinedRoomUpdate { ephemeral: vec![typing], ..Default::default() },
    );
    event_cache.handle_room_updates(updates).await.unwrap();
    let after_typing = event_cache.memory_diagnostics().await;
    assert_eq!(after_typing.history_rehydrations, 0, "{after_typing:?}");
    assert_eq!(after_typing.events, 0, "{after_typing:?}");

    // Account data alone does not need writable history.
    let account_data: Raw<AnyRoomAccountDataEvent> =
        Raw::new(&json!({"type": "m.fully_read", "content": {"event_id": event_id(0, 1)}}))
            .unwrap()
            .cast_unchecked();
    let mut updates = RoomUpdates::default();
    updates.joined.insert(
        room_id.clone(),
        JoinedRoomUpdate { account_data: vec![account_data], ..Default::default() },
    );
    event_cache.handle_room_updates(updates).await.unwrap();
    assert_eq!(event_cache.memory_diagnostics().await.history_rehydrations, 0);

    // Another user's receipt is broadcast, not applied to the unread counts.
    let receipt: Raw<AnySyncEphemeralRoomEvent> = Raw::new(&json!({
        "type": "m.receipt",
        "content": { event_id(0, 1).to_string(): {"m.read": {peer: {"ts": 1}}} },
    }))
    .unwrap()
    .cast_unchecked();
    let mut updates = RoomUpdates::default();
    updates.joined.insert(
        room_id.clone(),
        JoinedRoomUpdate { ephemeral: vec![receipt], ..Default::default() },
    );
    event_cache.handle_room_updates(updates).await.unwrap();
    assert_eq!(event_cache.memory_diagnostics().await.history_rehydrations, 0);

    // An own receipt still reloads the tail to recompute the unread counts.
    let own = client.user_id().unwrap().to_owned();
    let own_receipt: Raw<AnySyncEphemeralRoomEvent> = Raw::new(&json!({
        "type": "m.receipt",
        "content": { event_id(0, 1).to_string(): {"m.read": {own: {"ts": 2}}} },
    }))
    .unwrap()
    .cast_unchecked();
    let mut updates = RoomUpdates::default();
    updates.joined.insert(
        room_id.clone(),
        JoinedRoomUpdate { ephemeral: vec![own_receipt], ..Default::default() },
    );
    event_cache.handle_room_updates(updates).await.unwrap();
    let after_own_receipt = event_cache.memory_diagnostics().await;
    assert_eq!(after_own_receipt.history_rehydrations, 1, "{after_own_receipt:?}");
    assert_eq!(after_own_receipt.events, 0, "{after_own_receipt:?}");

    // A real timeline append reloads the tail again.
    let f = EventFactory::new().room(&room_id).sender(peer);
    let append = f.text_msg("real append").event_id(event_id(0, 3)).into_event();
    let mut updates = RoomUpdates::default();
    updates.joined.insert(
        room_id,
        JoinedRoomUpdate {
            timeline: Timeline { limited: false, prev_batch: None, events: vec![append] },
            ..Default::default()
        },
    );
    event_cache.handle_room_updates(updates).await.unwrap();
    let after_append = event_cache.memory_diagnostics().await;
    assert_eq!(after_append.history_rehydrations, 2, "{after_append:?}");
    assert_eq!(after_append.events, 0, "{after_append:?}");
}

async fn wait_for_events(client: &Client, expected: u64) {
    let event_cache = client.event_cache().unwrap();
    for _ in 0..200 {
        if event_cache.memory_diagnostics().await.events == expected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!(
        "resident events never reached {expected}: {:?}",
        event_cache.memory_diagnostics().await
    );
}

#[async_test]
async fn test_redaction_synced_to_an_unloaded_room_is_persisted() {
    let client = client_with_store().await;
    let event_cache = client.event_cache().unwrap();
    event_cache.set_unload_unretained_room_history(true).await.unwrap();
    join(&client, &[0]);
    sync_rooms(&client, &[0], 0, 3, true).await;
    assert_eq!(event_cache.memory_diagnostics().await.events, 0);

    // A redaction arrives by sync while the room is unloaded.
    let room_id = room(0);
    let f = EventFactory::new().room(&room_id).sender(user_id!("@peer:example.invalid"));
    let redaction = f
        .redaction(event_id(0, 1))
        .event_id(OwnedEventId::try_from("$redaction:example.invalid").unwrap())
        .into_event();
    let mut updates = RoomUpdates::default();
    updates.joined.insert(
        room_id.clone(),
        JoinedRoomUpdate {
            timeline: Timeline { limited: false, prev_batch: None, events: vec![redaction] },
            ..Default::default()
        },
    );
    event_cache.handle_room_updates(updates).await.unwrap();
    assert_eq!(event_cache.memory_diagnostics().await.events, 0, "unloaded again");

    // Restored from the store: the target is redacted, the others are intact.
    let (cache, _drop) = event_cache.room(&room_id).await.unwrap();
    let (events, _subscriber) = cache.subscribe().await.unwrap();
    let redacted: Vec<_> = events
        .iter()
        .filter(|event| event.raw().deserialize().is_ok_and(|event| event.is_redacted()))
        .filter_map(|event| event.event_id())
        .collect();
    assert_eq!(redacted, vec![event_id(0, 1)]);
    assert_eq!(events.len(), 4);
}

/// Deliver one sync batch to one room, optionally limited (a new gap and
/// chunk) and optionally sent by `sender`.
async fn sync_one(
    client: &Client,
    index: usize,
    first: usize,
    count: usize,
    limited: bool,
    sender: &ruma::UserId,
) {
    let room_id = room(index);
    let f = EventFactory::new().room(&room_id).sender(sender);
    let events = (first..first + count)
        .map(|n| f.text_msg(format!("synthetic {n}")).event_id(event_id(index, n)).into_event())
        .collect();
    let mut updates = RoomUpdates::default();
    updates.joined.insert(
        room_id,
        JoinedRoomUpdate {
            timeline: Timeline {
                limited,
                prev_batch: limited.then(|| format!("prev-{index}-{first}")),
                events,
            },
            ..Default::default()
        },
    );
    client.event_cache().unwrap().handle_room_updates(updates).await.unwrap();
}

#[async_test]
async fn test_unread_counts_survive_unloading_without_a_resident_receipt() {
    // Without any read receipt, the SDK counts the resident events. Unloading
    // leaves only the last stored chunk to rehydrate, so a recount must not
    // forget the unread events of earlier chunks: they stay counted, and
    // new live events add to them.
    let client = client_with_store().await;
    let event_cache = client.event_cache().unwrap();
    event_cache.set_unload_unretained_room_history(true).await.unwrap();
    join(&client, &[0]);
    let peer = user_id!("@peer:example.invalid");
    let unread = || client.get_room(&room(0)).unwrap().num_unread_messages();

    sync_one(&client, 0, 0, 1, true, peer).await;
    assert_eq!(unread(), 1);
    // A limited batch starts a new chunk after a gap.
    sync_one(&client, 0, 1, 1, true, peer).await;
    assert_eq!(unread(), 2);
    // The next batch rehydrates only the last chunk.
    sync_one(&client, 0, 2, 2, false, peer).await;
    assert_eq!(unread(), 4, "unread events of unloaded chunks were forgotten");
    assert_eq!(event_cache.memory_diagnostics().await.events, 0);

    // A resident (implicit) receipt makes the counts exact again.
    let own = client.user_id().unwrap().to_owned();
    sync_one(&client, 0, 4, 1, false, &own).await;
    assert_eq!(unread(), 0);
    sync_one(&client, 0, 5, 1, true, peer).await;
    sync_one(&client, 0, 6, 1, false, peer).await;
    assert_eq!(unread(), 2);
}

#[async_test]
async fn test_room_caches_created_after_a_restart_start_unloaded() {
    // A restart creates room caches lazily (room list, latest-event lookups)
    // from the persisted tail. With the policy enabled they must not keep
    // that tail resident until their next sync update.
    let store = Arc::new(MemoryStore::new());
    let rooms: Vec<usize> = (0..6).collect();
    {
        let client = client_on_store(store.clone()).await;
        join(&client, &rooms);
        sync_rooms(&client, &rooms, 0, 3, true).await;
        assert_eq!(client.event_cache().unwrap().memory_diagnostics().await.events, 18);
    }

    let client = client_on_store(store).await;
    let event_cache = client.event_cache().unwrap();
    event_cache.set_unload_unretained_room_history(true).await.unwrap();
    join(&client, &rooms);
    for &index in &rooms {
        let _ = event_cache.room(&room(index)).await.unwrap();
    }
    let diagnostics = event_cache.memory_diagnostics().await;
    assert_eq!(diagnostics.rooms, 6);
    assert_eq!(diagnostics.events, 0, "{diagnostics:?}");
    assert_eq!(diagnostics.unloaded_rooms, 6);

    // A retained room still gets its persisted tail on subscription.
    let (cache, _drop) = event_cache.room(&room(2)).await.unwrap();
    let (events, _subscriber) = cache.subscribe().await.unwrap();
    let ids: Vec<_> = events.iter().filter_map(|event| event.event_id()).collect();
    assert_eq!(ids, (0..3).map(|n| event_id(2, n)).collect::<Vec<_>>());
}
