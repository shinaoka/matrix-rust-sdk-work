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

//! Koushi #2900: what becomes of sync updates that select a thread for a
//! receipt only, while the room's timeline has a `prev_batch` token.

use std::{collections::BTreeMap, sync::Arc};

use matrix_sdk_base::{
    ThreadingSupport,
    event_cache::store::MemoryStore,
    linked_chunk::{ChunkContent, LinkedChunkId},
    store::StoreConfig,
    sync::Timeline,
};
use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
use matrix_sdk_test::{JoinedRoomBuilder, async_test, event_factory::EventFactory};
use ruma::{
    EventId, OwnedEventId, RoomId, event_id,
    events::receipt::{ReceiptEventContent, ReceiptThread, ReceiptType},
    room_id, user_id,
};

use crate::{
    Client,
    event_cache::{
        ReceiptOnlyThreadCounts, RoomHistoryActivity,
        caches::read_receipts::MaybeReceiptEventContent,
    },
    test_utils::mocks::{MatrixMockServer, RoomRelationsResponseTemplate},
};

const INACTIVE: usize = 10;

fn test_room_id() -> &'static RoomId {
    room_id!("!thread-receipts:example.invalid")
}

fn inactive_root(n: usize) -> OwnedEventId {
    OwnedEventId::try_from(format!("$inactive{n}:example.invalid")).unwrap()
}

fn factory() -> EventFactory {
    EventFactory::new().room(test_room_id()).sender(user_id!("@peer:example.invalid"))
}

async fn client(server: &MatrixMockServer, store: Arc<MemoryStore>) -> Client {
    let client = server
        .client_builder()
        .on_builder(|builder| {
            builder
                .with_threading_support(ThreadingSupport::Enabled { with_subscriptions: false })
                .store_config(
                    StoreConfig::new(CrossProcessLockConfig::SingleProcess)
                        .event_cache_store(store),
                )
        })
        .build()
        .await;
    server.sync_joined_room(&client, test_room_id()).await;
    client
}

/// The gaps (by token) and the number of events a thread has in the store.
async fn stored(store: &MemoryStore, root: &EventId) -> (Vec<String>, usize) {
    use matrix_sdk_base::event_cache::store::EventCacheStore as _;

    let chunks = store.load_all_chunks(LinkedChunkId::Thread(test_room_id(), root)).await.unwrap();
    let mut gaps = Vec::new();
    let mut events = 0;
    for chunk in chunks {
        match chunk.content {
            ChunkContent::Gap(gap) => gaps.push(gap.token),
            ChunkContent::Items(items) => events += items.len(),
        }
    }
    (gaps, events)
}

fn activity(client: &Client) -> RoomHistoryActivity {
    let activity = client.event_cache().unwrap().history_activity();
    activity.rooms.into_iter().find(|row| row.room_id == test_room_id()).unwrap()
}

fn of_updates(updates: u64) -> ReceiptOnlyThreadCounts {
    ReceiptOnlyThreadCounts { updates, refreshed: updates, gaps_created: 0 }
}

/// The updates are processed in the background: wait for `updates` of them.
async fn processed(client: &Client, updates: u64) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while activity(client).thread_receipts.refreshed < updates {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{updates} expected: {:?}", activity(client).thread_receipts));
}

#[async_test]
async fn test_repeated_receipts_add_no_gap_to_inactive_threads() {
    let server = MatrixMockServer::new().await;
    let store = Arc::new(MemoryStore::new());
    let client = client(&server, store.clone()).await;
    let event_cache = client.event_cache().unwrap();
    let own = client.user_id().unwrap().to_owned();
    let active = event_id!("$active:example.invalid");
    let reply = event_id!("$reply:example.invalid");
    let f = factory();
    let receipt = || {
        f.read_receipts()
            .add(reply, &own, ReceiptType::Read, ReceiptThread::Unthreaded)
            .into_event()
    };

    // One thread with a reply and a real gap, and ten without anything.
    let (active_thread, _guard) = event_cache.thread(test_room_id(), active).await.unwrap();
    for n in 0..INACTIVE {
        event_cache.thread(test_room_id(), &inactive_root(n)).await.unwrap();
    }
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(test_room_id())
                .set_timeline_limited()
                .set_timeline_prev_batch("original")
                .add_timeline_event(f.text_msg("reply").event_id(reply).in_thread(active, active)),
        )
        .await;

    let rounds = [
        ("same", false),
        ("same", false),
        ("same", true),
        ("moved-1", false),
        ("moved-2", true),
        ("moved-3", false),
    ];
    let threads = INACTIVE as u64 + 1;
    for (round, (token, limited)) in rounds.into_iter().enumerate() {
        let mut update = JoinedRoomBuilder::new(test_room_id())
            .set_timeline_prev_batch(token)
            .add_receipt(receipt());
        if limited {
            update = update.set_timeline_limited();
        }
        server.sync_room(&client, update).await;
        processed(&client, threads * (round as u64 + 1)).await;
    }

    let rounds = rounds.len() as u64;
    let counted = activity(&client);
    assert_eq!(counted.thread_receipts, of_updates(rounds * threads));
    assert_eq!(counted.receipt_threads.len() as u64, threads);
    assert_eq!(counted.receipt_updates_without_row, 0);
    for (n, row) in counted.receipt_threads.iter().enumerate() {
        assert_eq!((row.ordinal, row.counts), (n as u64, of_updates(rounds)));
    }

    // A receipt without a token isn't one of them, nor is a reply. The reply's
    // limited sync has a real gap.
    server.sync_room(&client, JoinedRoomBuilder::new(test_room_id()).add_receipt(receipt())).await;
    let awake = inactive_root(0);
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(test_room_id())
                .set_timeline_limited()
                .set_timeline_prev_batch("real")
                .add_timeline_event(
                    f.text_msg("awake")
                        .event_id(event_id!("$awake:example.invalid"))
                        .in_thread(&awake, &awake),
                )
                .add_receipt(receipt()),
        )
        .await;
    let total = (rounds + 1) * threads - 1;
    processed(&client, total).await;
    assert_eq!(activity(&client).thread_receipts, of_updates(total));
    drop(client);

    // After reopening, the stored threads have only their real gaps, the
    // receipt still counts, and the real gap is where pagination goes.
    let client = self::client(&server, store.clone()).await;
    assert_eq!(stored(&store, active).await, (vec!["original".to_owned()], 1));
    assert_eq!(stored(&store, &awake).await, (vec!["real".to_owned()], 1));
    for n in 1..INACTIVE {
        assert_eq!(stored(&store, &inactive_root(n)).await, (vec![], 0));
    }
    drop(active_thread);
    let (active_thread, _guard) =
        client.event_cache().unwrap().thread(test_room_id(), active).await.unwrap();
    assert_eq!(active_thread.num_unread_messages().await.unwrap(), 0);
    server
        .mock_room_relations()
        .match_from("original")
        .match_target_event(active.to_owned())
        .ok(RoomRelationsResponseTemplate::default().events(vec![
            f.text_msg("older")
                .event_id(event_id!("$older:example.invalid"))
                .in_thread(active, active)
                .into_raw_timeline(),
        ]))
        .mock_once()
        .mount()
        .await;
    server.mock_room_event().ok(f.text_msg("root").event_id(active).into_event()).mount().await;
    let pagination = active_thread.pagination();
    while !pagination.run_backwards_once(20).await.unwrap().reached_start {}
    assert_eq!(stored(&store, active).await, (vec![], 3));
    assert_eq!(active_thread.num_unread_messages().await.unwrap(), 0);
}

/// The gap is counted where it is stored. The sync does not take this way
/// anymore for an update without events, so call it.
#[async_test]
async fn test_a_gap_stored_for_a_receipt_is_counted() {
    let server = MatrixMockServer::new().await;
    let store = Arc::new(MemoryStore::new());
    let client = client(&server, store.clone()).await;
    let root = inactive_root(0);
    let (thread, _guard) =
        client.event_cache().unwrap().thread(test_room_id(), &root).await.unwrap();
    let timeline = |prev_batch: Option<&str>| Timeline {
        limited: false,
        prev_batch: prev_batch.map(ToOwned::to_owned),
        events: Vec::new(),
    };
    let receipt = || {
        let mut receipt = MaybeReceiptEventContent::none();
        *receipt = Some(ReceiptEventContent(BTreeMap::new()));
        receipt
    };

    for token in [Some("same"), Some("same"), None] {
        thread.handle_joined_room_update(timeline(token), receipt()).await.unwrap();
    }

    assert_eq!(stored(&store, &root).await.0, ["same", "same"]);
    let counted = activity(&client);
    assert_eq!(counted.thread_receipts.gaps_created, 2);
    assert_eq!(counted.receipt_threads[0].counts, counted.thread_receipts);
}

/// Every update counts for the room, but only the first threads get a row.
#[async_test]
async fn test_the_rows_of_threads_are_bounded() {
    let server = MatrixMockServer::new().await;
    let client = client(&server, Arc::new(MemoryStore::new())).await;
    let event_cache = client.event_cache().unwrap();
    for _ in 0..2 {
        for n in 0..40 {
            let (thread, _guard) =
                event_cache.thread(test_room_id(), &inactive_root(n)).await.unwrap();
            thread.count_receipt_only_update(of_updates(1));
        }
    }
    let counted = activity(&client);
    assert_eq!(counted.thread_receipts, of_updates(80));
    assert_eq!(counted.receipt_threads.len(), 32);
    assert!(counted.receipt_threads.iter().all(|row| row.counts == of_updates(2)));
    assert_eq!(counted.receipt_updates_without_row, 16);
}
