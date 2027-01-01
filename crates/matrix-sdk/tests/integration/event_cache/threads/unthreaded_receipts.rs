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

use matrix_sdk::{assert_let_timeout, test_utils::mocks::MatrixMockServer};
use matrix_sdk_test::{JoinedRoomBuilder, User, async_test, event_factory::EventFactory};
use ruma::{
    event_id,
    events::receipt::{ReceiptThread, ReceiptType},
    room_id,
};

// Independently exercises the Matrix receipt rule also covered by Element Web's
// app-level read-receipts suite; no upstream test source is copied.
#[async_test]
async fn test_unthreaded_receipts_cover_threads_without_reading_later_replies() {
    for receipt_type in [ReceiptType::Read, ReceiptType::ReadPrivate] {
        for target in ["$reply2", "$main", "$other-reply", "$missing"] {
            let server = MatrixMockServer::new().await;
            let client = super::client_with_threading_support(&server).await;
            let cache = client.event_cache().unwrap();
            let room_id = room_id!("!receipt:example.org");
            let root = event_id!("$root");
            let own = client.user_id().unwrap();
            let f = EventFactory::new().room(room_id).sender(User::Alice);
            server.sync_joined_room(&client, room_id).await;
            let (thread, _handles) = cache.thread(room_id, root).await.unwrap();
            let (_, mut updates) = thread.subscribe().await.unwrap();
            let target = ruma::EventId::parse(target).unwrap();
            server
                .sync_room(
                    &client,
                    JoinedRoomBuilder::new(room_id)
                        .add_timeline_event(f.text_msg("root").event_id(root))
                        .add_timeline_event(
                            f.text_msg("first")
                                .event_id(event_id!("$reply1"))
                                .in_thread(root, root),
                        )
                        .add_timeline_event(
                            f.text_msg("second")
                                .event_id(event_id!("$reply2"))
                                .in_thread(root, root),
                        )
                        .add_timeline_event(f.text_msg("main").event_id(event_id!("$main")))
                        .add_timeline_event(
                            f.text_msg("other")
                                .event_id(event_id!("$other-reply"))
                                .in_thread(event_id!("$other-root"), event_id!("$other-root")),
                        )
                        .add_timeline_event(
                            f.text_msg("later")
                                .event_id(event_id!("$reply3"))
                                .in_thread(root, root),
                        )
                        .add_receipt(
                            f.read_receipts()
                                .add(&target, own, receipt_type.clone(), ReceiptThread::Unthreaded)
                                .into_event(),
                        ),
                )
                .await;
            assert_let_timeout!(Ok(_) = updates.recv());
            assert_eq!(
                thread.num_unread_messages().await.unwrap(),
                if target == event_id!("$missing") { 3 } else { 1 },
                "type={receipt_type}, target={target}"
            );
            let room = client.get_room(room_id).unwrap();
            assert_eq!(
                room.read_receipts().num_unread,
                if target == event_id!("$missing") {
                    2
                } else {
                    u64::from(target == event_id!("$reply2"))
                }
            );

            // A previously unknown outside target can arrive without another
            // receipt.
            if target == event_id!("$missing") {
                let mut info_updates = thread.subscribe_to_thread_info().await.unwrap();
                server
                    .sync_room(
                        &client,
                        JoinedRoomBuilder::new(room_id)
                            .add_timeline_event(f.text_msg("resolved target").event_id(&target)),
                    )
                    .await;
                assert_let_timeout!(Some(info) = info_updates.next());
                assert_eq!(info.read_receipts.num_unread, 0);
                assert_eq!(thread.num_unread_messages().await.unwrap(), 0);
            }

            // Leave an unread reply even when resolving the missing target
            // above already covered the entire thread.
            let last = event_id!("$final");
            while updates.try_recv().is_ok() {}
            server
                .sync_room(
                    &client,
                    JoinedRoomBuilder::new(room_id).add_timeline_event(
                        f.text_msg("final").event_id(last).in_thread(root, root),
                    ),
                )
                .await;
            assert_let_timeout!(Ok(_) = updates.recv());
            assert!(thread.num_unread_messages().await.unwrap() > 0);

            // A receipt-only sync updates thread info without adding a
            // timeline event.
            let mut info_updates = thread.subscribe_to_thread_info().await.unwrap();
            server
                .sync_room(
                    &client,
                    JoinedRoomBuilder::new(room_id).add_receipt(
                        f.read_receipts()
                            .add(last, own, receipt_type.clone(), ReceiptThread::Unthreaded)
                            .into_event(),
                    ),
                )
                .await;
            assert_let_timeout!(Some(info) = info_updates.next());
            assert_eq!(info.read_receipts.num_unread, 0);
            assert_eq!(info.read_receipts.latest_active.unwrap().event_id, last);
        }
    }
}

#[async_test]
async fn test_stored_unthreaded_and_newer_threaded_receipts_are_both_considered() {
    for newer_threaded in [false, true] {
        let server = MatrixMockServer::new().await;
        let client = super::client_with_threading_support(&server).await;
        let cache = client.event_cache().unwrap();
        let room_id = room_id!("!receipt:example.org");
        let root = event_id!("$root");
        let own = client.user_id().unwrap();
        let f = EventFactory::new().room(room_id).sender(User::Alice);
        server.sync_joined_room(&client, room_id).await;
        let (thread, _handles) = cache.thread(room_id, root).await.unwrap();
        let (_, mut updates) = thread.subscribe().await.unwrap();
        let mut changes = matrix_sdk_base::StateChanges::default();
        changes.receipts.insert(
            room_id.to_owned(),
            f.read_receipts()
                .add(
                    if newer_threaded { event_id!("$reply1") } else { event_id!("$reply2") },
                    own,
                    ReceiptType::ReadPrivate,
                    ReceiptThread::Unthreaded,
                )
                .add(
                    if newer_threaded { event_id!("$reply2") } else { event_id!("$reply1") },
                    own,
                    ReceiptType::Read,
                    ReceiptThread::Thread(root.to_owned()),
                )
                .into_content(),
        );
        client.state_store().save_changes(&changes).await.unwrap();
        server
            .sync_room(
                &client,
                JoinedRoomBuilder::new(room_id)
                    .add_timeline_event(f.text_msg("root").event_id(root))
                    .add_timeline_event(
                        f.text_msg("first").event_id(event_id!("$reply1")).in_thread(root, root),
                    )
                    .add_timeline_event(
                        f.text_msg("second").event_id(event_id!("$reply2")).in_thread(root, root),
                    )
                    .add_timeline_event(
                        f.text_msg("later").event_id(event_id!("$reply3")).in_thread(root, root),
                    ),
            )
            .await;
        assert_let_timeout!(Ok(_) = updates.recv());
        assert_eq!(
            thread.num_unread_messages().await.unwrap(),
            1,
            "newer_threaded={newer_threaded}"
        );
    }
}

#[async_test]
async fn test_thread_root_is_not_counted_twice() {
    let server = MatrixMockServer::new().await;
    let client = super::client_with_threading_support(&server).await;
    let cache = client.event_cache().unwrap();
    let room_id = room_id!("!receipt:example.org");
    let root = event_id!("$root");
    let f = EventFactory::new().room(room_id).sender(User::Alice);
    server.sync_joined_room(&client, room_id).await;
    let (thread, _handles) = cache.thread(room_id, root).await.unwrap();
    let (_, mut updates) = thread.subscribe().await.unwrap();
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room_id)
                .add_timeline_event(f.text_msg("root").event_id(root))
                .add_timeline_event(
                    f.text_msg("reply").event_id(event_id!("$reply")).in_thread(root, root),
                ),
        )
        .await;
    assert_let_timeout!(Ok(_) = updates.recv());
    assert_eq!(thread.num_unread_messages().await.unwrap(), 1);
    assert_eq!(client.get_room(room_id).unwrap().read_receipts().num_unread, 1);
}

#[async_test]
async fn test_receipt_only_updates_preserve_thread_gaps() {
    use std::sync::Arc;

    use matrix_sdk::{
        ThreadingSupport,
        linked_chunk::{ChunkContent, LinkedChunkId},
        store::StoreConfig,
    };
    use matrix_sdk_base::event_cache::store::{EventCacheStore as _, MemoryStore};
    use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;

    let server = MatrixMockServer::new().await;
    let store = Arc::new(MemoryStore::new());
    let config = StoreConfig::new(CrossProcessLockConfig::multi_process("thread-receipt"))
        .event_cache_store(store.clone());
    let client = server
        .client_builder()
        .on_builder(|builder| {
            builder
                .with_threading_support(ThreadingSupport::Enabled { with_subscriptions: false })
                .store_config(config)
        })
        .build()
        .await;
    let room = room_id!("!receipt:example.org");
    let root = event_id!("$root");
    let reply = event_id!("$reply");
    let own = client.user_id().unwrap();
    let f = EventFactory::new().room(room).sender(User::Alice);
    server.sync_joined_room(&client, room).await;
    let (thread, _handles) = client.event_cache().unwrap().thread(room, root).await.unwrap();
    let (_, mut updates) = thread.subscribe().await.unwrap();
    server
        .sync_room(
            &client,
            JoinedRoomBuilder::new(room)
                .set_timeline_limited()
                .set_timeline_prev_batch("original")
                .add_timeline_event(f.text_msg("reply").event_id(reply).in_thread(root, root)),
        )
        .await;
    assert_let_timeout!(Ok(_) = updates.recv());
    assert_eq!(thread.num_unread_messages().await.unwrap(), 1);

    let empty_root = event_id!("$inactive");
    let (_inactive, _guard) = client.event_cache().unwrap().thread(room, empty_root).await.unwrap();
    for (token, limited) in [("next", false), ("next", false), ("later", true)] {
        let mut update = JoinedRoomBuilder::new(room).set_timeline_prev_batch(token).add_receipt(
            f.read_receipts()
                .add(reply, own, ReceiptType::Read, ReceiptThread::Unthreaded)
                .into_event(),
        );
        if limited {
            update = update.set_timeline_limited();
        }
        server.sync_room(&client, update).await;
        assert_eq!(thread.num_unread_messages().await.unwrap(), 0);
        let chunks = store.load_all_chunks(LinkedChunkId::Thread(room, root)).await.unwrap();
        let gaps: Vec<_> = chunks
            .iter()
            .filter_map(|chunk| match &chunk.content {
                ChunkContent::Gap(gap) => Some(gap.token.as_str()),
                ChunkContent::Items(_) => None,
            })
            .collect();
        assert_eq!(gaps, ["original"]);
        let inactive =
            store.load_all_chunks(LinkedChunkId::Thread(room, empty_root)).await.unwrap();
        assert!(inactive.iter().all(|chunk| !matches!(chunk.content, ChunkContent::Gap(_))));
    }
}

#[async_test]
async fn test_fresh_session_with_only_unthreaded_receipt_on_last_reply() {
    let server = MatrixMockServer::new().await;
    let client = super::client_with_threading_support(&server).await;
    let room = room_id!("!fresh:example.org");
    let root = event_id!("$root");
    let last = event_id!("$last");
    let f = EventFactory::new().room(room).sender(User::Alice);
    server.sync_joined_room(&client, room).await;
    let (thread, _handles) = client.event_cache().unwrap().thread(room, root).await.unwrap();
    let (_, mut updates) = thread.subscribe().await.unwrap();
    let mut initial =
        JoinedRoomBuilder::new(room).add_timeline_event(f.text_msg("root").event_id(root));
    for id in [event_id!("$a"), event_id!("$b"), event_id!("$c"), event_id!("$d"), last] {
        initial =
            initial.add_timeline_event(f.text_msg("reply").event_id(id).in_thread(root, root));
    }
    // A new session can receive only the unthreaded receipt at a shared target.
    server
        .sync_room(
            &client,
            initial.add_receipt(
                f.read_receipts()
                    .add(
                        last,
                        client.user_id().unwrap(),
                        ReceiptType::Read,
                        ReceiptThread::Unthreaded,
                    )
                    .into_event(),
            ),
        )
        .await;
    assert_let_timeout!(Ok(_) = updates.recv());
    assert_eq!(thread.num_unread_messages().await.unwrap(), 0);
}
