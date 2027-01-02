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

//! Room-subscription reconciliation after a Sliding Sync session expiry.
//!
//! These need the crate-private `RoomListService::sliding_sync` accessor to
//! expire the session, so they can't live in the integration tests.

use std::{collections::BTreeSet, pin::pin};

use futures_util::{Stream, StreamExt};
use matrix_sdk::test_utils::mocks::MatrixMockServer;
use matrix_sdk_test::async_test;
use ruma::room_id;
use serde_json::json;
use wiremock::ResponseTemplate;

use super::{ALL_ROOMS_LIST_NAME, Error, RoomListService};

/// Run one sync iteration in which `room_id` is the only room.
async fn sync_room(
    server: &MatrixMockServer,
    sync: &mut (impl Stream<Item = Result<(), Error>> + Unpin),
    pos: &str,
    room_id: &str,
    initial: bool,
) {
    let _mock_guard = server
        .mock_sliding_sync()
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "pos": pos,
            "lists": { ALL_ROOMS_LIST_NAME: { "count": 1 } },
            "rooms": { room_id: { "initial": initial } },
        })))
        .mount_as_scoped()
        .await;

    assert!(matches!(sync.next().await, Some(Ok(()))));
}

#[async_test]
async fn test_reconcile_recovers_after_session_expiry_and_reports_readd() -> Result<(), Error> {
    let server = MatrixMockServer::new().await;
    let room_list = RoomListService::new(server.client_builder().build().await).await?;
    let mut sync = pin!(room_list.sync());
    let room_a = room_id!("!a:bar.org");

    sync_room(&server, &mut sync, "0", room_a.as_str(), true).await;

    let generation_before =
        room_list.reconcile_room_subscriptions_with_generation(&[room_a]).await.generation;
    assert_eq!(room_list.actual_subscribed_rooms(), BTreeSet::from([room_a.to_owned()]));

    // A session expiry (UnknownPos) clears the actual Sliding Sync map without
    // touching the logical active set.
    room_list.sliding_sync().expire_session().await;

    // Reconcile with the same desired set must detect the cleared actual map
    // and restore the subscription (not a no-op).
    let result = room_list.reconcile_room_subscriptions_with_generation(&[room_a]).await;
    assert!(!result.noop, "a cleared actual map must not be a no-op");
    assert_eq!(result.added, 1, "the room must be re-added after expiry");
    assert_eq!(result.removed, 0);
    assert_ne!(result.generation, generation_before, "generation must advance");
    assert_eq!(
        room_list.actual_subscribed_rooms(),
        BTreeSet::from([room_a.to_owned()]),
        "subscription must be restored"
    );

    Ok(())
}

#[async_test]
async fn test_expiry_then_empty_reconcile_clears_logical_set_and_checkpoints() -> Result<(), Error>
{
    let server = MatrixMockServer::new().await;
    let room_list = RoomListService::new(server.client_builder().build().await).await?;
    let mut sync = pin!(room_list.sync());
    let room_a = room_id!("!a:bar.org");

    sync_room(&server, &mut sync, "0", room_a.as_str(), true).await;

    let _ = room_list.reconcile_room_subscriptions_with_generation(&[room_a]).await;
    assert_eq!(room_list.active_room_subscriptions(), BTreeSet::from([room_a.to_owned()]));

    // A subscribed-room sync publishes a checkpoint for A.
    sync_room(&server, &mut sync, "1", room_a.as_str(), false).await;
    assert!(
        room_list.room_subscription_checkpoints().get().contains_key(room_a),
        "the subscribed room must have a published checkpoint"
    );

    // Session expiry clears the actual map; the logical set and checkpoints
    // must follow even when the desired set is empty (the reconcile is then a
    // no-op on the map).
    room_list.sliding_sync().expire_session().await;
    let result = room_list.reconcile_room_subscriptions_with_generation(&[]).await;
    assert!(result.noop);
    assert!(room_list.active_room_subscriptions().is_empty(), "logical set must follow the expiry");
    assert!(
        room_list.room_subscription_checkpoints().get().is_empty(),
        "checkpoints must be cleared"
    );

    Ok(())
}
