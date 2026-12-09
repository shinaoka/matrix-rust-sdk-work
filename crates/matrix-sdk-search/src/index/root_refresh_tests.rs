// Copyright 2026 The Matrix.org Foundation C.I.C.
// SPDX-License-Identifier: Apache-2.0

use ruma::{event_id, room_id, user_id};

use super::{IndexableEvent, RoomIndexOperation, builder::RoomIndexBuilder};

fn refresh(id: &ruma::EventId, body: &str) -> RoomIndexOperation {
    RoomIndexOperation::Edit(
        id.to_owned(),
        IndexableEvent::new(
            id.to_owned(),
            id.to_owned(),
            user_id!("@tester:example.invalid").to_owned(),
            None,
            body.to_owned(),
        ),
    )
}

#[test]
fn catchup_of_committed_roots_does_not_commit_again() {
    let mut room = RoomIndexBuilder::new_in_memory(room_id!("!qa:example.invalid")).build();
    let a = event_id!("$a");
    let b = event_id!("$b");
    room.bulk_execute(vec![refresh(a, "alpha")]).unwrap();
    room.bulk_execute(vec![refresh(b, "beta")]).unwrap();
    let before = room.index.load_metas().unwrap().opstamp;
    room.bulk_execute(vec![refresh(a, "alpha"), refresh(b, "beta")]).unwrap();
    assert_eq!(
        room.index.load_metas().unwrap().opstamp,
        before,
        "replayed catch-up committed again"
    );
    assert_eq!(room.search("alpha", 4, None).unwrap().total_count, 1);
}

#[test]
fn root_refresh_keeps_last_content_and_honours_intervening_deletion() {
    let mut room = RoomIndexBuilder::new_in_memory(room_id!("!qa:example.invalid")).build();
    let id = event_id!("$root");
    room.bulk_execute(vec![refresh(id, "old")]).unwrap();
    room.bulk_execute(vec![refresh(id, "new"), refresh(id, "old")]).unwrap();
    assert_eq!(room.search("old", 4, None).unwrap().total_count, 1);
    assert_eq!(room.search("new", 4, None).unwrap().total_count, 0);
    room.execute(RoomIndexOperation::Remove(id.to_owned())).unwrap();
    room.bulk_execute(vec![refresh(id, "old")]).unwrap();
    assert_eq!(room.search("old", 4, None).unwrap().total_count, 1);
}

#[test]
fn second_writer_clearing_the_index_invalidates_a_root_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let mut room =
        RoomIndexBuilder::new_on_disk(dir.path().to_owned(), room_id!("!qa:example.invalid"))
            .unencrypted()
            .build()
            .unwrap();
    let root = event_id!("$root");
    room.bulk_execute(vec![refresh(root, "original")]).unwrap();
    let mut other =
        room.index.writer::<tantivy::TantivyDocument>(crate::TANTIVY_INDEX_MEMORY_BUDGET).unwrap();
    other.delete_all_documents().unwrap();
    other.commit().unwrap();
    other.wait_merging_threads().unwrap();
    room.bulk_execute(vec![refresh(root, "original")]).unwrap();
    assert_eq!(room.search("original", 4, None).unwrap().total_count, 1);
}

#[test]
fn changed_document_fields_are_committed_for_the_same_root() {
    let mut room = RoomIndexBuilder::new_in_memory(room_id!("!qa:example.invalid")).build();
    let root = event_id!("$root");
    room.execute(refresh(root, "before")).unwrap();
    room.execute(refresh(root, "after")).unwrap();
    assert_eq!(room.search("after", 4, None).unwrap().total_count, 1);
    assert_eq!(room.search("before", 4, None).unwrap().total_count, 0);

    let RoomIndexOperation::Edit(_, mut doc) = refresh(root, "after") else { unreachable!() };
    doc.timestamp = Some(ruma::MilliSecondsSinceUnixEpoch(100u32.into()));
    room.execute(RoomIndexOperation::Edit(root.to_owned(), doc.clone())).unwrap();
    assert_eq!(room.search("after", 4, None).unwrap().events[0].0, doc.timestamp.unwrap());

    let before = room.index.load_metas().unwrap().opstamp;
    doc.sender = user_id!("@different:example.invalid").to_owned();
    room.execute(RoomIndexOperation::Edit(root.to_owned(), doc)).unwrap();
    assert_ne!(room.index.load_metas().unwrap().opstamp, before);
}
