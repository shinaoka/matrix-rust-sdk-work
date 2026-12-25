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

#[test]
fn fresh_roots_do_not_read_back_their_postings_for_deletes() {
    let dir = tempfile::tempdir().unwrap();
    let accounting = std::sync::Arc::new(super::DecryptedFileAccounting::default());
    let mut room =
        RoomIndexBuilder::new_on_disk(dir.path().to_owned(), room_id!("!qa:example.invalid"))
            .config(crate::config::SearchIndexConfig::ngram(2, 4).unwrap())
            .encrypted("synthetic")
            .with_decrypted_accounting(accounting.clone())
            .build()
            .unwrap();
    let batch = (0..512)
        .map(|i| {
            let id = ruma::EventId::parse(format!("$event{i}")).unwrap();
            refresh(&id, &format!("message {i} {:x} example", i as u64 * 3141592653))
        })
        .collect();
    room.bulk_execute(batch).unwrap();
    let segments = room.index.searchable_segments().unwrap();
    assert_eq!(segments.len(), 1);
    let path = segments[0].relative_path(tantivy::index::SegmentComponent::Postings);
    let size = dir.path().join("!qa:example.invalid").join(path).metadata().unwrap().len();
    assert!(accounting.snapshot().decrypted_bytes_total < size);
}

#[test]
fn reopened_edits_and_replays_replace_both_identities() {
    let dir = tempfile::tempdir().unwrap();
    let open = || {
        RoomIndexBuilder::new_on_disk(dir.path().to_owned(), room_id!("!qa:example.invalid"))
            .encrypted("synthetic")
            .build()
            .unwrap()
    };
    let root = event_id!("$original");
    let edit = event_id!("$revision");
    for target in [root, edit] {
        let mut room = open();
        let RoomIndexOperation::Edit(_, mut doc) = refresh(edit, "previous") else {
            unreachable!()
        };
        doc.original_event_id = root.to_owned();
        room.bulk_execute(vec![RoomIndexOperation::Add(doc)]).unwrap();
        drop(room);
        let mut room = open();
        room.bulk_execute(vec![refresh(target, "updated")]).unwrap();
        assert_eq!(room.search("previous", 4, None).unwrap().total_count, 0);
        drop(room);
        let mut room = open();
        room.bulk_execute(vec![refresh(target, "updated")]).unwrap();
        assert_eq!(room.search("updated", 4, None).unwrap().total_count, 1);
        room.bulk_execute(vec![RoomIndexOperation::Remove(target.to_owned())]).unwrap();
    }
}

#[test]
fn two_fresh_versions_in_one_batch_keep_only_the_last() {
    let mut room = RoomIndexBuilder::new_in_memory(room_id!("!qa:example.invalid")).build();
    let id = event_id!("$same");
    room.bulk_execute(vec![refresh(id, "first"), refresh(id, "last")]).unwrap();
    assert_eq!(room.search("first", 4, None).unwrap().total_count, 0);
    assert_eq!(room.search("last", 4, None).unwrap().total_count, 1);
}

#[test]
fn add_replay_preserves_first_version_across_batches() {
    let mut room = RoomIndexBuilder::new_in_memory(room_id!("!qa:example.invalid")).build();
    let add = |id, body| {
        let RoomIndexOperation::Edit(_, doc) = refresh(id, body) else { unreachable!() };
        RoomIndexOperation::Add(doc)
    };
    let id = event_id!("$same");
    room.bulk_execute(vec![add(id, "original")]).unwrap();
    room.execute(add(id, "changed")).unwrap();
    let next = event_id!("$next");
    room.bulk_execute(vec![add(next, "second"), add(next, "third")]).unwrap();
    for (word, count) in [("original", 1), ("changed", 0), ("second", 1), ("third", 0)] {
        assert_eq!(room.search(word, 4, None).unwrap().total_count, count);
    }
}

fn numbered(prefix: &str, n: usize) -> ruma::OwnedEventId {
    ruma::EventId::parse(format!("${prefix}{n}")).unwrap()
}

/// A page of history as it usually looks: messages, one of them edited, one
/// removed, and a sticker.
fn mixed_page(page: usize, len: usize) -> Vec<RoomIndexOperation> {
    (page * len..(page + 1) * len)
        .map(|n| {
            let id = numbered("event", n);
            let RoomIndexOperation::Edit(_, mut doc) = refresh(&id, &format!("message {n}")) else {
                unreachable!()
            };
            match n % len {
                1 => {
                    doc.event_id = numbered("edit", n);
                    RoomIndexOperation::Edit(id, doc)
                }
                2 => RoomIndexOperation::Remove(id),
                3 => RoomIndexOperation::Add(doc),
                4 => RoomIndexOperation::Noop,
                _ => RoomIndexOperation::Edit(id, doc),
            }
        })
        .collect()
}

#[test]
fn a_page_delivered_by_two_indexers_is_written_once() {
    let mut room = RoomIndexBuilder::new_in_memory(room_id!("!qa:example.invalid")).build();
    // The largest page of the crawler, and a live message in between.
    let mut page = mixed_page(0, 200);
    room.bulk_execute(page.clone()).unwrap();
    room.execute(refresh(event_id!("$live"), "live")).unwrap();
    let before = room.index.load_metas().unwrap().opstamp;
    // The other indexer goes through it in the other direction and in parts.
    page.reverse();
    for part in page.chunks(70) {
        room.bulk_execute(part.to_vec()).unwrap();
    }
    assert_eq!(room.index.load_metas().unwrap().opstamp, before, "the page was written again");
    assert_eq!(room.search("message", 400, None).unwrap().total_count, 198);
}

#[test]
fn indexing_history_does_not_rewrite_the_room_for_every_page() {
    let dir = tempfile::tempdir().unwrap();
    let mut room =
        RoomIndexBuilder::new_on_disk(dir.path().to_owned(), room_id!("!qa:example.invalid"))
            .encrypted("synthetic")
            .build()
            .unwrap();
    let segments = |room: &super::RoomIndex| room.index.searchable_segment_ids().unwrap();
    let pages = 40;
    let mut rewrites = 0;
    let mut largest = 0;
    for page in 0..pages {
        let before = segments(&room);
        room.bulk_execute(mixed_page(page, 20)).unwrap();
        let after = segments(&room);
        largest = largest.max(after.len());
        rewrites += usize::from(before.iter().any(|segment| !after.contains(segment)));
    }
    assert!(rewrites <= pages / 6, "{rewrites} of {pages} pages rewrote earlier ones");
    // What an interrupted crawl leaves.
    assert!(largest <= 8, "{largest} segments");

    room.merge_segments().unwrap();
    assert_eq!(segments(&room).len(), 1);
    let before = room.index.load_metas().unwrap().opstamp;
    room.merge_segments().unwrap();
    // A merge keeps the receipts of the last events.
    room.bulk_execute(mixed_page(pages - 1, 20)).unwrap();
    assert_eq!(room.index.load_metas().unwrap().opstamp, before);
    let found = room.search("message", 1000, None).unwrap().total_count;
    assert_eq!(found, pages * 18);
}

#[test]
fn a_receipt_ends_when_either_identity_changes() {
    let mut room = RoomIndexBuilder::new_in_memory(room_id!("!qa:example.invalid")).build();
    let (root, edit) = (event_id!("$root"), event_id!("$edit"));
    let edited = |body| {
        let RoomIndexOperation::Edit(_, mut doc) = refresh(edit, body) else { unreachable!() };
        doc.original_event_id = root.to_owned();
        RoomIndexOperation::Edit(root.to_owned(), doc)
    };
    let sticker = |body| {
        let RoomIndexOperation::Edit(_, doc) = refresh(root, body) else { unreachable!() };
        RoomIndexOperation::Add(doc)
    };
    let remove = |id: &ruma::EventId| RoomIndexOperation::Remove(id.to_owned());
    // Each step, and the only text the room holds after it.
    let steps = [
        (refresh(root, "first"), "first"),
        (edited("second"), "second"),
        (edited("second"), "second"),
        // The edit is redacted, then delivered again before its redaction.
        (remove(edit), ""),
        (edited("second"), "second"),
        (remove(edit), ""),
        (remove(edit), ""),
        (refresh(root, "first"), "first"),
        (remove(root), ""),
        (sticker("third"), "third"),
        // An addition never replaces.
        (sticker("fourth"), "third"),
        (remove(root), ""),
        (sticker("fourth"), "fourth"),
    ];
    for batched in [false, true] {
        for end in 1..=steps.len() {
            room.execute(remove(root)).unwrap();
            let operations = steps[..end].iter().map(|(operation, _)| operation.clone());
            if batched {
                room.bulk_execute(operations.collect()).unwrap();
            } else {
                operations.for_each(|operation| room.execute(operation).unwrap());
            }
            for word in ["first", "second", "third", "fourth"] {
                assert_eq!(
                    room.search(word, 4, None).unwrap().total_count,
                    usize::from(word == steps[end - 1].1),
                    "{word} after {end} steps, batched: {batched}"
                );
            }
        }
    }
}
