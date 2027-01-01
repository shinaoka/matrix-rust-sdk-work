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

//! Koushi #2724: the unread counts of a room come from an index of its resident
//! events, and are the ones a full computation would give.
//!
//! `assert_same_as_full_computation` compares both at every update of the
//! counts. These tests bring a room into the states where the index could be
//! wrong, and measure its work.

use std::{collections::HashMap, ops::Range};

use matrix_sdk_base::{
    RoomState, ThreadingSupport,
    deserialized_responses::TimelineEvent,
    store::StoreConfig,
    sync::{JoinedRoomUpdate, RoomUpdates, Timeline},
};
use matrix_sdk_common::cross_process_lock::CrossProcessLockConfig;
use matrix_sdk_sqlite::SqliteEventCacheStore;
use matrix_sdk_test::{async_test, event_factory::EventFactory};
use ruma::{
    EventId, OwnedEventId, RoomId, UserId, event_id,
    events::{
        receipt::{ReceiptThread, ReceiptType},
        room::message::RoomMessageEventContentWithoutRelation,
    },
    push::Action,
    room_id, user_id,
};
use tempfile::{TempDir, tempdir};

use super::{
    super::read_receipts::full_work, RoomEventCache, RoomHistoryTrimOptions, RoomHistoryTrimOutcome,
};
use crate::{
    Client,
    event_cache::{EventCacheUnreadWork, RoomTimelineGapProjectionId, RoomTimelineGapRepairBudget},
    test_utils::mocks::{MatrixMockServer, RoomMessagesResponseTemplate},
};

const CHUNK: usize = 128;

fn room() -> &'static RoomId {
    room_id!("!unread:example.invalid")
}

fn peer() -> &'static UserId {
    user_id!("@peer:example.invalid")
}

fn id(index: usize) -> OwnedEventId {
    OwnedEventId::try_from(format!("$e{index}:example.invalid")).unwrap()
}

fn factory() -> EventFactory {
    EventFactory::new().room(room()).sender(peer())
}

fn message(index: usize) -> TimelineEvent {
    let mut event = factory().text_msg(format!("m{index}")).event_id(id(index)).into_event();
    event.set_push_actions(vec![Action::Notify]);
    event
}

fn thread_reply(event_id: &EventId) -> TimelineEvent {
    let root = event_id!("$root:example.invalid");
    factory().text_msg("reply").in_thread(root, root).event_id(event_id).into_event()
}

/// An event that relates to a poll, and counts as unread in the timeline of the
/// poll: in the room, unless the poll is known to be in a thread.
fn poll_end(event_id: &EventId, poll: &EventId) -> TimelineEvent {
    factory().poll_end("end", poll).event_id(event_id).into_event()
}

async fn client(server: &MatrixMockServer, threads: bool) -> (Client, TempDir) {
    // The store of the application. The index depends on what loading a chunk
    // and looking an event up return, so don't replace it with a simpler one.
    let directory = tempdir().unwrap();
    let store = SqliteEventCacheStore::open(directory.path(), None).await.unwrap();

    let client = server
        .client_builder()
        .on_builder(move |builder| {
            let builder = builder.store_config(
                StoreConfig::new(CrossProcessLockConfig::multi_process("unread-index"))
                    .event_cache_store(store),
            );
            if threads {
                builder
                    .with_threading_support(ThreadingSupport::Enabled { with_subscriptions: false })
            } else {
                builder
            }
        })
        .build()
        .await;
    client.base_client().get_or_create_room(room(), RoomState::Joined);
    client.event_cache().unwrap();
    // Indexing the messages is most of the work of these tests otherwise.
    #[cfg(feature = "experimental-search")]
    client.search_indexing_policy().set_block_all(true).await;
    (client, directory)
}

async fn sync(client: &Client, events: Vec<TimelineEvent>, gap: Option<&str>) {
    sync_update(
        client,
        JoinedRoomUpdate {
            timeline: Timeline {
                limited: gap.is_some(),
                prev_batch: gap.map(ToOwned::to_owned),
                events,
            },
            ..Default::default()
        },
    )
    .await;
}

async fn sync_receipt(client: &Client, event_id: &EventId, thread: ReceiptThread) {
    let own = client.user_id().unwrap();
    let receipt = factory()
        .read_receipts()
        .add(event_id, own, ReceiptType::Read, thread)
        .into_event()
        .into_raw();
    sync_update(client, JoinedRoomUpdate { ephemeral: vec![receipt], ..Default::default() }).await;
}

async fn sync_update(client: &Client, update: JoinedRoomUpdate) {
    let mut updates = RoomUpdates::default();
    updates.joined.insert(room().to_owned(), update);
    client.event_cache().unwrap().handle_room_updates(updates).await.unwrap();
}

async fn cache(client: &Client) -> RoomEventCache {
    client.event_cache().unwrap().room(room()).await.unwrap().0
}

/// Compute the counts again, without any other change.
async fn recount(cache: &RoomEventCache) {
    cache.state().write().await.unwrap().update_read_receipts(None).await.unwrap();
}

fn unread(client: &Client) -> u64 {
    client.get_room(room()).unwrap().num_unread_messages()
}

async fn index_work(cache: &RoomEventCache) -> EventCacheUnreadWork {
    cache.state().read().await.unwrap().memory_counters().unread_work
}

/// Unload the room, then load its last chunk again.
async fn unload_and_reload(client: &Client, cache: &RoomEventCache) {
    let event_cache = client.event_cache().unwrap();
    event_cache.set_unload_unretained_room_history(true).await.unwrap();
    assert_eq!(event_cache.memory_diagnostics().await.events, 0);
    event_cache.set_unload_unretained_room_history(false).await.unwrap();
    recount(cache).await;
}

#[async_test]
async fn test_a_target_changes_in_the_store_only() {
    let server = MatrixMockServer::new().await;
    let (client, _directory) = client(&server, true).await;
    let cache = cache(&client).await;
    let poll = event_id!("$poll:example.invalid");

    // The poll isn't known: its end stays in the room.
    let end = poll_end(event_id!("$end:example.invalid"), poll);
    sync(&client, vec![message(0), end], None).await;
    assert_eq!(unread(&client), 2);

    // Nothing changed: it's not looked up again, although it's missing.
    let before = index_work(&cache).await;
    recount(&cache).await;
    sync(&client, vec![message(1)], None).await;
    assert_eq!(index_work(&cache).await.target_lookups, before.target_lookups);
    assert_eq!(unread(&client), 3);

    // The poll is stored, without becoming resident, and is a thread reply.
    // Whoever writes with the store lock is heard.
    let store = client.event_cache_store().lock().await.unwrap();
    store.as_clean().unwrap().save_event(room(), thread_reply(poll)).await.unwrap();
    drop(store);
    recount(&cache).await;
    assert_eq!(unread(&client), 2);
    assert_eq!(index_work(&cache).await.target_lookups, before.target_lookups + 1);

    // It's redacted in the store: it doesn't say it's in a thread anymore. The
    // redaction isn't a message.
    let redaction =
        factory().redaction(poll).event_id(event_id!("$redaction:example.invalid")).into_event();
    sync(&client, vec![redaction], None).await;
    assert_eq!(unread(&client), 3);
    assert!(cache.events().await.unwrap().iter().all(|event| event.event_id() != Some(poll)));
}

#[async_test]
async fn test_a_target_enters_and_leaves_memory() {
    let server = MatrixMockServer::new().await;
    let (client, _directory) = client(&server, true).await;
    let cache = cache(&client).await;
    let poll = event_id!("$poll:example.invalid");

    // The poll and its end are in two chunks.
    sync(&client, vec![thread_reply(poll), message(0)], None).await;
    sync(&client, vec![poll_end(event_id!("$end:example.invalid"), poll)], Some("gap")).await;
    assert_eq!(cache.events().await.unwrap().len(), 1, "the first chunk isn't resident");
    recount(&cache).await;
    assert_eq!(
        unread(&client),
        1,
        "`message(0)` is carried over, both poll events are in the thread"
    );

    // The gap is resolved, and the stored chunk is loaded, which isn't an
    // update of the store. The poll is resident.
    server
        .mock_room_messages()
        .match_from("gap")
        .ok(RoomMessagesResponseTemplate::default())
        .mock_once()
        .mount()
        .await;
    while cache.events().await.unwrap().len() < 3 {
        cache.pagination().run_backwards_once(20).await.unwrap();
    }
    recount(&cache).await;
    assert_eq!(unread(&client), 1, "`message(0)` is resident, and not counted twice");

    // And it isn't anymore.
    unload_and_reload(&client, &cache).await;
    assert_eq!(unread(&client), 1, "the counts are carried over");
    sync(&client, vec![poll_end(event_id!("$end2:example.invalid"), poll)], None).await;
    assert_eq!(unread(&client), 1, "the end of the poll is in the thread");
    sync(&client, vec![message(1)], None).await;
    assert_eq!(unread(&client), 2);

    assert_eq!(index_work(&cache).await.rebuilds, 0);
}

#[async_test]
async fn test_a_target_changes_in_the_store_after_leaving_memory() {
    let server = MatrixMockServer::new().await;
    let (client, _directory) = client(&server, true).await;
    let cache = cache(&client).await;
    let poll = event_id!("$poll:example.invalid");

    // The poll is in the first chunk, and its end in the third one: a trim
    // keeps a chunk before the one it's asked to keep.
    let mut events = vec![thread_reply(poll)];
    events.extend((0..2 * CHUNK).map(message));
    events.push(poll_end(event_id!("$end:example.invalid"), poll));
    sync(&client, events, None).await;
    sync_receipt(&client, &id(2 * CHUNK - 1), ReceiptThread::Main).await;
    assert_eq!(unread(&client), 0);

    let options = RoomHistoryTrimOptions {
        trim_above_events: CHUNK,
        keep_events: 1,
        max_estimated_bytes: usize::MAX,
        estimated_bytes_per_event: 1,
        estimated_bytes_per_json_byte: 0,
        keep_from: id(2 * CHUNK - 1),
    };
    let outcome = cache.trim_history(&options).await.unwrap();
    assert_eq!(outcome, RoomHistoryTrimOutcome::Trimmed { events: CHUNK });
    recount(&cache).await;
    assert_eq!(unread(&client), 0, "the stored poll is still in the thread");

    // The poll is redacted, which only its stored copy shows.
    let redaction =
        factory().redaction(poll).event_id(event_id!("$redaction:example.invalid")).into_event();
    sync(&client, vec![redaction], None).await;
    assert_eq!(unread(&client), 1);
}

#[async_test]
async fn test_clearing_a_room_clears_the_index() {
    let server = MatrixMockServer::new().await;
    let (client, _directory) = client(&server, true).await;
    let cache = cache(&client).await;
    let poll = event_id!("$poll:example.invalid");
    let end = || poll_end(event_id!("$end:example.invalid"), poll);

    sync(&client, vec![thread_reply(poll), message(0), end()], None).await;
    assert_eq!(unread(&client), 1);
    client.event_cache().unwrap().clear_all_rooms().await.unwrap();
    recount(&cache).await;
    assert_eq!(unread(&client), 0);

    // The same events come again, without the poll: it was forgotten too.
    sync(&client, vec![message(0), end()], Some("gap")).await;
    assert_eq!(unread(&client), 2);
    assert_eq!(index_work(&cache).await.rebuilds, 0);
}

/// A small deterministic generator, so that a failure can be reproduced.
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

/// A room, and what happens to it at random.
struct Scenario {
    server: MatrixMockServer,
    client: Client,
    _directory: TempDir,
    cache: RoomEventCache,
    random: Random,
    /// The events below this index have been received. The next ones can be
    /// referred to already.
    next: usize,
    /// All the events received, to receive them again.
    received: HashMap<usize, TimelineEvent>,
    gaps: usize,
    seen: HashMap<&'static str, usize>,
}

impl Scenario {
    async fn new(seed: u64, threads: bool) -> Self {
        let server = MatrixMockServer::new().await;
        let (client, directory) = client(&server, threads).await;
        let cache = cache(&client).await;
        Self {
            server,
            client,
            _directory: directory,
            cache,
            random: Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1),
            next: 0,
            received: HashMap::new(),
            gaps: 0,
            seen: HashMap::new(),
        }
    }

    /// An event of the room: recent, old, or not received yet.
    fn any_id(&mut self) -> OwnedEventId {
        id(match self.random.below(4) {
            0 => self.random.below(self.next + 5),
            _ => (self.next + 3).saturating_sub(self.random.below(40)),
        })
    }

    fn new_event(&mut self) -> TimelineEvent {
        let index = self.next;
        self.next += 1;
        let target = self.any_id();
        let root = self.thread();
        let own = self.client.user_id().unwrap().to_owned();
        let f = factory();

        let builder_id = id(index);
        let mut event = match self.random.below(16) {
            0..=4 => f.text_msg("message").event_id(&builder_id).into_event(),
            5..=7 => f.text_msg("reply").in_thread(&root, &root).event_id(&builder_id).into_event(),
            8..=9 => f.poll_end("end", target).event_id(&builder_id).into_event(),
            10 => f.reaction(target, "+1").event_id(&builder_id).into_event(),
            11..=12 => f
                .text_msg("* edit")
                .edit(&target, RoomMessageEventContentWithoutRelation::text_plain("edit"))
                .event_id(&builder_id)
                .into_event(),
            13..=14 => f.redaction(target).event_id(&builder_id).into_event(),
            _ if self.random.below(3) == 0 => {
                f.text_msg("own").sender(&own).event_id(&builder_id).into_event()
            }
            _ => f
                .text_msg("own reply")
                .sender(&own)
                .in_thread(&root, &root)
                .event_id(&builder_id)
                .into_event(),
        };
        if self.random.below(2) == 0 {
            event.set_push_actions(vec![Action::Notify]);
        }
        self.received.insert(index, event.clone());
        event
    }

    fn new_events(&mut self, max: usize) -> Vec<TimelineEvent> {
        (0..=self.random.below(max)).map(|_| self.new_event()).collect()
    }

    /// One of a few threads. The root doesn't matter to the room.
    fn thread(&mut self) -> OwnedEventId {
        id(self.random.below(3))
    }

    /// Mock the next page of history, whatever the token.
    async fn mock_history(&mut self) {
        let mut response = RoomMessagesResponseTemplate::default();
        let mut events = self.new_events(12);
        if self.random.below(3) == 0
            && let Some(known) = self.received.get(&self.random.below(self.next))
        {
            events.push(known.clone());
        }
        response.chunk = events.iter().map(|event| event.raw().clone().cast_unchecked()).collect();
        if self.random.below(2) == 0 {
            self.gaps += 1;
            response.end = Some(format!("history-{}", self.gaps));
        }
        self.server.mock_room_messages().ok(response).up_to_n_times(1).mount().await;
    }

    async fn step(&mut self) {
        let (name, client) = (self.random.below(26), self.client.clone());
        let name = match name {
            0..=5 => {
                let events = self.new_events(10);
                sync(&client, events, None).await;
                "sync"
            }
            6 => {
                let events = self.new_events(200);
                sync(&client, events, None).await;
                "large sync"
            }
            7 => {
                let events = self.new_events(6);
                self.gaps += 1;
                sync(&client, events, Some(&format!("gap-{}", self.gaps))).await;
                "limited sync"
            }
            8..=9 => {
                // Alone, or with new events.
                let mut events = Vec::new();
                for _ in 0..=self.random.below(4) {
                    let index = self.random.below(self.next + 1);
                    if !events
                        .iter()
                        .any(|event: &TimelineEvent| event.event_id() == Some(id(index).as_ref()))
                    {
                        events.extend(self.received.get(&index).cloned());
                    }
                }
                if self.random.below(2) == 0 {
                    events.push(self.new_event());
                }
                sync(&client, events, None).await;
                "duplicate sync"
            }
            10..=12 => {
                let target = self.any_id();
                let thread =
                    [ReceiptThread::Unthreaded, ReceiptThread::Main][self.random.below(2)].clone();
                sync_receipt(&client, &target, thread).await;
                "receipt"
            }
            13..=16 => {
                self.mock_history().await;
                // It fails when it needs a second page.
                let _ = self.cache.pagination().run_backwards_once(20).await;
                "back-pagination"
            }
            17 => {
                let gaps = self.cache.inspect_timeline_gaps().await.unwrap().gaps;
                let Some(gap) = gaps.get(self.random.below(gaps.len().max(1))) else { return };
                self.mock_history().await;
                let budget = RoomTimelineGapRepairBudget {
                    event_limit: 20,
                    cached_chunk_limit: 1 + self.random.below(4) as u16,
                };
                let projection = RoomTimelineGapProjectionId {
                    actor_generation: 1,
                    repair_generation: self.gaps as u64,
                };
                let _ = self
                    .cache
                    .pagination()
                    .repair_timeline_gap_with_projection(gap, budget, projection)
                    .await;
                "gap repair"
            }
            18..=19 => {
                // Another cache changes any event, resident or not, as the
                // store knows it only.
                let target = self.any_id();
                let resident = self.cache.events().await.unwrap();
                if resident.iter().any(|event| event.event_id() == Some(&target)) {
                    return;
                }
                let event = match self.random.below(2) {
                    0 => thread_reply(&target),
                    _ => factory().text_msg("changed").event_id(&target).into_event(),
                };
                let store = client.event_cache_store().lock().await.unwrap();
                store.as_clean().unwrap().save_event(room(), event).await.unwrap();
                "stored target"
            }
            20 => {
                unload_and_reload(&client, &self.cache).await;
                "unload"
            }
            21..=23 => {
                let events = self.cache.events().await.unwrap();
                let Some(last) = events.last() else { return };
                let outcome = self
                    .cache
                    .trim_history(&RoomHistoryTrimOptions {
                        trim_above_events: 40,
                        keep_events: 20,
                        max_estimated_bytes: usize::MAX,
                        estimated_bytes_per_event: 1,
                        estimated_bytes_per_json_byte: 0,
                        keep_from: last.event_id().unwrap().to_owned(),
                    })
                    .await
                    .unwrap();
                if !matches!(outcome, RoomHistoryTrimOutcome::Trimmed { .. }) {
                    return;
                }
                "trim"
            }
            24 => {
                self.cache.state().reload_no_preprocessing().await.unwrap();
                "reload"
            }
            _ if self.random.below(4) == 0 => {
                client.event_cache().unwrap().clear_all_rooms().await.unwrap();
                "reset"
            }
            _ => return,
        };
        *self.seen.entry(name).or_default() += 1;

        // This compares the index to the full computation, once more if `name`
        // did it already.
        recount(&self.cache).await;
    }
}

/// Run random scenarios. The panic message of the comparison doesn't tell which
/// one failed, so print it.
async fn run_scenarios(seeds: Range<u64>, threads: bool) {
    let mut seen = HashMap::<_, usize>::new();
    for seed in seeds {
        println!("seed {seed}");
        let mut scenario = Scenario::new(seed, threads).await;
        for _ in 0..120 {
            scenario.step().await;
        }
        assert_eq!(index_work(&scenario.cache).await.rebuilds, 0, "the index lost track");
        for (name, times) in scenario.seen {
            *seen.entry(name).or_default() += times;
        }
    }
    assert_eq!(seen.len(), 12, "some operations never happened: {seen:?}");
}

#[async_test]
async fn test_random_scenarios_match_the_full_computation_1() {
    run_scenarios(0..3, true).await;
}

#[async_test]
async fn test_random_scenarios_match_the_full_computation_2() {
    run_scenarios(3..6, true).await;
}

#[async_test]
async fn test_random_scenarios_match_the_full_computation_without_threads() {
    run_scenarios(6..9, false).await;
}

/// The unread events at the end of the room, when nothing else is measured.
const UNREAD: usize = 10;

/// The relation targets which are not resident, and mostly not known.
const MISSING_TARGETS: usize = 8;

/// A room with `window` resident events, of which the last [`UNREAD`] ones are
/// unread. A fifth of the events are related to others.
async fn room_with_window(client: &Client, window: usize) -> RoomEventCache {
    let f = factory();
    let events = (0..window)
        .map(|index| {
            let builder_id = id(index);
            match index % 20 {
                3 => thread_reply(&builder_id),
                7 => f.reaction(id(index - 7), "+1").event_id(&builder_id).into_event(),
                9 => f
                    .text_msg("* edit")
                    .edit(id(index - 6), RoomMessageEventContentWithoutRelation::text_plain("a"))
                    .event_id(&builder_id)
                    .into_event(),
                12 => {
                    let poll = OwnedEventId::try_from(format!(
                        "$missing{}:example.invalid",
                        (index / 20) % MISSING_TARGETS
                    ));
                    poll_end(&builder_id, &poll.unwrap())
                }
                _ => message(index),
            }
        })
        .collect::<Vec<_>>();
    for batch in events.chunks(1_000) {
        sync(client, batch.to_vec(), None).await;
    }
    sync_receipt(client, &id(window - UNREAD - 1), ReceiptThread::Unthreaded).await;

    let cache = cache(client).await;
    assert_eq!(cache.events().await.unwrap().len(), window);
    cache
}

/// The events decoded from the stored chunks of all the rooms.
async fn stored_events_decoded(client: &Client) -> u64 {
    let store = client.event_cache_store().lock().await.unwrap();
    store.as_clean().unwrap().persisted_event_read_diagnostics().body_rows_decoded
}

/// The work of the index, and of the full computation, done by `change`. Then
/// the events it decoded from stored chunks: loading a chunk does this, neither
/// way of counting does.
async fn measure(
    client: &Client,
    cache: &RoomEventCache,
    change: impl Future<Output = ()>,
) -> (EventCacheUnreadWork, EventCacheUnreadWork, u64) {
    fn since(after: EventCacheUnreadWork, before: EventCacheUnreadWork) -> EventCacheUnreadWork {
        EventCacheUnreadWork {
            events_parsed: after.events_parsed - before.events_parsed,
            events_visited: after.events_visited - before.events_visited,
            target_lookups: after.target_lookups - before.target_lookups,
            rebuilds: after.rebuilds - before.rebuilds,
        }
    }

    let before = (index_work(cache).await, full_work::get(), stored_events_decoded(client).await);
    change.await;
    (
        since(index_work(cache).await, before.0),
        since(full_work::get(), before.1),
        stored_events_decoded(client).await - before.2,
    )
}

async fn check_work(window: usize) {
    let server = MatrixMockServer::new().await;
    let (client, _directory) = client(&server, true).await;
    let cache = room_with_window(&client, window).await;
    let missing = MISSING_TARGETS.min(window.div_ceil(20)) as u64;

    let print = |name, (index, full, stored): (EventCacheUnreadWork, EventCacheUnreadWork, u64)| {
        println!(
            "| {window} | {name} | {} / {} / {} | {} / {} / {} | {stored} |",
            full.events_visited,
            full.events_parsed,
            full.target_lookups,
            index.events_visited,
            index.events_parsed,
            index.target_lookups
        );
    };
    // Look for the receipt in its chunk, then count the rest of this chunk.
    // Classifying a target may visit the chunks of what relates to it.
    let visited_at_most = 2 * CHUNK as u64;

    let next = window;
    let previous_receipt = id(window - UNREAD - 1);
    let next_receipt = id(window - UNREAD);

    let duplicate = message(window - 1);
    let work = measure(&client, &cache, sync(&client, vec![duplicate], None)).await;
    print("duplicate sync", work);
    assert!(work.0.events_visited <= visited_at_most, "{work:?}");
    assert_eq!((work.0.events_parsed, work.0.target_lookups, work.2), (0, 0, 0));
    assert!(work.1.events_parsed >= window as u64 && work.1.target_lookups == missing);

    for (name, receipt) in [("receipt", next_receipt), ("older receipt", previous_receipt)] {
        let work =
            measure(&client, &cache, sync_receipt(&client, &receipt, ReceiptThread::Main)).await;
        print(name, work);
        assert!(work.0.events_visited <= visited_at_most, "{work:?}");
        assert_eq!((work.0.events_parsed, work.0.target_lookups, work.2), (0, 0, 0));
    }

    let work = measure(&client, &cache, sync(&client, vec![message(next)], None)).await;
    print("one new event", work);
    assert!(work.0.events_visited <= visited_at_most, "{work:?}");
    assert_eq!((work.0.events_parsed, work.0.target_lookups, work.2), (1, 0, 0));

    // One target becomes known, without being resident. Only the chunks with
    // an event that relates to it are visited.
    let store = client.event_cache_store().lock().await.unwrap();
    let target = event_id!("$missing0:example.invalid");
    store.as_clean().unwrap().save_event(room(), thread_reply(target)).await.unwrap();
    drop(store);
    let work = measure(&client, &cache, recount(&cache)).await;
    print("late target", work);
    assert_eq!((work.0.events_parsed, work.0.target_lookups, work.2), (0, 1, 0));
    assert!(work.0.events_visited <= window as u64 + visited_at_most, "{work:?}");

    let work = measure(&client, &cache, recount(&cache)).await;
    assert_eq!((work.0.events_parsed, work.0.target_lookups), (0, 0), "it's known now");

    // The index forgets the events with the linked chunk, and only reads the
    // chunks that are loaded again.
    let work = measure(&client, &cache, unload_and_reload(&client, &cache)).await;
    print("unload, reload the last chunk", work);
    let loaded = cache.events().await.unwrap().len() as u64;
    assert!(loaded <= CHUNK as u64);
    assert_eq!((work.0.events_parsed, work.2), (loaded, loaded));
    assert!(work.0.target_lookups <= missing);

    if window > CHUNK {
        let work = measure(&client, &cache, async {
            cache.pagination().run_backwards_once(20).await.unwrap();
            recount(&cache).await;
        })
        .await;
        print("load a stored chunk", work);
        assert_eq!((work.0.events_parsed, work.2), (CHUNK as u64, CHUNK as u64));
        assert!(work.0.target_lookups <= missing);
        // The stored poll is a thread reply: what relates to it moves.
        assert!(work.0.events_visited <= visited_at_most + 2 * CHUNK as u64, "{work:?}");
    }

    assert_eq!(index_work(&cache).await.rebuilds, 0);
}

#[async_test]
async fn test_work_does_not_depend_on_the_window_100() {
    check_work(100).await;
}

#[async_test]
async fn test_work_does_not_depend_on_the_window_1_000() {
    check_work(1_000).await;
}

#[async_test]
async fn test_work_does_not_depend_on_the_window_10_000() {
    check_work(10_000).await;
}
