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

//! The contiguous run of events around one event.

use std::collections::HashSet;

use matrix_sdk_base::{
    event_cache::{Event, Gap, store::EventCacheStoreLockGuard},
    linked_chunk::{ChunkContent, ChunkIdentifier, ChunkMetadata, LinkedChunkId, RawChunk},
};
use ruma::{EventId, OwnedEventId, RoomId, api::Direction, events::relation::RelationType};

use super::super::{super::EventCacheError, event_linked_chunk::EventLinkedChunk};

/// A contiguous run of known events of a room, around one event.
///
/// "Contiguous" means the run contains no gap: between any two of its
/// consecutive entries the room holds nothing it is missing. Its two ends are
/// therefore either the boundary of the room timeline, a pagination gap, or a
/// chunk of the store that continues the run, which is what makes the run
/// usable as the starting point of a timeline: both ends can be paginated from,
/// and no event is silently skipped.
///
/// The run is as large as the room cache has loaded, so it is neither capped
/// nor centered on the target. When the event isn't loaded, or when the older
/// end of its loaded run isn't, the run is read from the store instead: the
/// chunk of the event with its two neighbours.
#[derive(Clone, Debug)]
pub struct EventLocalWindow {
    /// The events of the run, oldest first.
    pub events: Vec<Event>,

    /// The index of the requested event inside [`Self::events`].
    pub target_index: usize,

    /// The pagination token of the gap immediately before the run.
    ///
    /// `None` means the run starts at the oldest event of the timeline.
    pub prev_token: Option<String>,

    /// The pagination token of the gap immediately after the run.
    ///
    /// `None` means the run ends at the newest event the room cache knows
    /// about; nothing newer is loaded, but a newer event may arrive later.
    pub next_token: Option<String>,

    /// Set when older events of the run are in the store. There is no
    /// [`Self::prev_token`] then.
    pub older_in_store: Option<StoredEnd>,

    /// Set when newer events of the run are in the store. There is no
    /// [`Self::next_token`] then.
    pub newer_in_store: Option<StoredEnd>,
}

/// One end of a run of events that continues in the store.
#[derive(Clone, Debug)]
pub struct StoredEnd {
    /// The chunk at this end of the run.
    pub(in super::super) chunk: ChunkIdentifier,

    /// The event at this end of the run.
    pub(in super::super) event_id: OwnedEventId,
}

/// What follows a stored chunk, in one direction.
pub(in super::super) enum StoredNeighbour {
    /// More events, and where to continue from if there is still something
    /// after them.
    Events { events: Vec<Event>, end: Option<StoredEnd> },

    /// A gap, with its pagination token.
    Gap(String),

    /// Nothing: this is the boundary of the known timeline.
    Boundary,

    /// The chunk isn't in the store anymore.
    Unknown,
}

fn neighbour_of(
    metadata: &[ChunkMetadata],
    chunk: ChunkIdentifier,
    direction: Direction,
) -> Option<&ChunkMetadata> {
    metadata.iter().find(|stored| match direction {
        Direction::Backward => stored.next == Some(chunk),
        Direction::Forward => stored.previous == Some(chunk),
    })
}

/// Load one chunk of a room, wherever it is.
async fn load_chunk(
    store: &EventCacheStoreLockGuard,
    room_id: &RoomId,
    metadata: &ChunkMetadata,
) -> Result<Option<RawChunk<Event, Gap>>, EventCacheError> {
    let linked_chunk_id = LinkedChunkId::Room(room_id);
    let chunk = match metadata.next {
        Some(next) => store.load_previous_chunk(linked_chunk_id, next).await?,
        None => store.load_last_chunk(linked_chunk_id).await?.0,
    };

    Ok(chunk.filter(|chunk| chunk.identifier == metadata.identifier))
}

/// Load what follows `chunk` in the store, in the given direction.
///
/// Empty chunks are skipped.
pub(in super::super) async fn stored_neighbour(
    store: &EventCacheStoreLockGuard,
    room_id: &RoomId,
    chunk: ChunkIdentifier,
    direction: Direction,
) -> Result<StoredNeighbour, EventCacheError> {
    let metadata = store.load_all_chunks_metadata(LinkedChunkId::Room(room_id)).await?;
    neighbour_in(store, room_id, &metadata, chunk, direction).await
}

async fn neighbour_in(
    store: &EventCacheStoreLockGuard,
    room_id: &RoomId,
    metadata: &[ChunkMetadata],
    mut chunk: ChunkIdentifier,
    direction: Direction,
) -> Result<StoredNeighbour, EventCacheError> {
    if !metadata.iter().any(|stored| stored.identifier == chunk) {
        return Ok(StoredNeighbour::Unknown);
    }

    // There are at most as many steps as there are chunks, even if the links of
    // the store were wrong.
    for _ in metadata {
        let Some(neighbour) = neighbour_of(metadata, chunk, direction) else {
            return Ok(StoredNeighbour::Boundary);
        };
        let Some(loaded) = load_chunk(store, room_id, neighbour).await? else {
            return Ok(StoredNeighbour::Unknown);
        };

        let events = match loaded.content {
            ChunkContent::Gap(gap) => return Ok(StoredNeighbour::Gap(gap.token)),
            ChunkContent::Items(events) => events,
        };

        chunk = neighbour.identifier;

        let edge = match direction {
            Direction::Backward => events.first(),
            Direction::Forward => events.last(),
        };
        let Some(edge) = edge else { continue };

        let end = neighbour_of(metadata, chunk, direction)
            .and(edge.event_id())
            .map(|event_id| StoredEnd { chunk, event_id: event_id.to_owned() });

        return Ok(StoredNeighbour::Events { events, end });
    }

    Ok(StoredNeighbour::Unknown)
}

/// Read from the store a contiguous run of events that contains `event_id`: its
/// chunk, and the neighbours of this chunk.
///
/// Returns `None` if the event isn't in the stored timeline of the room.
pub(super) async fn stored_window_around(
    store: &EventCacheStoreLockGuard,
    room_id: &RoomId,
    event_id: &EventId,
) -> Result<Option<EventLocalWindow>, EventCacheError> {
    let linked_chunk_id = LinkedChunkId::Room(room_id);
    let positions =
        store.filter_duplicated_events(linked_chunk_id, vec![event_id.to_owned()]).await?;
    let Some((_, position)) = positions.into_iter().next() else {
        return Ok(None);
    };

    let metadata = store.load_all_chunks_metadata(linked_chunk_id).await?;
    let target = position.chunk_identifier();
    let Some(target_metadata) = metadata.iter().find(|stored| stored.identifier == target) else {
        return Ok(None);
    };
    let Some(RawChunk { content: ChunkContent::Items(mut events), .. }) =
        load_chunk(store, room_id, target_metadata).await?
    else {
        return Ok(None);
    };

    let (mut prev_token, mut older_in_store) = (None, None);
    match neighbour_in(store, room_id, &metadata, target, Direction::Backward).await? {
        StoredNeighbour::Events { events: mut older, end } => {
            older.append(&mut events);
            events = older;
            older_in_store = end;
        }
        StoredNeighbour::Gap(token) => prev_token = Some(token),
        StoredNeighbour::Boundary => {}
        StoredNeighbour::Unknown => return Ok(None),
    }

    let (mut next_token, mut newer_in_store) = (None, None);
    match neighbour_in(store, room_id, &metadata, target, Direction::Forward).await? {
        StoredNeighbour::Events { events: newer, end } => {
            events.extend(newer);
            newer_in_store = end;
        }
        StoredNeighbour::Gap(token) => next_token = Some(token),
        StoredNeighbour::Boundary => {}
        StoredNeighbour::Unknown => return Ok(None),
    }

    let Some(target_index) = events.iter().position(|event| event.event_id() == Some(event_id))
    else {
        return Ok(None);
    };

    let known = events.iter().filter_map(|event| event.event_id().map(ToOwned::to_owned)).collect();
    events.extend(stored_late_relations(store, room_id, &events, known).await?);

    Ok(Some(EventLocalWindow {
        events,
        target_index,
        prev_token,
        next_token,
        older_in_store,
        newer_in_store,
    }))
}

/// Read the edits, the reactions and the poll events that apply to `events` but
/// are not in `known`, because they happened much later in the room.
///
/// Without them, a run read from the middle of the store would show edited
/// messages as they were at first. None of them is displayed on its own.
pub(in super::super) async fn stored_late_relations(
    store: &EventCacheStoreLockGuard,
    room_id: &RoomId,
    events: &[Event],
    mut known: HashSet<OwnedEventId>,
) -> Result<Vec<Event>, EventCacheError> {
    let filter = [RelationType::Replacement, RelationType::Annotation, RelationType::Reference];
    let mut late = Vec::new();

    for event_id in events.iter().filter_map(|event| event.event_id()) {
        for (related, _) in store.find_event_relations(room_id, event_id, Some(&filter)).await? {
            let Some(related_id) = related.event_id().map(ToOwned::to_owned) else { continue };

            if is_aggregated(&related) && known.insert(related_id) {
                late.push(related);
            }
        }
    }

    Ok(late)
}

/// Whether an event related to another one only changes how the latter is
/// displayed.
fn is_aggregated(event: &Event) -> bool {
    aggregation_target(event).is_some()
}

/// The event that `event` only changes the display of, such as the message that
/// an edit replaces.
pub(in super::super) fn aggregation_target(event: &Event) -> Option<OwnedEventId> {
    #[derive(serde::Deserialize)]
    struct Content {
        #[serde(rename = "m.relates_to")]
        relates_to: Option<RelatesTo>,
    }
    #[derive(serde::Deserialize)]
    struct RelatesTo {
        rel_type: Option<RelationType>,
        event_id: Option<OwnedEventId>,
    }

    let relation = event
        .raw()
        .get_field::<Content>("content")
        .ok()
        .flatten()
        .and_then(|content| content.relates_to)?;

    let is_aggregated = match relation.rel_type {
        Some(RelationType::Replacement | RelationType::Annotation) => true,
        // Any event can be a reference, even a message.
        Some(RelationType::Reference) => {
            event.raw().get_field::<String>("type").ok().flatten().is_some_and(|event_type| {
                matches!(
                    event_type.as_str(),
                    "m.poll.response"
                        | "m.poll.end"
                        | "org.matrix.msc3381.poll.response"
                        | "org.matrix.msc3381.poll.end"
                )
            })
        }
        _ => false,
    };

    is_aggregated.then_some(relation.event_id).flatten()
}

/// Where a run starts, from the point of view of backwards pagination.
enum RunStart {
    /// The first chunk of the linked chunk, with nothing older to load.
    TimelineStart,

    /// A gap chunk, with the token to paginate older events from.
    Token(String),

    /// A chunk the cache has not loaded: no token is known for its predecessor.
    Unknown,
}

/// Return the contiguous run of in-memory events of `chunk` that contains
/// `event_id`.
///
/// Returns `None` if the event is not in memory, or if the run containing it
/// starts after a chunk that has not been loaded (see [`EventLocalWindow`]).
pub(super) fn window_around(
    chunk: &EventLinkedChunk,
    event_id: &EventId,
) -> Option<EventLocalWindow> {
    // Split the in-memory chunks into runs separated by gaps.
    let mut runs: Vec<(RunStart, Vec<&Event>)> = Vec::new();

    let mut start = if chunk.first_chunk().is_definitive_head() {
        RunStart::TimelineStart
    } else {
        RunStart::Unknown
    };

    let mut current: Option<Vec<&Event>> = None;

    for linked_chunk in chunk.chunks() {
        match linked_chunk.content() {
            ChunkContent::Gap(gap) => {
                if let Some(events) = current.take() {
                    runs.push((start, events));
                }

                start = RunStart::Token(gap.token.clone());
            }

            // An empty items chunk (the trailing sentinel, typically) breaks
            // nothing: it belongs to the run it sits in.
            ChunkContent::Items(items) => {
                current.get_or_insert_with(Vec::new).extend(items.iter());
            }
        }
    }

    if let Some(events) = current.take() {
        runs.push((start, events));
    }

    let run_index = runs
        .iter()
        .position(|(_, events)| events.iter().any(|event| event.event_id() == Some(event_id)))?;

    // The gap that ends this run is the one the next run starts after.
    let next_token = match runs.get(run_index + 1).map(|(start, _)| start) {
        Some(RunStart::Token(token)) => Some(token.clone()),
        _ => None,
    };

    let (start, events) = runs.swap_remove(run_index);

    let target_index = events.iter().position(|event| event.event_id() == Some(event_id))?;

    let prev_token = match start {
        RunStart::TimelineStart => None,
        RunStart::Token(token) => Some(token),
        RunStart::Unknown => return None,
    };

    Some(EventLocalWindow {
        events: events.into_iter().cloned().collect(),
        target_index,
        prev_token,
        next_token,
        older_in_store: None,
        newer_in_store: None,
    })
}

#[cfg(test)]
mod tests {
    use matrix_sdk_base::event_cache::Gap;
    use matrix_sdk_test::event_factory::EventFactory;
    use ruma::room_id;

    use super::*;

    fn event_factory() -> EventFactory {
        EventFactory::new()
            .room(room_id!("!local-window:example.org"))
            .sender(ruma::user_id!("@alice:example.org"))
    }

    /// Build a chunk out of `[(gap token before, events…), …]` descriptors; the
    /// first entry's token is unused, since nothing precedes it.
    fn chunk_of(spec: &[(&str, Vec<&str>)]) -> EventLinkedChunk {
        let factory = event_factory();
        let mut chunk = EventLinkedChunk::new();

        for (index, (gap_token, events)) in spec.iter().enumerate() {
            if index > 0 {
                chunk.push_gap(Gap { token: (*gap_token).to_owned() });
            }

            chunk.push_events(events.iter().map(|event_id| {
                factory.text_msg("hello").event_id(EventId::parse(*event_id).unwrap()).into_event()
            }));
        }

        chunk
    }

    #[test]
    fn a_run_between_two_gaps_keeps_both_tokens() {
        let chunk = chunk_of(&[
            ("older", vec!["$a1", "$a2"]),
            ("middle", vec!["$b1", "$b2", "$b3"]),
            ("newer", vec!["$c1"]),
        ]);

        let window = window_around(&chunk, &EventId::parse("$b2").unwrap()).unwrap();

        let event_ids: Vec<_> =
            window.events.iter().map(|event| event.event_id().unwrap().to_owned()).collect();
        assert_eq!(event_ids, ["$b1", "$b2", "$b3"]);
        assert_eq!(window.target_index, 1);
        assert_eq!(window.prev_token.as_deref(), Some("middle"));
        assert_eq!(window.next_token.as_deref(), Some("newer"));
    }

    #[test]
    fn the_newest_run_has_no_next_token() {
        let chunk = chunk_of(&[("older", vec!["$a1"]), ("middle", vec!["$b1", "$b2"])]);

        let window = window_around(&chunk, &EventId::parse("$b1").unwrap()).unwrap();

        assert_eq!(window.prev_token.as_deref(), Some("middle"));
        assert_eq!(window.next_token, None, "the run reaches the newest loaded event");
    }

    #[test]
    fn the_oldest_run_of_a_complete_chunk_starts_the_timeline() {
        let chunk = chunk_of(&[("", vec!["$a1", "$a2"]), ("middle", vec!["$b1"])]);

        let window = window_around(&chunk, &EventId::parse("$a2").unwrap()).unwrap();

        assert_eq!(window.prev_token, None, "nothing older than the first chunk is missing");
        assert_eq!(window.next_token.as_deref(), Some("middle"));
    }

    #[test]
    fn an_event_that_is_not_in_memory_has_no_window() {
        let chunk = chunk_of(&[("", vec!["$a1"])]);

        assert!(window_around(&chunk, &EventId::parse("$unknown").unwrap()).is_none());
    }
}
