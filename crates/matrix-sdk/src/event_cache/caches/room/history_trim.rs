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

//! Which chunks of a displayed room leave memory (Koushi #2713).
//!
//! Matrix desktop fork patch surface: not part of upstream matrix-sdk.

use matrix_sdk_common::linked_chunk::{ChunkContent, ChunkIdentifier, ChunkMetadata};
use ruma::OwnedEventId;

use super::super::event_linked_chunk::EventLinkedChunk;

/// How much history a displayed room may keep in memory.
#[derive(Clone, Debug)]
pub struct RoomHistoryTrimOptions {
    /// Trim when more events than this are loaded.
    pub trim_above_events: usize,

    /// The number of newest events to keep, rounded up to whole chunks.
    pub keep_events: usize,

    /// Trim when the loaded events are estimated to cost more than this. The
    /// ceiling is soft: `keep_from` wins over it.
    pub max_estimated_bytes: usize,

    /// Estimated cost of one loaded event, without its JSON.
    pub estimated_bytes_per_event: usize,

    /// Estimated cost of one byte of the JSON of a loaded event.
    pub estimated_bytes_per_json_byte: usize,

    /// The oldest event the embedder still needs. Its chunk, the previous one
    /// and all the newer ones are kept.
    pub keep_from: OwnedEventId,
}

/// Why nothing was trimmed although a room is above its limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomHistoryTrimRefusal {
    /// The history is pinned, see [`EventCache::pin_room_history`].
    ///
    /// [`EventCache::pin_room_history`]: crate::event_cache::EventCache::pin_room_history
    Pinned,

    /// A pagination or a gap repair is running.
    Paginating,

    /// `keep_from` isn't loaded, so what is needed is unknown.
    NeededEventNotLoaded,

    /// Everything that is loaded is needed.
    AllNeeded,

    /// There is a gap among the events to keep. Scrolling back wouldn't read
    /// the store past it.
    GapInKeptHistory,

    /// The store doesn't hold exactly what would leave memory.
    NotStored,
}

/// The result of [`RoomEventCache::trim_history`].
///
/// [`RoomEventCache::trim_history`]: super::RoomEventCache::trim_history
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomHistoryTrimOutcome {
    /// The room is within its limits.
    WithinLimits,

    /// The room is above its limits, but it can't be trimmed now.
    Refused(RoomHistoryTrimRefusal),

    /// The oldest events have left memory.
    Trimmed {
        /// How many events have left memory.
        events: usize,
    },
}

struct LoadedChunk {
    identifier: ChunkIdentifier,
    events: usize,
    is_gap: bool,
    estimated_bytes: usize,
}

/// What to unload: every chunk before `new_first_chunk`.
pub(super) struct TrimPlan {
    pub new_first_chunk: ChunkIdentifier,
    /// The chunks to unload, oldest first, with their number of events.
    unloaded: Vec<(ChunkIdentifier, usize)>,
}

impl TrimPlan {
    /// Returns `Err` with the final outcome when there is nothing to unload.
    pub fn new(
        chunk: &EventLinkedChunk,
        options: &RoomHistoryTrimOptions,
    ) -> Result<Self, RoomHistoryTrimOutcome> {
        let chunks = chunk
            .chunks()
            .map(|chunk| match chunk.content() {
                ChunkContent::Gap(_) => LoadedChunk {
                    identifier: chunk.identifier(),
                    events: 0,
                    is_gap: true,
                    estimated_bytes: 0,
                },
                ChunkContent::Items(events) => LoadedChunk {
                    identifier: chunk.identifier(),
                    events: events.len(),
                    is_gap: false,
                    estimated_bytes: events
                        .iter()
                        .map(|event| {
                            options.estimated_bytes_per_event
                                + event.raw().json().get().len()
                                    * options.estimated_bytes_per_json_byte
                        })
                        .sum(),
                },
            })
            .collect::<Vec<_>>();

        let mut events = chunks.iter().map(|chunk| chunk.events).sum::<usize>();
        let mut bytes = chunks.iter().map(|chunk| chunk.estimated_bytes).sum::<usize>();
        let too_many_events = events > options.trim_above_events;

        if !too_many_events && bytes <= options.max_estimated_bytes {
            return Err(RoomHistoryTrimOutcome::WithinLimits);
        }

        let refused = |reason| Err(RoomHistoryTrimOutcome::Refused(reason));

        let Some((needed, _)) =
            chunk.revents().find(|(_, event)| event.event_id() == Some(&options.keep_from))
        else {
            return refused(RoomHistoryTrimRefusal::NeededEventNotLoaded);
        };
        let last_unloadable = chunks
            .iter()
            .position(|chunk| chunk.identifier == needed.chunk_identifier())
            .map_or(0, |index| index.saturating_sub(1));

        let mut first_kept = 0;
        while first_kept < last_unloadable {
            let oldest = &chunks[first_kept];
            let drop_for_events = too_many_events && events - oldest.events >= options.keep_events;
            if !drop_for_events && bytes <= options.max_estimated_bytes {
                break;
            }
            events -= oldest.events;
            bytes -= oldest.estimated_bytes;
            first_kept += 1;
        }

        let (unloaded, kept) = chunks.split_at(first_kept);
        if unloaded.is_empty() {
            return refused(RoomHistoryTrimRefusal::AllNeeded);
        }
        if kept.iter().any(|chunk| chunk.is_gap) {
            return refused(RoomHistoryTrimRefusal::GapInKeptHistory);
        }

        Ok(Self {
            new_first_chunk: kept[0].identifier,
            unloaded: unloaded.iter().map(|chunk| (chunk.identifier, chunk.events)).collect(),
        })
    }

    pub fn unloaded_events(&self) -> usize {
        self.unloaded.iter().map(|(_, events)| events).sum()
    }

    /// Whether the store holds every chunk to unload, linked the same way.
    pub fn is_stored(&self, metadata: &[ChunkMetadata]) -> bool {
        let next_chunks = self
            .unloaded
            .iter()
            .skip(1)
            .map(|(identifier, _)| *identifier)
            .chain([self.new_first_chunk]);

        self.unloaded.iter().zip(next_chunks).all(|((identifier, events), next)| {
            metadata.iter().any(|stored| {
                stored.identifier == *identifier
                    && stored.num_items == *events
                    && stored.next == Some(next)
            })
        })
    }
}
