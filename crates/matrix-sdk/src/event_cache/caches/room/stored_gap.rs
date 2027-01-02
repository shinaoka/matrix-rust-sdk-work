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

//! Fill a gap of a room timeline where it is in the store, without loading the
//! history above it (Koushi #2724).
//!
//! An ordinary back-pagination reaches a stored gap by loading every chunk
//! above it. Embedder work on rooms nobody displays, such as a history crawl,
//! would do so again for each retry, because those rooms leave memory in
//! between.
//!
//! Matrix desktop fork patch surface: not part of upstream matrix-sdk.

use std::{fmt, sync::Arc};

use matrix_sdk_base::{
    event_cache::{
        Event, Gap,
        store::{
            EventCacheStoreLockGuard,
            read_attribution::{PersistedReadContext, PersistedReadOrigin},
        },
    },
    linked_chunk::{ChunkContent, ChunkIdentifier, LinkedChunkId, RawChunk},
};
use matrix_sdk_common::executor::spawn;
use ruma::RoomId;

use super::{
    super::{
        super::{
            EventsOrigin, Result, RoomEventCacheGenericUpdate,
            deduplicator::{DeduplicationOutcome, filter_duplicate_events},
            history_activity::HistoryPaginationCounts,
        },
        TimelineVectorDiffs,
        pagination::PaginatedCache as _,
    },
    RoomEventCacheInner, RoomEventCacheUpdate,
    pagination::RoomPagination,
};

/// A gap as it was read from the store.
///
/// Two values are equal when they are for the same gap with the same position
/// on the server: a gap that advances is a new one.
#[derive(Clone, PartialEq, Eq)]
pub struct RoomStoredGap {
    chunk: ChunkIdentifier,
    token: String,
}

impl RoomStoredGap {
    /// `None` when `chunk` holds events.
    pub fn from_chunk(chunk: &RawChunk<Event, Gap>) -> Option<Self> {
        match &chunk.content {
            ChunkContent::Gap(gap) => {
                Some(Self { chunk: chunk.identifier, token: gap.token.clone() })
            }
            ChunkContent::Items(_) => None,
        }
    }
}

impl fmt::Debug for RoomStoredGap {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("RoomStoredGap").finish_non_exhaustive()
    }
}

/// What became of a gap.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomStoredGapTransition {
    /// The server had nothing new and pointed no further back. Nothing was
    /// written.
    Unchanged,
    /// The gap is now further back.
    Advanced,
    /// The gap is gone: the history around it is continuous.
    Closed,
    /// The store doesn't hold this gap anymore. Nothing was written.
    Stale,
    /// The server didn't answer. Nothing was written.
    RequestFailed,
}

/// The result of [`RoomPagination::resolve_stored_gap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomStoredGapOutcome {
    /// What became of the gap.
    pub transition: RoomStoredGapTransition,
    /// What this call did. It isn't added to [`EventCache::history_activity`].
    ///
    /// [`EventCache::history_activity`]: crate::event_cache::EventCache::history_activity
    pub counts: HistoryPaginationCounts,
}

/// Read `gap` again. `None` if it isn't there anymore.
async fn reload_gap(
    store: &EventCacheStoreLockGuard,
    room_id: &RoomId,
    gap: &RoomStoredGap,
) -> Result<Option<RawChunk<Event, Gap>>> {
    let chunk =
        store.load_chunk_events_before_position(LinkedChunkId::Room(room_id), gap.chunk, 0).await?;
    Ok(chunk.filter(|chunk| RoomStoredGap::from_chunk(chunk).as_ref() == Some(gap)))
}

impl RoomPagination {
    /// Ask the server once for the history missing at `gap`, and store the
    /// answer in its place.
    ///
    /// The history above the gap stays where it is: an answer that changes
    /// nothing reads one (empty) chunk, and one that does reads at most the
    /// last chunk of the room in addition.
    ///
    /// Unlike an ordinary back-pagination, an answer that holds only known
    /// events closes the gap only if one of them is stored below it. Otherwise
    /// nothing says that the history is continuous, and the gap advances.
    pub async fn resolve_stored_gap(
        &self,
        gap: &RoomStoredGap,
        event_limit: u16,
    ) -> Result<RoomStoredGapOutcome> {
        let cache = self.cache();
        let mut counts = HistoryPaginationCounts { attempts: 1, ..Default::default() };
        let outcome = |transition, counts| Ok(RoomStoredGapOutcome { transition, counts });

        // A caller that goes away while it waits or the server works takes the
        // request with it, and lets the next pagination of this room go on.
        let operation_guard = cache.pagination_operation_lock.clone().write_owned().await;
        {
            let state = cache.state.read().await?;
            if reload_gap(&state.store, &cache.room_id, gap).await?.is_none() {
                counts.gap_invalidated = 1;
                return outcome(RoomStoredGapTransition::Stale, counts);
            }
        }

        let response =
            cache.paginate_backwards_with_network(event_limit, &Some(gap.token.clone())).await;
        counts += HistoryPaginationCounts::of_response(Some(&gap.token), &response);
        let Ok(Some((events, new_token))) = response else {
            return outcome(RoomStoredGapTransition::RequestFailed, counts);
        };
        if events.is_empty() && new_token.as_ref() == Some(&gap.token) {
            counts.gap_unchanged = 1;
            return outcome(RoomStoredGapTransition::Unchanged, counts);
        }

        // From here on, a caller that goes away must not stop this between
        // writing to the store and publishing what changed.
        let cache = cache.clone();
        let gap = gap.clone();
        let read_context = PersistedReadContext::current_or(PersistedReadOrigin::GapRepair);
        spawn(read_context.scope(async move {
            let _operation_guard = operation_guard;
            let transition = store_answer(&cache, &gap, events, new_token, &mut counts).await;
            // Writing made the last chunk resident.
            if let Some(room) = cache.weak_room.get()
                && let Some(event_cache) = room.client().event_cache()
            {
                event_cache.inner.state.unload_unretained_history(Some(&cache.room_id)).await?;
            }
            outcome(transition?, counts)
        }))
        .await
        .expect("storing what was missing at a gap panicked")
    }
}

async fn store_answer(
    cache: &Arc<RoomEventCacheInner>,
    gap: &RoomStoredGap,
    events: Vec<Event>,
    mut new_token: Option<String>,
    counts: &mut HistoryPaginationCounts,
) -> Result<RoomStoredGapTransition> {
    let mut state = cache.state.write().await?;
    let Some(stored_gap) = reload_gap(&state.store, &cache.room_id, gap).await? else {
        counts.gap_invalidated = 1;
        return Ok(RoomStoredGapTransition::Stale);
    };

    let DeduplicationOutcome {
        all_events: mut events,
        in_memory_duplicated_event_ids,
        in_store_duplicated_event_ids,
        non_empty_all_duplicates: all_duplicates,
    } = filter_duplicate_events(
        &state.state.own_user_id,
        &state.store,
        LinkedChunkId::Room(&cache.room_id),
        state.room_linked_chunk(),
        events,
    )
    .await?;
    let duplicates = in_memory_duplicated_event_ids.len() + in_store_duplicated_event_ids.len();
    counts.duplicate_events = duplicates as u64;
    counts.new_events = (events.len() - duplicates) as u64;

    if all_duplicates {
        let reaches_below = in_store_duplicated_event_ids
            .iter()
            .chain(&in_memory_duplicated_event_ids)
            .any(|(_, position)| {
                state.room_linked_chunk().is_chunk_before(position.chunk_identifier(), gap.chunk)
            });
        if reaches_below {
            new_token = None;
        } else if new_token.as_ref() == Some(&gap.token) {
            counts.gap_unchanged = 1;
            return Ok(RoomStoredGapTransition::Unchanged);
        }
        events.clear();
    }

    let linked_chunk = state.room_linked_chunk_mut();
    let first = linked_chunk.first_chunk().identifier();
    let mut gap_is_resident = linked_chunk.chunks().any(|chunk| chunk.identifier() == gap.chunk);
    if !gap_is_resident && stored_gap.next == Some(first) {
        // The first resident chunk links to the gap, so it has to see the
        // change.
        linked_chunk.insert_new_chunk_as_first(stored_gap.clone())?;
        // The store holds this chunk already. Nothing else may be queued at
        // this point, so this precedes the removal of the duplicates.
        let _ = linked_chunk.store_updates().take();
        gap_is_resident = true;
    }

    if !all_duplicates {
        state.remove_events(in_memory_duplicated_event_ids, in_store_duplicated_event_ids);
    }

    // `/messages` was called with `dir=b`, so the newest event comes first.
    events.reverse();
    counts.count_gap(Some(&gap.token), new_token.as_deref(), events.len());
    let transition = if new_token.is_some() {
        RoomStoredGapTransition::Advanced
    } else {
        RoomStoredGapTransition::Closed
    };
    let new_gap = new_token.map(|token| Gap { token });

    if gap_is_resident {
        state.room_linked_chunk_mut().push_backwards_pagination_events(
            Some(gap.chunk),
            new_gap,
            &events,
        );
        state.propagate_changes().await?;
    } else {
        state.replace_stored_gap(&stored_gap, new_gap, &events).await?;
    }
    state.post_process_upserted_events(events.iter(), None).await?;

    let diffs = state.room_linked_chunk_mut().updates_as_vector_diffs();
    if !diffs.is_empty() {
        cache.update_sender.send(
            RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                diffs,
                origin: EventsOrigin::Pagination,
            }),
            Some(RoomEventCacheGenericUpdate { room_id: cache.room_id.clone() }),
        );
    }
    // Publish before unlocking so sync cannot reorder the room diffs.
    drop(state);
    cache.refresh_pending_thread_receipts().await?;
    Ok(transition)
}
