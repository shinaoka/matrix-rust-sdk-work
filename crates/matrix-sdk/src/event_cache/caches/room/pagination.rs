// Copyright 2024 The Matrix.org Foundation C.I.C.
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

//! The [`RoomPagination`] type makes it possible to paginate a
//! [`RoomEventCache`].
//!
//! [`RoomEventCache`]: super::super::super::RoomEventCache

use std::{
    collections::HashMap,
    fmt,
    iter::empty,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};

use eyeball::{SharedObservable, Subscriber};
use futures_core::{Stream, ready};
use matrix_sdk_base::{
    event_cache::{
        Event, Gap,
        store::read_attribution::{PersistedReadContext, PersistedReadOrigin},
    },
    linked_chunk::{ChunkContent, ChunkIdentifier, LinkedChunkId, RawChunk, Update},
};
use matrix_sdk_common::executor::spawn;
use pin_project_lite::pin_project;
use ruma::{OwnedEventId, OwnedRoomId, api::Direction};
use tokio_util::sync::CancellationToken;
use tracing::{error, trace};

pub use super::super::pagination::PaginationStatus;
use super::{
    super::{
        super::{
            EventCacheError, EventsOrigin, Result, RoomEventCacheGenericUpdate,
            deduplicator::{DeduplicationOutcome, filter_duplicate_events},
            history_activity::{self, HistoryPaginationCounts, HistoryScope},
        },
        TimelineVectorDiffs,
        pagination::{
            BackPaginationOutcome, LoadMoreEventsBackwardsOutcome, PaginatedCache, Pagination,
        },
    },
    RoomEventCacheInner, RoomEventCacheUpdate,
};
use crate::{
    event_cache::caches::pagination::SharedPaginationStatus,
    room::{MessagesOptions, WeakRoom},
};

/// Whether the persisted room timeline is known to be continuous.
// Matrix desktop fork patch surface: opaque persisted-gap inspection for
// koushi #260. Pagination tokens and linked-chunk identifiers stay SDK-owned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomTimelineContinuity {
    /// No persisted timeline evidence exists yet.
    Unknown,
    /// One or more repairable gaps exist.
    Gapped,
    /// The persisted timeline contains no gaps and has a definitive start.
    Complete,
}

/// An opaque handle for one persisted room timeline gap.
#[derive(Clone, PartialEq, Eq)]
pub struct RoomTimelineGapHandle {
    room_id: OwnedRoomId,
    snapshot_id: u64,
    chunk_identifier: ChunkIdentifier,
    token: String,
}

impl fmt::Debug for RoomTimelineGapHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("RoomTimelineGapHandle").finish_non_exhaustive()
    }
}

/// A token-free description of one persisted room timeline gap.
#[derive(Clone, PartialEq, Eq)]
pub struct RoomTimelineGapDescriptor {
    /// Opaque, snapshot-scoped handle used to request repair.
    pub handle: RoomTimelineGapHandle,
    /// Revision of the persisted gap topology observed with this descriptor.
    pub revision: u64,
    /// Nearest known event on the older side of the gap.
    pub older_event_id: Option<OwnedEventId>,
    /// Nearest known event on the newer side of the gap.
    pub newer_event_id: Option<OwnedEventId>,
}

impl fmt::Debug for RoomTimelineGapDescriptor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RoomTimelineGapDescriptor")
            .field("handle", &self.handle)
            .field("revision", &self.revision)
            .field("has_older_boundary", &self.older_event_id.is_some())
            .field("has_newer_boundary", &self.newer_event_id.is_some())
            .finish()
    }
}

/// Content-free counters for one room-timeline gap inspection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoomTimelineGapInspectionDiagnostics {
    /// Number of persisted chunks whose metadata was scanned.
    pub scanned_chunks: usize,
    /// Number of event bodies decoded while resolving gap boundaries.
    pub event_bodies_decoded: usize,
    /// Wall-clock duration of the inspection, in milliseconds.
    pub duration_ms: u64,
}

/// Snapshot of the persisted gap topology for a room.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoomTimelineGapInspection {
    /// Overall continuity proven by the persisted linked chunk.
    pub continuity: RoomTimelineContinuity,
    /// Gaps ordered from oldest to newest.
    pub gaps: Vec<RoomTimelineGapDescriptor>,
    /// Content-free counters for this inspection.
    pub diagnostics: RoomTimelineGapInspectionDiagnostics,
}

/// Limits one targeted gap-repair operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomTimelineGapRepairBudget {
    /// Maximum number of events requested from the homeserver.
    pub event_limit: u16,
    /// Maximum number of persisted chunks revealed into the live cache before
    /// the selected gap is reached.
    pub cached_chunk_limit: u16,
}

/// Identifies the actor-owned projection produced by one targeted gap repair.
///
/// The identifier is carried through the event cache and UI timeline so the
/// application can fence rendering on the exact repair-produced diff rather
/// than on an unrelated pagination or sync batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct RoomTimelineGapProjectionId {
    /// Generation of the application timeline actor that owns the repair.
    pub actor_generation: u64,
    /// Actor-local generation of the targeted repair operation.
    pub repair_generation: u64,
}

/// Outcome of one authoritative room live-tail refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomLiveTailRefreshOutcome {
    /// The network phase was cancelled before a response was received.
    Cancelled,
    /// The response proved that the cached live edge was already current.
    Unchanged,
    /// The response overlapped the cached live edge and appended newer events.
    Advanced {
        /// Number of newly appended events.
        events: usize,
    },
    /// The response did not overlap the cached live edge and installed a new
    /// tail.
    Detached {
        /// Number of events installed in the refreshed live tail.
        events: usize,
        /// Whether the response retained a token for older history.
        historical_gap_remaining: bool,
    },
    /// The cache changed while the request was in flight.
    Stale,
    /// The room was no longer available to issue the request.
    Failed,
}

/// Privacy-safe reconciliation counters for one live-tail refresh.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoomLiveTailRefreshDiagnostics {
    /// Events in the loaded contiguous suffix captured before the request.
    pub cached_suffix_events: usize,
    /// Response events that carried an event ID.
    pub response_events_with_ids: usize,
    /// Response index of the cached newest event, if reached.
    pub newest_cached_response_index: Option<usize>,
    /// Response index of the selected older cached anchor, if reached.
    pub older_anchor_response_index: Option<usize>,
    /// Response events already present in the loaded linked chunk.
    pub in_memory_duplicates: usize,
    /// Response events present only in the persistent store.
    pub in_store_duplicates: usize,
    /// Response events not previously present in either location.
    pub new_events: usize,
}

/// Result of one authoritative room live-tail refresh.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomLiveTailRefreshResult {
    /// Classification of the refresh.
    pub outcome: RoomLiveTailRefreshOutcome,
    /// Number of events returned by the homeserver before cache deduplication.
    pub returned_events: usize,
    /// Reconciliation counters without event IDs or message content.
    pub diagnostics: RoomLiveTailRefreshDiagnostics,
    /// Final causally tagged publication batch, if any.
    pub last_projection_batch: Option<u32>,
}

/// Cancellation handle for the network phase of a room live-tail refresh.
#[derive(Clone, Default)]
pub struct RoomLiveTailRefreshCancellation {
    cancellation: CancellationToken,
}

impl RoomLiveTailRefreshCancellation {
    /// Create a cancellation handle.
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancel the network phase of the associated live-tail refresh.
    pub fn cancel(&self) {
        self.cancellation.cancel();
    }

    pub(super) async fn cancelled(&self) {
        self.cancellation.cancelled().await;
    }
}

impl fmt::Debug for RoomLiveTailRefreshCancellation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("RoomLiveTailRefreshCancellation(..)")
    }
}

/// Result of one bounded targeted gap-repair request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomTimelineGapRepairOutcome {
    /// The descriptor no longer matches the persisted gap topology.
    Stale,
    /// The selected gap was not reached within the cache-reveal budget. The
    /// caller may re-inspect and continue with another bounded operation.
    Deferred {
        /// Number of persisted chunks revealed by this operation.
        cached_chunks_loaded: usize,
    },
    /// The owning client shut down before the request could be sent.
    Failed,
    /// Events were added, but the server returned another pagination token.
    Progress {
        /// Number of events returned by this request after deduplication.
        events: usize,
    },
    /// The selected gap was removed while another gap remains elsewhere.
    BoundariesJoined {
        /// Number of events returned by this request after deduplication.
        events: usize,
    },
    /// The selected gap was removed and the timeline start is now proven.
    StartReached {
        /// Number of events returned by this request after deduplication.
        events: usize,
    },
}

/// Outcome plus the final causally tagged timeline projection batch, if any.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomTimelineGapRepairResult {
    /// Coarse topology outcome of the bounded repair.
    pub outcome: RoomTimelineGapRepairOutcome,
    /// Final tagged projection batch published by this operation, if any.
    pub last_projection_batch: Option<u32>,
}

impl RoomTimelineGapRepairResult {
    fn new(outcome: RoomTimelineGapRepairOutcome, last_projection_batch: Option<u32>) -> Self {
        Self { outcome, last_projection_batch }
    }
}

fn invalid_gap_topology(details: impl Into<String>) -> EventCacheError {
    EventCacheError::InvalidLinkedChunkMetadata { details: details.into() }
}

pub(super) fn order_persisted_chunks(
    chunks: Vec<RawChunk<Event, Gap>>,
) -> Result<Vec<RawChunk<Event, Gap>>> {
    if chunks.is_empty() {
        return Ok(Vec::new());
    }

    let total = chunks.len();
    let heads = chunks.iter().filter(|chunk| chunk.previous.is_none()).count();
    if heads != 1 {
        return Err(invalid_gap_topology("persisted room timeline must have exactly one head"));
    }

    let mut by_identifier =
        chunks.into_iter().map(|chunk| (chunk.identifier, chunk)).collect::<HashMap<_, _>>();
    if by_identifier.len() != total {
        return Err(invalid_gap_topology("persisted room timeline contains duplicate chunks"));
    }

    let head = by_identifier
        .values()
        .find(|chunk| chunk.previous.is_none())
        .map(|chunk| chunk.identifier)
        .expect("the head count was checked above");
    let mut ordered = Vec::with_capacity(total);
    let mut current = Some(head);
    let mut previous = None;

    while let Some(identifier) = current {
        let Some(chunk) = by_identifier.remove(&identifier) else {
            return Err(invalid_gap_topology("persisted room timeline contains a broken link"));
        };
        if chunk.previous != previous {
            return Err(invalid_gap_topology("persisted room timeline links are inconsistent"));
        }
        current = chunk.next;
        previous = Some(chunk.identifier);
        ordered.push(chunk);
    }

    if !by_identifier.is_empty() {
        return Err(invalid_gap_topology("persisted room timeline contains detached chunks"));
    }
    Ok(ordered)
}

fn cached_chunks_required_for_gap(
    persisted: &[RawChunk<Event, Gap>],
    current_first: ChunkIdentifier,
    target: ChunkIdentifier,
) -> Option<usize> {
    let first = persisted.iter().position(|chunk| chunk.identifier == current_first)?;
    let target = persisted.iter().position(|chunk| chunk.identifier == target)?;
    (target <= first).then(|| first - target)
}

fn mix_revision(revision: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *revision ^= u64::from(*byte);
        *revision = revision.wrapping_mul(0x100000001b3);
    }
}

pub(super) fn inspect_ordered_chunks(
    room_id: &OwnedRoomId,
    snapshot_id: u64,
    topology_generation: u64,
    chunks: &[RawChunk<Event, Gap>],
) -> RoomTimelineGapInspection {
    if chunks.is_empty() {
        return RoomTimelineGapInspection {
            continuity: RoomTimelineContinuity::Unknown,
            gaps: Vec::new(),
            diagnostics: RoomTimelineGapInspectionDiagnostics::default(),
        };
    }

    let gap_data = chunks
        .iter()
        .enumerate()
        .filter_map(|(index, chunk)| match &chunk.content {
            ChunkContent::Items(_) => None,
            ChunkContent::Gap(gap) => {
                let older_event_id =
                    chunks[..index].iter().rev().find_map(|chunk| match &chunk.content {
                        ChunkContent::Gap(_) => None,
                        ChunkContent::Items(events) => events
                            .iter()
                            .rev()
                            .find_map(|event| event.event_id().map(|id| id.to_owned())),
                    });
                let newer_event_id =
                    chunks[index + 1..].iter().find_map(|chunk| match &chunk.content {
                        ChunkContent::Gap(_) => None,
                        ChunkContent::Items(events) => {
                            events.iter().find_map(|event| event.event_id().map(|id| id.to_owned()))
                        }
                    });
                Some((chunk.identifier, gap.token.clone(), older_event_id, newer_event_id))
            }
        })
        .collect::<Vec<_>>();

    let mut revision = 0xcbf29ce484222325;
    mix_revision(&mut revision, &snapshot_id.to_le_bytes());
    mix_revision(&mut revision, &topology_generation.to_le_bytes());

    let gaps = gap_data
        .into_iter()
        .map(|(chunk_identifier, token, older_event_id, newer_event_id)| {
            RoomTimelineGapDescriptor {
                handle: RoomTimelineGapHandle {
                    room_id: room_id.clone(),
                    snapshot_id,
                    chunk_identifier,
                    token,
                },
                revision,
                older_event_id,
                newer_event_id,
            }
        })
        .collect::<Vec<_>>();

    RoomTimelineGapInspection {
        continuity: if gaps.is_empty() {
            RoomTimelineContinuity::Complete
        } else {
            RoomTimelineContinuity::Gapped
        },
        gaps,
        diagnostics: RoomTimelineGapInspectionDiagnostics::default(),
    }
}

#[cfg(test)]
mod gap_snapshot_tests {
    use matrix_sdk_base::{
        event_cache::{Event, Gap},
        linked_chunk::{ChunkContent, ChunkIdentifier, RawChunk},
    };
    use ruma::OwnedRoomId;

    use super::{cached_chunks_required_for_gap, inspect_ordered_chunks};

    #[test]
    fn cached_chunks_required_for_gap_tracks_persisted_reveal_distance() {
        let chunks = (0..5)
            .map(|identifier| RawChunk {
                content: ChunkContent::Items(Vec::new()),
                previous: (identifier > 0).then(|| ChunkIdentifier::new(identifier - 1)),
                identifier: ChunkIdentifier::new(identifier),
                next: (identifier < 4).then(|| ChunkIdentifier::new(identifier + 1)),
            })
            .collect::<Vec<RawChunk<Event, Gap>>>();

        let cases = [(3, 3, Some(0)), (3, 2, Some(1)), (4, 1, Some(3)), (2, 3, None), (3, 9, None)];

        for (current_first, target, expected) in cases {
            assert_eq!(
                cached_chunks_required_for_gap(
                    &chunks,
                    ChunkIdentifier::new(current_first),
                    ChunkIdentifier::new(target),
                ),
                expected,
            );
        }
    }

    #[test]
    fn reconstructed_room_state_invalidates_old_gap_descriptors() {
        let chunks: Vec<RawChunk<Event, Gap>> = vec![
            RawChunk {
                content: ChunkContent::Items(Vec::new()),
                previous: None,
                identifier: ChunkIdentifier::new(0),
                next: Some(ChunkIdentifier::new(1)),
            },
            RawChunk {
                content: ChunkContent::Gap(Gap { token: "private".to_owned() }),
                previous: Some(ChunkIdentifier::new(0)),
                identifier: ChunkIdentifier::new(1),
                next: Some(ChunkIdentifier::new(2)),
            },
            RawChunk {
                content: ChunkContent::Items(Vec::new()),
                previous: Some(ChunkIdentifier::new(1)),
                identifier: ChunkIdentifier::new(2),
                next: None,
            },
        ];
        let room_id = OwnedRoomId::try_from("!snapshot:example.org").unwrap();

        let first = inspect_ordered_chunks(&room_id, 1, 0, &chunks);
        let reconstructed = inspect_ordered_chunks(&room_id, 2, 0, &chunks);

        assert_ne!(first.gaps, reconstructed.gaps);
    }

    #[test]
    fn public_revision_does_not_fingerprint_the_private_gap_token() {
        let room_id = OwnedRoomId::try_from("!token-opacity:example.org").unwrap();
        let chunks_with_token = |token: &str| -> Vec<RawChunk<Event, Gap>> {
            vec![RawChunk {
                content: ChunkContent::Gap(Gap { token: token.to_owned() }),
                previous: None,
                identifier: ChunkIdentifier::new(0),
                next: None,
            }]
        };

        let first = inspect_ordered_chunks(&room_id, 7, 11, &chunks_with_token("candidate-a"));
        let second = inspect_ordered_chunks(&room_id, 7, 11, &chunks_with_token("candidate-b"));

        assert_eq!(first.gaps[0].revision, second.gaps[0].revision);
        assert_ne!(first.gaps[0].handle, second.gaps[0].handle);
    }
}

pin_project! {
    /// A subscriber to a [`PaginationStatus`].
    ///
    /// This is a manual implementation of a map function on top of an internal
    /// type representing a [`PaginationStatus`].
    pub struct PaginationStatusSubscriber {
        #[pin]
        subscriber: Subscriber<SharedPaginationStatus>,
    }
}

#[cfg(not(tarpaulin_include))]
impl fmt::Debug for PaginationStatusSubscriber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaginationStatusSubscriber").finish_non_exhaustive()
    }
}

impl PaginationStatusSubscriber {
    fn map(from: SharedPaginationStatus) -> PaginationStatus {
        match from {
            SharedPaginationStatus::Idle { hit_timeline_start } => {
                PaginationStatus::Idle { hit_timeline_start }
            }
            SharedPaginationStatus::Paginating { .. } => PaginationStatus::Paginating,
        }
    }

    pub fn get(&self) -> PaginationStatus {
        Self::map(self.subscriber.get())
    }

    pub async fn next(&mut self) -> Option<PaginationStatus> {
        self.subscriber.next().await.map(Self::map)
    }

    pub fn next_now(&mut self) -> PaginationStatus {
        Self::map(self.subscriber.next_now())
    }
}

impl Stream for PaginationStatusSubscriber {
    type Item = PaginationStatus;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(ready!(self.project().subscriber.as_mut().poll_next(cx)).map(Self::map))
    }
}

/// An API object to run pagination queries on a [`RoomEventCache`].
///
/// Can be created with [`RoomEventCache::pagination()`].
///
/// [`RoomEventCache`]: super::super::super::RoomEventCache
/// [`RoomEventCache::pagination()`]: super::super::super::RoomEventCache::pagination
#[allow(missing_debug_implementations)]
#[derive(Clone)]
pub struct RoomPagination(Pagination<Arc<RoomEventCacheInner>>);

impl RoomPagination {
    /// Construct a new [`RoomPagination`].
    pub(super) fn new(cache: Arc<RoomEventCacheInner>) -> Self {
        Self(Pagination::new(cache))
    }

    pub(super) fn cache(&self) -> &Arc<RoomEventCacheInner> {
        &self.0.cache
    }

    /// Starts a back-pagination for the requested number of events.
    ///
    /// This automatically takes care of waiting for a pagination token from
    /// sync, if we haven't done that before.
    ///
    /// It will run multiple back-paginations until one of these two conditions
    /// is met:
    ///
    /// - either we've reached the start of the timeline,
    /// - or we've obtained enough events to fulfill the requested number of
    ///   events.
    pub async fn run_backwards_until(
        &self,
        num_requested_events: u16,
    ) -> Result<BackPaginationOutcome> {
        let mut events = Vec::new();

        loop {
            let outcome = self.run_backwards_once_serialized(num_requested_events).await?;
            let reached_start = outcome.reached_start;
            events.extend(outcome.events);
            if reached_start || events.len() >= usize::from(num_requested_events) {
                return Ok(BackPaginationOutcome { reached_start, events });
            }
        }
    }

    /// Run a single back-pagination for the requested number of events.
    ///
    /// This automatically takes care of waiting for a pagination token from
    /// sync, if we haven't done that before.
    pub async fn run_backwards_once(&self, batch_size: u16) -> Result<BackPaginationOutcome> {
        self.run_backwards_once_serialized(batch_size).await
    }

    async fn run_backwards_once_serialized(
        &self,
        batch_size: u16,
    ) -> Result<BackPaginationOutcome> {
        let status = self.0.cache.shared_pagination_status.subscribe();

        loop {
            if let SharedPaginationStatus::Paginating { shared_task } = status.get() {
                if let Some(outcome) = shared_task.outcome().await? {
                    return Ok(outcome);
                }
                continue;
            }

            return self.0.run_backwards_once(batch_size).await;
        }
    }

    /// Inspect all persisted room-timeline gaps without exposing SDK
    /// pagination tokens or linked-chunk identifiers.
    pub async fn inspect_timeline_gaps(&self) -> Result<RoomTimelineGapInspection> {
        let started = Instant::now();
        let state = self.0.cache.state.read().await?;
        // Topology-first store path: a healthy chain performs no event-body
        // reads; a gapped chain decodes only the boundary events needed to
        // identify the nearest older/newer events around each gap.
        let topology =
            state.store.load_chunk_topology(LinkedChunkId::Room(&state.state.room_id)).await?;
        let chunks = order_persisted_chunks(topology.chunks)?;
        let mut inspection = inspect_ordered_chunks(
            &state.state.room_id,
            state.gap_snapshot_id(),
            state.gap_topology_generation(),
            &chunks,
        );
        inspection.diagnostics = RoomTimelineGapInspectionDiagnostics {
            scanned_chunks: chunks.len(),
            event_bodies_decoded: topology.event_bodies_decoded,
            duration_ms: started.elapsed().as_millis() as u64,
        };
        Ok(inspection)
    }

    /// Repair one gap while causally tagging any published timeline update.
    pub async fn repair_timeline_gap_with_projection(
        &self,
        descriptor: &RoomTimelineGapDescriptor,
        budget: RoomTimelineGapRepairBudget,
        projection: RoomTimelineGapProjectionId,
    ) -> Result<RoomTimelineGapRepairResult> {
        self.repair_timeline_gap_task(descriptor, budget, Some(projection)).await
    }

    async fn repair_timeline_gap_task(
        &self,
        descriptor: &RoomTimelineGapDescriptor,
        budget: RoomTimelineGapRepairBudget,
        projection: Option<RoomTimelineGapProjectionId>,
    ) -> Result<RoomTimelineGapRepairResult> {
        let pagination = self.clone();
        let descriptor = descriptor.clone();
        let read_context = PersistedReadContext::current_or(PersistedReadOrigin::GapRepair);
        let task = spawn(read_context.scope(async move {
            pagination.repair_timeline_gap_inner(&descriptor, budget, projection).await
        }));

        task.await.expect("targeted room-timeline gap repair task panicked")
    }

    async fn repair_timeline_gap_inner(
        &self,
        descriptor: &RoomTimelineGapDescriptor,
        budget: RoomTimelineGapRepairBudget,
        projection: Option<RoomTimelineGapProjectionId>,
    ) -> Result<RoomTimelineGapRepairResult> {
        let _operation_guard = self.0.cache.pagination_operation_lock.write().await;
        let mut last_projection_batch = None;
        let record = |counts| {
            history_activity::record_counts(&self.0.cache.weak_room, HistoryScope::Room, counts);
        };
        record(HistoryPaginationCounts { attempts: 1, ..Default::default() });

        // Revalidate against fresh links and boundary events at every step.
        // Only the reveal loop below needs complete chunks, under its budget.
        let (prev_token, cached_chunks_loaded) = {
            let mut state = self.0.cache.state.write().await?;
            let persisted = state
                .store
                .load_chunk_topology(LinkedChunkId::Room(&state.state.room_id))
                .await?
                .chunks;
            let persisted = order_persisted_chunks(persisted)?;
            let current = inspect_ordered_chunks(
                &state.state.room_id,
                state.gap_snapshot_id(),
                state.gap_topology_generation(),
                &persisted,
            );
            if !current.gaps.iter().any(|gap| gap == descriptor) {
                return Ok(RoomTimelineGapRepairResult::new(
                    RoomTimelineGapRepairOutcome::Stale,
                    last_projection_batch,
                ));
            }

            let target_is_resident = state
                .room_linked_chunk()
                .chunks()
                .any(|chunk| chunk.identifier() == descriptor.handle.chunk_identifier);
            let cached_chunks_required = if target_is_resident {
                0
            } else {
                let current_first = state
                    .room_linked_chunk()
                    .chunks()
                    .next()
                    .expect("a linked chunk is never empty")
                    .identifier();
                let Some(required) = cached_chunks_required_for_gap(
                    &persisted,
                    current_first,
                    descriptor.handle.chunk_identifier,
                ) else {
                    return Ok(RoomTimelineGapRepairResult::new(
                        RoomTimelineGapRepairOutcome::Stale,
                        last_projection_batch,
                    ));
                };
                required
            };
            let mut cached_chunks_loaded = 0usize;

            loop {
                if let Some(chunk) = state
                    .room_linked_chunk()
                    .chunks()
                    .find(|chunk| chunk.identifier() == descriptor.handle.chunk_identifier)
                {
                    let ChunkContent::Gap(gap) = chunk.content() else {
                        return Ok(RoomTimelineGapRepairResult::new(
                            RoomTimelineGapRepairOutcome::Stale,
                            last_projection_batch,
                        ));
                    };
                    break (Some(gap.token.clone()), cached_chunks_loaded);
                }

                if cached_chunks_loaded >= cached_chunks_required
                    || cached_chunks_loaded >= usize::from(budget.cached_chunk_limit)
                {
                    break (None, cached_chunks_loaded);
                }

                let first = state
                    .room_linked_chunk()
                    .chunks()
                    .next()
                    .expect("a linked chunk is never empty")
                    .identifier();
                let Some(previous) = state
                    .store
                    .load_previous_chunk(LinkedChunkId::Room(&state.state.room_id), first)
                    .await?
                else {
                    return Ok(RoomTimelineGapRepairResult::new(
                        RoomTimelineGapRepairOutcome::Stale,
                        last_projection_batch,
                    ));
                };

                history_activity::record_room_chunk(
                    &self.0.cache.weak_room,
                    &previous,
                    first,
                    state.room_linked_chunk().chunks().nth(1).is_none(),
                );
                state.room_linked_chunk_mut().insert_new_chunk_as_first(previous)?;
                let _ = state.room_linked_chunk_mut().store_updates().take();
                let cache_diffs = state.room_linked_chunk_mut().updates_as_vector_diffs();
                if !cache_diffs.is_empty() {
                    let projection_batch = last_projection_batch.unwrap_or(0) + 1;
                    // There is no cancellation point between mutating the
                    // in-memory linked chunk and publishing
                    // its diffs. A cancelled repair can
                    // therefore never leave subscribers behind the cache state.
                    self.0.cache.update_sender.send(
                        RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                            diffs: cache_diffs,
                            origin: projection.map_or(EventsOrigin::Cache, |projection| {
                                EventsOrigin::GapRepair {
                                    actor_generation: projection.actor_generation,
                                    repair_generation: projection.repair_generation,
                                    projection_batch,
                                }
                            }),
                        }),
                        Some(RoomEventCacheGenericUpdate { room_id: self.0.cache.room_id.clone() }),
                    );
                    last_projection_batch = Some(projection_batch);
                }
                cached_chunks_loaded += 1;
            }
        };

        let Some(prev_token) = prev_token else {
            return Ok(RoomTimelineGapRepairResult::new(
                RoomTimelineGapRepairOutcome::Deferred { cached_chunks_loaded },
                last_projection_batch,
            ));
        };

        let request_result = self
            .0
            .cache
            .paginate_backwards_with_network(budget.event_limit, &Some(prev_token.clone()))
            .await;
        record(HistoryPaginationCounts::of_response(Some(&prev_token), &request_result));

        let mut state = self.0.cache.state.write().await?;
        let persisted = state
            .store
            .load_chunk_topology(LinkedChunkId::Room(&state.state.room_id))
            .await?
            .chunks;
        let current = inspect_ordered_chunks(
            &state.state.room_id,
            state.gap_snapshot_id(),
            state.gap_topology_generation(),
            &order_persisted_chunks(persisted)?,
        );
        if !current.gaps.iter().any(|gap| gap == descriptor) {
            record(HistoryPaginationCounts { gap_invalidated: 1, ..Default::default() });
            return Ok(RoomTimelineGapRepairResult::new(
                RoomTimelineGapRepairOutcome::Stale,
                last_projection_batch,
            ));
        }
        let target_still_matches = state.room_linked_chunk().chunks().any(|chunk| {
            chunk.identifier() == descriptor.handle.chunk_identifier
                && matches!(chunk.content(), ChunkContent::Gap(gap) if gap.token == prev_token)
        });
        if !target_still_matches {
            record(HistoryPaginationCounts { gap_invalidated: 1, ..Default::default() });
            return Ok(RoomTimelineGapRepairResult::new(
                RoomTimelineGapRepairOutcome::Stale,
                last_projection_batch,
            ));
        }

        let Some((events, new_token)) = request_result? else {
            return Ok(RoomTimelineGapRepairResult::new(
                RoomTimelineGapRepairOutcome::Failed,
                last_projection_batch,
            ));
        };

        let gap_count_before = current.gaps.len();
        let DeduplicationOutcome {
            all_events: mut events,
            in_memory_duplicated_event_ids,
            in_store_duplicated_event_ids,
            non_empty_all_duplicates: all_duplicates,
        } = {
            let room_linked_chunk = state.room_linked_chunk();
            filter_duplicate_events(
                &state.state.own_user_id,
                &state.store,
                LinkedChunkId::Room(&state.state.room_id),
                room_linked_chunk,
                events,
            )
            .await?
        };

        let duplicates = in_memory_duplicated_event_ids.len() + in_store_duplicated_event_ids.len();
        let mut counts = HistoryPaginationCounts {
            duplicate_events: duplicates as u64,
            new_events: (events.len() - duplicates) as u64,
            ..Default::default()
        };
        let mut new_token = new_token;
        if !all_duplicates {
            state.remove_events(in_memory_duplicated_event_ids, in_store_duplicated_event_ids);
        } else {
            events.clear();
            new_token = None;
        }

        let events_count = events.len();
        let topo_ordered_events = events.iter().rev().cloned().collect::<Vec<_>>();
        counts.count_gap(Some(&prev_token), new_token.as_deref(), events_count);
        let new_gap = new_token.map(|token| Gap { token });
        let _reached_start = state.room_linked_chunk_mut().push_backwards_pagination_events(
            Some(descriptor.handle.chunk_identifier),
            new_gap,
            &topo_ordered_events,
        );
        // Flush the linked-chunk updates to the EventCacheStore before
        // post-processing, so the persisted inspection below proves the repair
        // survives cache reconstruction.
        state.propagate_changes().await?;
        record(counts);
        state.post_process_upserted_events(topo_ordered_events.iter(), None).await?;
        let timeline_event_diffs = state.room_linked_chunk_mut().updates_as_vector_diffs();
        let persisted_after = state
            .store
            .load_chunk_topology(LinkedChunkId::Room(&state.state.room_id))
            .await?
            .chunks;
        let after = inspect_ordered_chunks(
            &state.state.room_id,
            state.gap_snapshot_id(),
            state.gap_topology_generation(),
            &order_persisted_chunks(persisted_after)?,
        );
        drop(state);

        if !timeline_event_diffs.is_empty() {
            let projection_batch = last_projection_batch.unwrap_or(0) + 1;
            self.0.cache.update_sender.send(
                RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                    diffs: timeline_event_diffs,
                    origin: projection.map_or(EventsOrigin::Pagination, |projection| {
                        EventsOrigin::GapRepair {
                            actor_generation: projection.actor_generation,
                            repair_generation: projection.repair_generation,
                            projection_batch,
                        }
                    }),
                }),
                Some(RoomEventCacheGenericUpdate { room_id: self.0.cache.room_id.clone() }),
            );
            last_projection_batch = Some(projection_batch);
        }
        self.0.cache.refresh_pending_thread_receipts().await?;

        let outcome = if after.continuity == RoomTimelineContinuity::Complete {
            RoomTimelineGapRepairOutcome::StartReached { events: events_count }
        } else if after.gaps.len() >= gap_count_before {
            RoomTimelineGapRepairOutcome::Progress { events: events_count }
        } else {
            RoomTimelineGapRepairOutcome::BoundariesJoined { events: events_count }
        };
        Ok(RoomTimelineGapRepairResult::new(outcome, last_projection_batch))
    }

    /// Returns a subscriber to the pagination status.
    pub fn status(&self) -> PaginationStatusSubscriber {
        PaginationStatusSubscriber { subscriber: self.0.cache.status().subscribe() }
    }

    /// Load the next disk chunk backward from the cache, without going to the
    /// network.
    ///
    /// Returns [`LoadMoreEventsBackwardsOutcome`] which is either a gap, the
    /// start of the timeline, or a set of events loaded from disk.
    #[cfg(test)]
    pub(super) async fn load_more_events_backwards(
        &self,
    ) -> Result<LoadMoreEventsBackwardsOutcome> {
        self.0.cache.load_more_events_backwards().await
    }
}

impl PaginatedCache for Arc<RoomEventCacheInner> {
    fn status(&self) -> &SharedObservable<SharedPaginationStatus> {
        &self.shared_pagination_status
    }

    fn history_scope(&self) -> (&WeakRoom, HistoryScope) {
        (&self.weak_room, HistoryScope::Room)
    }

    fn pagination_operation_lock(&self) -> Option<Arc<tokio::sync::RwLock<()>>> {
        Some(self.pagination_operation_lock.clone())
    }

    async fn load_more_events_backwards(&self) -> Result<LoadMoreEventsBackwardsOutcome> {
        let mut state = self.state.write().await?;

        // If any in-memory chunk is a gap, don't load more events, and let the
        // caller resolve the gap.
        if let Some(prev_token) = state.room_linked_chunk().rgap().map(|gap| gap.token) {
            return Ok(LoadMoreEventsBackwardsOutcome::Gap {
                prev_token: Some(prev_token),
                waited_for_initial_prev_token: state.waited_for_initial_prev_token(),
            });
        }

        let prev_first_chunk = state.room_linked_chunk().first_chunk();
        let prev_first_chunk_id = prev_first_chunk.identifier();

        // The first chunk is not a gap, we can load its previous chunk.
        let linked_chunk_id = LinkedChunkId::Room(&state.state.room_id);
        let new_first_chunk = match state
            .store
            .load_previous_chunk(linked_chunk_id, prev_first_chunk.identifier())
            .await
        {
            Ok(Some(new_first_chunk)) => {
                // All good, let's continue with this chunk.
                new_first_chunk
            }

            Ok(None) => {
                // If we never received events for this room, this means we've
                // never received a sync for that room, because every room must
                // have _at least_ a room creation event. Otherwise, we have
                // reached the start of the timeline.

                if state.room_linked_chunk().events().next().is_some() {
                    // If there's at least one event, this means we've reached
                    // the start of the timeline, since the chunk is fully
                    // loaded.
                    trace!("chunk is fully loaded and non-empty: reached_start=true");
                    return Ok(LoadMoreEventsBackwardsOutcome::StartOfTimeline);
                }

                // Otherwise, start back-pagination from the end of the room.
                return Ok(LoadMoreEventsBackwardsOutcome::Gap {
                    prev_token: None,
                    waited_for_initial_prev_token: state.waited_for_initial_prev_token(),
                });
            }

            Err(err) => {
                error!("error when loading the previous chunk of a linked chunk: {err}");

                // Return the error, and keep the stored chunks: the caller can
                // retry.
                return Err(err.into());
            }
        };

        history_activity::record_room_chunk(
            &self.weak_room,
            &new_first_chunk,
            prev_first_chunk_id,
            state.room_linked_chunk().chunks().nth(1).is_none(),
        );
        let chunk_content = new_first_chunk.content.clone();

        // We've reached the start on disk, if and only if, there was no chunk
        // prior to the one we just loaded.
        //
        // This value is correct, if and only if, it is used for a chunk content
        // of kind `Items`.
        let reached_start = new_first_chunk.previous.is_none();

        if let Err(err) = state.room_linked_chunk_mut().insert_new_chunk_as_first(new_first_chunk) {
            error!("error when inserting the previous chunk into its linked chunk: {err}");

            // Clear storage for this room.
            state
                .store
                .handle_linked_chunk_updates(
                    LinkedChunkId::Room(&state.state.room_id),
                    vec![Update::Clear],
                )
                .await?;

            // Return the error.
            return Err(err.into());
        }

        // ⚠️ Let's not propagate the updates to the store! We already have
        // these data in the store! Let's drain them.
        let _ = state.room_linked_chunk_mut().store_updates().take();

        // However, we want to get updates as `VectorDiff`s.
        let timeline_event_diffs = state.room_linked_chunk_mut().updates_as_vector_diffs();

        Ok(match chunk_content {
            ChunkContent::Gap(gap) => {
                trace!("reloaded chunk from disk (gap)");

                LoadMoreEventsBackwardsOutcome::Gap {
                    prev_token: Some(gap.token),
                    waited_for_initial_prev_token: state.waited_for_initial_prev_token(),
                }
            }

            ChunkContent::Items(events) => {
                trace!(?reached_start, "reloaded chunk from disk ({} items)", events.len());

                // Run the post-processing: no event, no receipt event, but a
                // new event might be acknowledged by a pending receipt, in that
                // case, we want to recompute the read receipts!
                state
                    .post_process_upserted_events(
                        // We don't want to post-process these events: they
                        // are coming from the cache, they have been
                        // post-processed already!
                        empty(),
                        // A back-pagination can't include new read receipt
                        // events, as those are ephemeral events not included in
                        // /messages responses, so we can safely set the receipt
                        // event to None here.
                        //
                        // Note: read receipts may be updated anyhow in the
                        // post-processing step, as the back-pagination may have
                        // revealed the event pointed to by the latest read
                        // receipt.
                        None,
                    )
                    .await?;

                // Send the diffs while the state lock is still held: the
                // indices they carry are only valid if no other change to the
                // linked chunk is sent before them.
                if !timeline_event_diffs.is_empty() {
                    state.update_sender.send(
                        RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                            diffs: timeline_event_diffs,
                            origin: EventsOrigin::Cache,
                        }),
                        Some(RoomEventCacheGenericUpdate { room_id: self.room_id.clone() }),
                    );
                }

                LoadMoreEventsBackwardsOutcome::Events { events, reached_start }
            }
        })
    }

    async fn mark_has_waited_for_initial_prev_token(&self) -> Result<()> {
        *self.state.write().await?.waited_for_initial_prev_token_mut() = true;

        Ok(())
    }

    async fn wait_for_prev_token(&self) {
        self.pagination_batch_token_notifier.notified().await
    }

    async fn paginate_backwards_with_network(
        &self,
        batch_size: u16,
        prev_token: &Option<String>,
    ) -> Result<Option<(Vec<Event>, Option<String>)>> {
        let Some(room) = self.weak_room.get() else {
            // The client is shutting down.
            return Ok(None);
        };

        let mut options = MessagesOptions::new(Direction::Backward).from(prev_token.as_deref());
        options.limit = batch_size.into();

        let response = room
            .messages(options)
            .await
            .map_err(|err| EventCacheError::PaginationError(Arc::new(err)))?;

        Ok(Some((response.chunk, response.end)))
    }

    async fn conclude_backwards_pagination_from_network(
        &self,
        events: Vec<Event>,
        prev_token: Option<String>,
        mut new_token: Option<String>,
    ) -> Result<Option<BackPaginationOutcome>> {
        let mut state = self.state.write().await?;

        // Check that the previous token still exists; otherwise it's a sign
        // that the room's timeline has been cleared.
        let prev_gap_id = if let Some(token) = &prev_token {
            // Find the corresponding gap in the in-memory linked chunk.
            let gap_chunk_id = state.room_linked_chunk().chunk_identifier(|chunk| {
                    matches!(chunk.content(), ChunkContent::Gap(Gap { token: prev_token }) if prev_token == token)
                });

            if gap_chunk_id.is_none() {
                history_activity::record_counts(
                    &self.weak_room,
                    HistoryScope::Room,
                    HistoryPaginationCounts { gap_invalidated: 1, ..Default::default() },
                );
                // We got a previous-batch token from the linked chunk _before_
                // running the request, but it is missing _after_ completing the
                // request.
                //
                // It may be a sign the linked chunk has been reset, but it's
                // fine!
                return Ok(None);
            }

            gap_chunk_id
        } else {
            None
        };

        let DeduplicationOutcome {
            all_events: mut events,
            in_memory_duplicated_event_ids,
            in_store_duplicated_event_ids,
            non_empty_all_duplicates: all_duplicates,
        } = filter_duplicate_events(
            &state.state.own_user_id,
            &state.store,
            LinkedChunkId::Room(&state.state.room_id),
            state.room_linked_chunk(),
            events,
        )
        .await?;

        let duplicates = in_memory_duplicated_event_ids.len() + in_store_duplicated_event_ids.len();
        let mut counts = HistoryPaginationCounts {
            duplicate_events: duplicates as u64,
            new_events: (events.len() - duplicates) as u64,
            ..Default::default()
        };

        // If not all the events have been back-paginated, we need to remove the
        // previous ones, otherwise we can end up with misordered events.
        //
        // Consider the following scenario:
        //
        // - sync returns [D, E, F]
        // - then sync returns [] with a previous batch token PB1, so the
        //   internal linked chunk state is [D, E, F, PB1].
        // - back-paginating with PB1 may return [A, B, C, D, E, F].
        //
        // Only inserting the new events when replacing PB1 would result in a
        // timeline ordering of [D, E, F, A, B, C], which is incorrect. So we do
        // have to remove all the events, in case this happens (see also #4746).

        if !all_duplicates {
            // Let's forget all the previous events.
            state.remove_events(in_memory_duplicated_event_ids, in_store_duplicated_event_ids);
        } else {
            // All new events are duplicated, they can all be ignored.
            events.clear();
            // The gap can be ditched too, as it won't be useful to backpaginate
            // any further.
            new_token = None;
        }

        // `/messages` has been called with `dir=b` (backwards), so the events
        // are in the inverted order; reorder them.
        let topo_ordered_events = events.iter().rev().cloned().collect::<Vec<_>>();

        let new_gap = new_token.as_ref().map(|prev_token| Gap { token: prev_token.clone() });
        let reached_start = state.room_linked_chunk_mut().push_backwards_pagination_events(
            prev_gap_id,
            new_gap,
            &topo_ordered_events,
        );

        // Update the store.
        state.propagate_changes().await?;

        counts.count_gap(prev_token.as_deref(), new_token.as_deref(), events.len());
        history_activity::record_counts(&self.weak_room, HistoryScope::Room, counts);
        history_activity::record_room_gap_closed_before(
            &self.weak_room,
            (new_token.is_none() && events.is_empty())
                .then(|| state.room_linked_chunk().first_chunk().identifier()),
        );

        // Run the post-processing: new events have been inserted, no receipt
        // event, but a new event might be acknowledged by a pending receipt, in
        // that case, we want to recompute the read receipts!
        state
            .post_process_upserted_events(
                // We do want to post-processed these events: they are coming
                // from the network, they have NOT been post-processed already!
                topo_ordered_events.iter(),
                // A back-pagination can't include new read receipt events, as
                // those are ephemeral events not included in /messages
                // responses, so we can safely set the receipt event to None
                // here.
                //
                // Note: read receipts may be updated anyhow in the
                // post-processing step, as the back-pagination may have
                // revealed the event pointed to by the latest read receipt.
                None,
            )
            .await?;

        let timeline_event_diffs = state.room_linked_chunk_mut().updates_as_vector_diffs();

        if !timeline_event_diffs.is_empty() {
            self.update_sender.send(
                RoomEventCacheUpdate::UpdateTimelineEvents(TimelineVectorDiffs {
                    diffs: timeline_event_diffs,
                    origin: EventsOrigin::Pagination,
                }),
                Some(RoomEventCacheGenericUpdate { room_id: self.room_id.clone() }),
            );
        }

        // Publish before unlocking so sync cannot reorder the room diffs.
        drop(state);
        self.refresh_pending_thread_receipts().await?;
        Ok(Some(BackPaginationOutcome { events, reached_start }))
    }
}

impl fmt::Debug for RoomPagination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("RoomPagination").finish_non_exhaustive()
    }
}
