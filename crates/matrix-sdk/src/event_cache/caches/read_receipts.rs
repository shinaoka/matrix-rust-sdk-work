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

//! # Client-side read receipts computation
//!
//! While Matrix servers have the ability to provide basic information about the
//! unread status of rooms, via [`crate::sync::UnreadNotificationsCount`], it's
//! not reliable for encrypted rooms. Indeed, the server doesn't have access to
//! the content of encrypted events, so it can only makes guesses when
//! estimating unread and highlight counts.
//!
//! Instead, this module provides facilities to compute the number of unread
//! messages, unread notifications (based on the push rules) and unread
//! highlights in a room. More precisely, instead of speaking about room, we
//! will speak about _timeline_ as in _collection of events handled by a cache_
//! like [`RoomEventCache`] or [`ThreadEventCache`].
//!
//! Counting unread messages is performed by looking at the latest receipt of
//! the current user, and inferring which events are following it, according to
//! the sync ordering.
//!
//! For notifications and highlights to be precisely accounted for, we also need
//! to pay attention to the user's notification settings. Fortunately, this is
//! also something we need for notifications, so we can reuse this code.
//!
//! Of course, not all events are created equal, and some are less interesting
//! than others, and shouldn't cause a room to be marked unread. This module's
//! [`marks_as_unread`] function shows the opinionated set of rules that will
//! filter out uninterested events.
//!
//! The only `pub(crate)` method in that module is [`compute_unread_counts`],
//! which updates the [`RoomInfo`] in place according to the new counts.
//!
//! ## Implementation details: How to get the latest receipt?
//!
//! ### Preliminary context
//!
//! We reuse a room event cache's linked chunk, and iterate over the events that
//! are stored in memory.
//!
//! ### How-to
//!
//! When we call [`compute_unread_counts`], that's for one of two reasons (and
//! maybe both at once, or maybe none at all):
//!
//! - we received a new receipt,
//! - new events came in.
//!
//! A read receipt is considered _active_ if it's been received from sync
//! *and* it matches a known event in the in-memory linked chunk.
//!
//! The *latest active* receipt is the one that's active, with the latest order
//! (according to the event cache ordering, aka its position in the linked
//! chunk).
//!
//! The problem of keeping a precise read count is thus equivalent to finding
//! the latest active receipt, and counting interesting events after it.
//!
//! When we need to recompute the unread counts, we go through all the linked
//! chunk's events to select a "better" active receipt, using the following
//! rules:
//!
//! - an event we sent counts as a read receipt (it's called the implicit read
//!   receipt in the spec),
//! - an event which is referenced in the read receipt event content (either a
//!   private or a public read receipt, of type unthreaded or main, to keep
//!   maximal compatibility with thread-unaware clients),
//! - a previously stashed read receipt we've received from a read receipt event
//!   content, but for which we couldn't find the corresponding event. It's
//!   possible that a read receipt is received before the corresponding event
//!   (think about limited sync response).
//!
//! The read receipt that wins is always the one that points to the most recent
//! event in the linked chunk ordering. In other words, the receipt type (as
//! described above) doesn't matter; it's the relative position in the linked
//! chunk ordering which does.
//!
//! Once we have a new *better active receipt*, we'll save it in the
//! [`ReadReceipts`] data (stored in [`RoomInfo`]), and we'll compute the
//! counts, starting from the event the better active receipt was referring to.
//!
//! If we *don't* have a better active receipt, that means that all the events
//! received in that batch aren't referred to by a known read receipt, _and_ we
//! didn't get a new better receipt that matched known events. In that case, we
//! can just consider that all the events are new, and count them as such.
//!
//! [`RoomInfo`]: crate::RoomInfo
//! [`RoomEventCache`]: super::room::RoomEventCache
//! [`ThreadEventCache`]: super::thread::ThreadEventCache

use std::{
    collections::{BTreeMap, HashSet},
    ops::{ControlFlow, Deref, DerefMut},
};

use matrix_sdk_base::{
    event_cache::store::EventCacheStoreLockGuard,
    read_receipts::{LatestReadReceipt, ReadReceipts},
    serde_helpers::extract_relation,
    store::DynStateStore,
};
#[cfg(test)]
use matrix_sdk_common::serde_helpers::extract_thread_root;
use matrix_sdk_common::{deserialized_responses::TimelineEvent, ring_buffer::RingBuffer};
use ruma::{
    EventId, OwnedEventId, OwnedUserId, RoomId, UserId,
    events::{
        AnySyncTimelineEvent, MessageLikeEventType,
        receipt::{
            Receipt, ReceiptEventContent, ReceiptThread, ReceiptType, Receipts, UserReceipts,
        },
        relation::RelationType,
    },
    serde::Raw,
};
use tracing::{debug, instrument, trace, warn};

use super::{
    super::back_pagination_queue::{
        BATCH_SIZE, BackPaginationQueue, BackPaginationRequest, Priority,
    },
    event_linked_chunk::EventLinkedChunk,
};
use crate::event_cache::caches::pagination::BackPaginationOutcome;

mod room_index;
mod unthreaded;
pub(in crate::event_cache) use room_index::RoomUnreadIndex;
use room_index::Totals;
pub(super) use unthreaded::add_unthreaded_thread_boundaries;

/// Number of paginations allowed per read-receipt request: the safety net for a
/// receipt target that never surfaces.
const READ_RECEIPT_MAX_BATCHES: usize = 20;

/// Enqueue a fire-and-forget, batch-capped back-pagination for a room whose
/// read receipt points at an event that isn't loaded yet. It stops as soon as a
/// batch contains one of `targets`.
fn paginate_for_read_receipt(
    queue: &BackPaginationQueue,
    room_id: &RoomId,
    targets: HashSet<OwnedEventId>,
) {
    debug!(%room_id, "started backfill request for read receipts");

    let request = BackPaginationRequest {
        room_id: room_id.to_owned(),
        priority: Priority::Normal,
        stop: Box::new(stop_on_event_ids(targets)),
        batch_size: BATCH_SIZE,
        max_batches: Some(READ_RECEIPT_MAX_BATCHES),
    };

    match queue.enqueue(request) {
        // Fire-and-forget: nobody awaits the result, so detach the handle to
        // let the request run to completion instead of cancelling it on drop.
        Ok(handle) => handle.detach(),
        Err(err) => warn!(%room_id, "couldn't enqueue a read-receipt backfill request: {err}"),
    }
}

/// [`paginate_for_read_receipt`], when no known receipt points to a loaded
/// event.
fn paginate_for_missing_receipt(
    queue: &BackPaginationQueue,
    room_id: &RoomId,
    read_receipts: &ReadReceipts,
) {
    let targets = read_receipts
        .pending
        .iter()
        .cloned()
        .chain(read_receipts.latest_active.as_ref().map(|receipt| receipt.event_id.clone()))
        .collect::<HashSet<_>>();

    paginate_for_read_receipt(queue, room_id, targets);
}

/// A stop predicate that fires as soon as a batch loads any of `targets`. With
/// no targets it never fires, so the request runs to its batch cap.
fn stop_on_event_ids(
    targets: HashSet<OwnedEventId>,
) -> impl FnMut(&BackPaginationOutcome) -> ControlFlow<()> + Send + 'static {
    move |outcome| {
        if outcome
            .events
            .iter()
            .any(|event| event.event_id().is_some_and(|id| targets.contains(id)))
        {
            ControlFlow::Break(())
        } else {
            ControlFlow::Continue(())
        }
    }
}

/// What a single event adds to the counts of [`ReadReceipts`].
#[derive(Clone, Copy, Debug, Default)]
struct EventCounts {
    unread: bool,
    notification: bool,
    mention: bool,
}

impl EventCounts {
    fn new(event: &TimelineEvent, user_id: &UserId) -> Self {
        let relation = extract_relation(event.raw());
        Self::with_relation(event, user_id, relation.as_ref().map(|(relation, _)| relation))
    }

    /// Same as [`Self::new`], given the relation of the event.
    fn with_relation(
        event: &TimelineEvent,
        user_id: &UserId,
        relation: Option<&RelationType>,
    ) -> Self {
        // Cached push actions can predate a redaction (e.g. a "notify" for an
        // undecryptable event). Neither the deleted event nor its redaction is
        // a remaining notification. Keep both in the linked chunk so they can
        // still anchor a read receipt.
        if is_redacted(event.raw())
            || event.raw().get_field::<MessageLikeEventType>("type").ok().flatten()
                == Some(MessageLikeEventType::RoomRedaction)
        {
            return Self::default();
        }

        let actions = event.push_actions().unwrap_or_default();

        Self {
            unread: marks_as_unread(event.raw(), user_id, relation),
            notification: actions.iter().any(|action| action.should_notify()),
            mention: actions.iter().any(|action| action.is_highlight()),
        }
    }
}

trait ReadReceiptsExt {
    /// Update the [`ReadReceipts`] unread counts according to the new event.
    ///
    /// Returns whether a new event triggered a new unread/notification/mention.
    fn process_event(&mut self, event: &TimelineEvent, user_id: &UserId);

    /// Add the counts of several events.
    fn add(&mut self, totals: Totals);

    fn reset(&mut self);

    /// Try to find the event to which the receipt attaches to, and if found,
    /// will update the notification count in the room.
    ///
    /// `events` must be iterated from the most recent to the least recent
    /// event.
    fn find_and_process_events<'a>(
        &mut self,
        receipt_event_id: &EventId,
        user_id: &UserId,
        events: impl Iterator<Item = &'a TimelineEvent>,
    ) -> bool;
}

impl ReadReceiptsExt for ReadReceipts {
    /// Update the [`ReadReceipts`] unread counts according to the new event.
    ///
    /// Returns whether a new event triggered a new unread/notification/mention.
    #[inline(always)]
    fn process_event(&mut self, event: &TimelineEvent, user_id: &UserId) {
        self.add(Totals::from(EventCounts::new(event, user_id)));
    }

    #[inline(always)]
    fn add(&mut self, totals: Totals) {
        self.num_unread += totals.unread;
        self.num_notifications += totals.notifications;
        self.num_mentions += totals.mentions;
    }

    #[inline(always)]
    fn reset(&mut self) {
        self.num_unread = 0;
        self.num_notifications = 0;
        self.num_mentions = 0;
    }

    /// Try to find the event to which the receipt attaches to, and if found,
    /// will update the notification count in the room.
    ///
    /// `events` must be iterated from the most recent to the least recent
    /// event, so that only the events after the receipt are visited.
    #[instrument(skip_all)]
    fn find_and_process_events<'a>(
        &mut self,
        receipt_event_id: &EventId,
        user_id: &UserId,
        events: impl Iterator<Item = &'a TimelineEvent>,
    ) -> bool {
        // Keep the previous counts, in case the receipt event isn't found.
        let (num_unread, num_notifications, num_mentions) =
            (self.num_unread, self.num_notifications, self.num_mentions);

        self.reset();

        for event in events {
            // Sliding sync sometimes sends the same event multiple times, so it
            // can be at the beginning and end of a batch, for instance. In that
            // case, only the events after the most recent occurrence of the
            // event matching the receipt must be counted: since we're iterating
            // backwards, it's the first one we see.
            if event.event_id() == Some(receipt_event_id) {
                trace!("Found the event the receipt was referring to! Stopping the count.");
                return true;
            }

            self.process_event(event, user_id);
        }

        // The receipt event hasn't been found: restore the previous counts.
        self.num_unread = num_unread;
        self.num_notifications = num_notifications;
        self.num_mentions = num_mentions;

        false
    }
}

/// The receipts that apply to a _timeline_.
pub trait ReceiptScope {
    /// Room ID of the room containing all the events.
    fn room_id(&self) -> &RoomId;

    /// Check whether a given [`ReceiptThread`] is valid, i.e. matches our
    /// expectation of possible `ReceiptThread` for `Self`.
    fn receipt_thread_matches(&self, receipt_thread: &ReceiptThread) -> bool;

    /// Find the receipt event for a specific user in the store.
    async fn stored_receipt_event_for_user(
        &self,
        user_id: &UserId,
        receipt_type: ReceiptType,
    ) -> Option<(OwnedEventId, Receipt)>;
}

/// A trait to filter events from a [`LinkedChunk`] that will be consumed by
/// this module.
pub trait EventFilter: ReceiptScope {
    /// Decide whether an event is a candidate for a read receipt.
    fn filter(&self, event: &TimelineEvent) -> bool;
}

/// The receipts that apply to a room.
pub struct RoomReceiptScope<'cache> {
    /// The room ID.
    pub room_id: &'cache RoomId,

    /// The state store to access stored receipt events.
    pub state_store: &'cache DynStateStore,
}

/// Type to filter room events that are candidates for read receipts, by reading
/// all of them.
///
/// This is the reference [`RoomUnreadIndex`] is compared to.
#[cfg(test)]
pub struct RoomReadReceiptEventFilter<'cache> {
    /// The room ID.
    room_id: &'cache RoomId,

    /// Whether thread support is enabled.
    with_threading_support: bool,

    /// The state store to access stored receipt events.
    state_store: &'cache DynStateStore,

    /// Direct thread replies, including relation targets restored from storage.
    thread_reply_ids: HashSet<OwnedEventId>,
}

#[cfg(test)]
impl<'cache> RoomReadReceiptEventFilter<'cache> {
    pub async fn from_events(
        room_id: &'cache RoomId,
        with_threading_support: bool,
        events: &EventLinkedChunk,
        state_store: &'cache DynStateStore,
        event_store: &EventCacheStoreLockGuard,
    ) -> Result<Self, crate::event_cache::EventCacheError> {
        let mut thread_reply_ids = HashSet::new();
        if with_threading_support {
            let mut loaded_ids = HashSet::new();
            let mut related_ids = HashSet::new();
            for (_, event) in events.events() {
                full_work::update(|work| {
                    work.events_visited += 1;
                    work.events_parsed += 1;
                });
                let id = event.event_id();
                if let Some(id) = id {
                    loaded_ids.insert(id.to_owned());
                }
                match extract_relation(event.raw()) {
                    Some((RelationType::Thread, _)) => {
                        if let Some(id) = id {
                            thread_reply_ids.insert(id.to_owned());
                        }
                    }
                    Some((_, target)) => {
                        related_ids.insert(target);
                    }
                    None => {}
                }
            }
            // A reply can have left the in-memory window while its edit
            // remains. Resolve each missing target once, without
            // loading network history.
            for target in related_ids.difference(&loaded_ids) {
                full_work::update(|work| work.target_lookups += 1);
                if let Some(event) = event_store.find_event(room_id, target).await?
                    && extract_thread_root(event.raw()).is_some()
                {
                    thread_reply_ids.insert(target.clone());
                }
            }
        }
        Ok(Self { room_id, with_threading_support, state_store, thread_reply_ids })
    }

    fn scope(&self) -> RoomReceiptScope<'cache> {
        RoomReceiptScope { room_id: self.room_id, state_store: self.state_store }
    }
}

impl<'cache> ReceiptScope for RoomReceiptScope<'cache> {
    fn room_id(&self) -> &RoomId {
        self.room_id
    }

    fn receipt_thread_matches(&self, receipt_thread: &ReceiptThread) -> bool {
        matches!(receipt_thread, ReceiptThread::Unthreaded | ReceiptThread::Main)
    }

    async fn stored_receipt_event_for_user(
        &self,
        user_id: &UserId,
        receipt_type: ReceiptType,
    ) -> Option<(OwnedEventId, Receipt)> {
        // We want to prioritize an `Unthreaded` receipt over a `Main`-threaded
        // one, for better compatibility with thread-unaware clients.
        for receipt_thread in [ReceiptThread::Unthreaded, ReceiptThread::Main] {
            let receipt_event = self
                .state_store
                .get_user_room_receipt_event(
                    self.room_id,
                    receipt_type.clone(),
                    &receipt_thread,
                    user_id,
                )
                .await
                .ok()
                .flatten();

            if receipt_event.is_some() {
                return receipt_event;
            }
        }

        None
    }
}

#[cfg(test)]
impl<'cache> ReceiptScope for RoomReadReceiptEventFilter<'cache> {
    fn room_id(&self) -> &RoomId {
        self.room_id
    }

    fn receipt_thread_matches(&self, receipt_thread: &ReceiptThread) -> bool {
        self.scope().receipt_thread_matches(receipt_thread)
    }

    async fn stored_receipt_event_for_user(
        &self,
        user_id: &UserId,
        receipt_type: ReceiptType,
    ) -> Option<(OwnedEventId, Receipt)> {
        self.scope().stored_receipt_event_for_user(user_id, receipt_type).await
    }
}

#[cfg(test)]
impl<'cache> EventFilter for RoomReadReceiptEventFilter<'cache> {
    fn filter(&self, event: &TimelineEvent) -> bool {
        // This type is built from a `RoomEventCacheState`. The room event cache
        // contains all events, including in-thread events. We need to filter
        // them!
        if !self.with_threading_support {
            return true;
        }
        full_work::update(|work| {
            work.events_visited += 1;
            work.events_parsed += 1;
        });
        // Edits/reactions to replies belong to their thread too. Unknown
        // targets stay in the room; an unresolved relation is not proof
        // of thread scope.
        match extract_relation(event.raw()) {
            Some((RelationType::Thread, _)) => false,
            Some((_, target)) => !self.thread_reply_ids.contains(&target),
            None => true,
        }
    }
}

/// Type to filter in-thread events that are candidates for read receipts.
pub struct ThreadReadReceiptEventFilter<'cache> {
    room_id: &'cache RoomId,
    thread_id: &'cache EventId,
    state_store: &'cache DynStateStore,
}

impl<'cache> ThreadReadReceiptEventFilter<'cache> {
    /// Construct a new [`ReadReceiptsForThread`].
    pub fn new(
        thread_event_cache_state: &'cache super::thread::ThreadEventCacheState,
        state_store: &'cache DynStateStore,
    ) -> Self {
        Self {
            room_id: &thread_event_cache_state.room_id,
            thread_id: &thread_event_cache_state.thread_id,
            state_store,
        }
    }
}

impl<'cache> EventFilter for ThreadReadReceiptEventFilter<'cache> {
    fn filter(&self, event: &TimelineEvent) -> bool {
        // The root is displayed here too, but belongs to the main timeline's
        // count.
        event.event_id() != Some(self.thread_id)
    }
}

impl<'cache> ReceiptScope for ThreadReadReceiptEventFilter<'cache> {
    fn room_id(&self) -> &RoomId {
        self.room_id
    }

    fn receipt_thread_matches(&self, receipt_thread: &ReceiptThread) -> bool {
        matches!(receipt_thread, ReceiptThread::Unthreaded)
            || matches!(
                receipt_thread,
                ReceiptThread::Thread(thread_id) if self.thread_id == thread_id
            )
    }

    async fn stored_receipt_event_for_user(
        &self,
        user_id: &UserId,
        receipt_type: ReceiptType,
    ) -> Option<(OwnedEventId, Receipt)> {
        self.state_store
            .get_user_room_receipt_event(
                self.room_id,
                receipt_type,
                &ReceiptThread::Thread(self.thread_id.to_owned()),
                user_id,
            )
            .await
            .ok()
            .flatten()
    }
}

/// The receipt types we look for, in order of priority (the first ones are more
/// likely to be ahead in the timeline, so we look for them first).
const ALL_RECEIPT_TYPES: [ReceiptType; 2] = [ReceiptType::ReadPrivate, ReceiptType::Read];

/// Add the receipts of a new receipt event to the pending receipts list. We'll
/// try to chase them later.
fn stash_new_receipts<T>(
    user_id: &UserId,
    scope: &T,
    pending_receipts: &mut RingBuffer<OwnedEventId>,
    new_receipt_event: Option<&ReceiptEventContent>,
) where
    T: ReceiptScope,
{
    let Some(receipt_event) = new_receipt_event else { return };

    for (event_id, receipts) in &receipt_event.0 {
        for ty in ALL_RECEIPT_TYPES {
            if let Some(receipts) = receipts.get(&ty)
                && let Some(receipt) = receipts.get(user_id)
                && scope.receipt_thread_matches(&receipt.thread)
            {
                // Add it to the pending receipts list.
                trace!(%event_id, "found new receipt (added to pending)");
                pending_receipts.push(event_id.clone());
            }
        }
    }
}

/// Return a new better (i.e. more recent) receipt based on a search of the
/// linked chunk.
///
/// A receipt is selected if:
///
/// - it's an implicit read receipt (i.e. an event we've sent),
/// - it's holding onto a new read receipt we've just received,
/// - it was a pending receipt for which we found the event now.
///
/// A receipt returned in this function **must** point to an event that is in
/// the linked chunk.
fn select_best_receipt<T>(
    user_id: &UserId,
    linked_chunk: &EventLinkedChunk,
    event_filter: &T,
    pending_receipts: &mut RingBuffer<OwnedEventId>,
    new_receipt_event: Option<&ReceiptEventContent>,
    latest_active: Option<&EventId>,
) -> Option<OwnedEventId>
where
    T: EventFilter,
{
    stash_new_receipts(user_id, event_filter, pending_receipts, new_receipt_event);

    // This loop folds two actions at once:
    //
    // - try to find the most recent receipt, by looking at the events in
    //   reverse order (i.e. from the most recent to the least recent),
    // - try to match stashed receipts against known events in the linked chunk,
    //   so as to shrink the stash of pending receipts.
    //
    // We can early exit out of this loop, as soon as there's no more work to
    // do, i.e., we've found a better receipt, _and_ there's no more pending
    // receipt to try to match against events in the linked chunk.

    let mut receipt = None;

    // Explicit unthreaded receipts may point at thread replies. Keep their
    // chronological boundary even though replies do not count as room unreads.
    for (event, event_id) in
        linked_chunk.revents().filter_map(|(_pos, event)| Some((event, event.event_id()?)))
    {
        if receipt.is_none() {
            // Try to see if the latest active receipt is still the most recent
            // receipt.
            if latest_active == Some(event_id) {
                // The latest active receipt is still the most recent receipt,
                // so keep it.
                trace!(active = %event_id, "the latest active receipt is still the most recent; stopping search");
                receipt = Some(event_id.to_owned());
            }
            // Thread replies must not implicitly advance a main-room receipt.
            else if event_filter.filter(event) && event.sender().as_deref() == Some(user_id) {
                trace!(implicit = %event_id, "found an implicit receipt; stopping search");
                receipt = Some(event_id.to_owned());
            }
        }

        // Early exit condition (see the comment above): we've already found a
        // most recent receipt, and there's no other pending receipts to match
        // against known events.
        if receipt.is_some() && pending_receipts.is_empty() {
            trace!("exiting loop; found a better receipt, and no more pending receipt to match");
            break;
        }

        // Try to match pending receipts to events known in the linked chunk. If
        // we haven't found any receipt yet, the first matched pending receipt
        // is a better one!
        pending_receipts.retain(|pending| {
            if *pending == event_id {
                if receipt.is_none() {
                    trace!(pending = %event_id, "found a pending receipt; stopping search");
                    receipt = Some(event_id.to_owned());
                } else {
                    trace!(%event_id, "discarding a pending receipt that wasn't selected");
                }

                // Don't keep the pending receipt in the pending list: we've
                // already identified a better, more recent receipt at this
                // point (found == Some).
                false
            } else {
                // Keep the receipt, in case the associated event shows up
                // later.
                true
            }
        });
    }

    receipt
}

/// Try to find extra read receipts that were in the store but never saved in
/// the [`ReadReceipts`] data structure.
///
/// Doesn't return a `Result`, because this is entirely optional; if the store
/// fails to load these receipts, the worst that can happen is incorrect unread
/// counts until the next receipt event is received from sync.
async fn try_find_stored_receipts<T>(user_id: &UserId, scope: &T, read_receipts: &mut ReadReceipts)
where
    T: ReceiptScope,
{
    for receipt_type in ALL_RECEIPT_TYPES {
        if let Some((event_id, _receipt)) =
            scope.stored_receipt_event_for_user(user_id, receipt_type).await
        {
            trace!(%event_id, "Found a dormant receipt in the store");

            if read_receipts.latest_active.is_none() {
                read_receipts.latest_active = Some(LatestReadReceipt { event_id });
            } else {
                // This loop has already flagged a read receipt as the new
                // `latest_active`. Extra read receipts can go to the pending
                // receipts list, as they're lower priority, by the
                // implementation notes above.
                read_receipts.pending.push(event_id);
            }
        }
    }
}

/// Given a set of events coming from sync, for a _timeline_, update the
/// [`ReadReceipts`]'s counts of unread messages, notifications and highlights'
/// in place.
///
/// See this module's documentation for more information.
#[instrument(skip_all, fields(room_id = %event_filter.room_id()))]
pub(crate) async fn compute_unread_counts<T>(
    user_id: &UserId,
    receipt_event: Option<&ReceiptEventContent>,
    linked_chunk: &EventLinkedChunk,
    event_filter: &T,
    read_receipts: &mut ReadReceipts,
    back_pagination_queue: Option<&BackPaginationQueue>,
) where
    T: EventFilter,
{
    compute_unread_counts_with_carry_over(
        user_id,
        receipt_event,
        linked_chunk,
        event_filter,
        read_receipts,
        back_pagination_queue,
        None,
    )
    .await;
}

/// [`compute_unread_counts`], returning whether a resident receipt (explicit
/// or implicit) anchored the counts.
///
/// `carry_over` (Koushi #2614) is `Some` when the previous counts may cover
/// events that are no longer resident (the room's history was unloaded). If no
/// resident receipt is found, the previous counts are then kept and only the
/// given live events are added, instead of resetting to the resident events.
///
/// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
pub(crate) async fn compute_unread_counts_with_carry_over<T>(
    user_id: &UserId,
    receipt_event: Option<&ReceiptEventContent>,
    linked_chunk: &EventLinkedChunk,
    event_filter: &T,
    read_receipts: &mut ReadReceipts,
    back_pagination_queue: Option<&BackPaginationQueue>,
    carry_over: Option<&[TimelineEvent]>,
) -> bool
where
    T: EventFilter,
{
    debug!(?read_receipts, "Starting");

    // If we don't have a latest active receipt for this timeline, try to reload
    // one from the state store into the `ReadReceipts`.
    if read_receipts.latest_active.is_none() {
        try_find_stored_receipts(user_id, event_filter, read_receipts).await;
    }

    let better_receipt = select_best_receipt(
        user_id,
        linked_chunk,
        event_filter,
        &mut read_receipts.pending,
        receipt_event,
        read_receipts.latest_active.as_ref().map(|latest_active| latest_active.event_id.as_ref()),
    );

    if let Some(event_id) = better_receipt {
        // We've found the id of an event to which the receipt attaches. The
        // associated event may either come from the new batch of events
        // associated to this sync, or it may live in the past timeline events
        // we know about.

        // First, save the event id as the latest one that has a read receipt.
        trace!(%event_id, "Saving a new active read receipt");
        read_receipts.latest_active = Some(LatestReadReceipt { event_id: event_id.clone() });

        // The event for the receipt is in the linked chunk, so we'll find it
        // and can count safely from here. Iterate backwards, so that only the
        // events after the receipt are visited, instead of the whole linked
        // chunk.
        read_receipts.find_and_process_events(
            &event_id,
            user_id,
            linked_chunk.revents().filter_map(|(_pos, event)| {
                // The boundary itself must reach find_and_process_events so it
                // can reset the counts, even if it is excluded from counting.
                (event.event_id() == Some(event_id.as_ref()) || event_filter.filter(event))
                    .then_some(event)
            }),
        );

        debug!(?read_receipts, "after finding a better receipt");
        return true;
    }

    // Request a pagination: we haven't found a better receipt, but we haven't
    // even found the latest active receipt! Hand it the receipt event ids we're
    // chasing so the backfill can stop as soon as one of them is loaded.
    if let Some(back_pagination_queue) = back_pagination_queue {
        paginate_for_missing_receipt(back_pagination_queue, event_filter.room_id(), read_receipts);
    }

    // #2614: the previous counts include events that are no longer resident;
    // keep them and add the live events of this batch only.
    if let Some(batch) = carry_over {
        for event in batch.iter().filter(|event| event_filter.filter(event)) {
            read_receipts.process_event(event, user_id);
        }
        debug!(?read_receipts, "no resident receipt; carried partial counts over");
        return false;
    }

    // If we haven't returned at this point, it means we don't have any new
    // "active" read receipt. So either there was a previous one further in the
    // past, or none.
    //
    // In that case, the number of unreads is _at most_ the number of processed
    // events. Reset the number of unreads, and recount them all.
    read_receipts.reset();

    for event in linked_chunk
        .events()
        .filter_map(|(_pos, event)| event_filter.filter(event).then_some(event))
    {
        read_receipts.process_event(event, user_id);
    }

    debug!(?read_receipts, "no better receipt");
    false
}

/// [`compute_unread_counts_with_carry_over`] for a room, from its
/// [`RoomUnreadIndex`] instead of its events (Koushi #2724).
///
/// The result is the same. The work depends on what changed since the previous
/// call and on the events that share a chunk with the receipt, not on the
/// number of resident events.
///
/// Matrix desktop fork patch surface: not part of upstream matrix-sdk.
#[instrument(skip_all, fields(room_id = %scope.room_id()))]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn compute_room_unread_counts(
    user_id: &UserId,
    receipt_event: Option<&ReceiptEventContent>,
    index: &mut RoomUnreadIndex,
    event_store: &EventCacheStoreLockGuard,
    scope: &RoomReceiptScope<'_>,
    read_receipts: &mut ReadReceipts,
    back_pagination_queue: Option<&BackPaginationQueue>,
    carry_over: Option<&[TimelineEvent]>,
) -> Result<bool, crate::event_cache::EventCacheError> {
    debug!(?read_receipts, "Starting");

    index.settle(event_store).await?;

    if read_receipts.latest_active.is_none() {
        try_find_stored_receipts(user_id, scope, read_receipts).await;
    }

    stash_new_receipts(user_id, scope, &mut read_receipts.pending, receipt_event);

    let latest_active = read_receipts.latest_active.as_ref().map(|receipt| &*receipt.event_id);

    if let Some((event_id, totals)) =
        index.count_after_best_receipt(latest_active, &mut read_receipts.pending)
    {
        trace!(%event_id, "Saving a new active read receipt");
        read_receipts.latest_active = Some(LatestReadReceipt { event_id });
        read_receipts.reset();
        read_receipts.add(totals);

        debug!(?read_receipts, "after finding a better receipt");
        return Ok(true);
    }

    if let Some(back_pagination_queue) = back_pagination_queue {
        paginate_for_missing_receipt(back_pagination_queue, scope.room_id(), read_receipts);
    }

    if let Some(batch) = carry_over {
        read_receipts.add(index.count_events(batch));
        debug!(?read_receipts, "no resident receipt; carried partial counts over");
    } else {
        read_receipts.reset();
        read_receipts.add(index.count_all());
        debug!(?read_receipts, "no better receipt");
    }

    Ok(false)
}

/// The work of the full computation, to compare it to the one of
/// [`RoomUnreadIndex`]. It leaves out the content parsed again by
/// [`EventCounts`].
#[cfg(test)]
pub(super) mod full_work {
    use std::cell::Cell;

    use crate::event_cache::EventCacheUnreadWork;

    thread_local! {
        static WORK: Cell<EventCacheUnreadWork> = Cell::default();
    }

    pub(super) fn update(update: impl FnOnce(&mut EventCacheUnreadWork)) {
        let mut work = WORK.get();
        update(&mut work);
        WORK.set(work);
    }

    /// The work done in this thread, that is by the current test.
    #[cfg(feature = "sqlite")]
    pub fn get() -> EventCacheUnreadWork {
        WORK.get()
    }
}

/// Check the result of [`compute_room_unread_counts`] against a computation
/// that reads all the resident events.
///
/// It runs at every update of the counts of a room, so that all the tests of
/// the event cache check that the index of the room follows its events.
#[cfg(test)]
pub(super) async fn assert_same_as_full_computation(
    room: &super::room::RoomEventCacheState,
    state_store: &DynStateStore,
    event_store: &EventCacheStoreLockGuard,
    receipt_event: Option<&ReceiptEventContent>,
    carry_over: Option<&[TimelineEvent]>,
    previous: &ReadReceipts,
    (read_receipts, receipt_resident): (&ReadReceipts, bool),
) {
    let events = room.room_linked_chunk();
    let filter = RoomReadReceiptEventFilter::from_events(
        &room.room_id,
        room.enabled_thread_support,
        events,
        state_store,
        event_store,
    )
    .await
    .expect("the relation targets can be read");

    let mut expected = previous.clone();
    let expected_receipt_resident = compute_unread_counts_with_carry_over(
        &room.own_user_id,
        receipt_event,
        events,
        &filter,
        &mut expected,
        None,
        carry_over,
    )
    .await;

    assert_eq!(
        (read_receipts, receipt_resident),
        (&expected, expected_receipt_resident),
        "the unread index doesn't match the full computation"
    );
}

/// Is the event, given its relation, worth marking a timeline as unread?
fn marks_as_unread(
    event: &Raw<AnySyncTimelineEvent>,
    user_id: &UserId,
    relation: Option<&RelationType>,
) -> bool {
    // Parse the sender from the raw event.
    if event.get_field::<OwnedUserId>("sender").ok().flatten().as_deref() == Some(user_id) {
        tracing::trace!("not interesting because sent by the current user");
        return false;
    }

    let Some(event_type) = event.get_field::<MessageLikeEventType>("type").ok().flatten() else {
        tracing::trace!(
            "failed to parse event type for event with id {:?}, skipping it",
            event.get_field::<OwnedEventId>("event_id").ok().flatten()
        );
        return false;
    };

    match event_type {
        MessageLikeEventType::Message
        | MessageLikeEventType::PollStart
        | MessageLikeEventType::UnstablePollStart
        | MessageLikeEventType::PollEnd
        | MessageLikeEventType::UnstablePollEnd
        | MessageLikeEventType::RoomEncrypted
        | MessageLikeEventType::RoomMessage
        | MessageLikeEventType::Sticker => {}

        _ => {
            tracing::trace!("not interesting because not an interesting message-like");
            return false;
        }
    }

    // Filter out edits.
    if relation == Some(&RelationType::Replacement) {
        tracing::trace!("not interesting because edited");
        return false;
    }

    // Filter out redacted events.
    if is_redacted(event) {
        tracing::trace!("not interesting because redacted");
        return false;
    }

    true
}

/// Has the event been redacted?
fn is_redacted(event: &Raw<AnySyncTimelineEvent>) -> bool {
    #[derive(serde::Deserialize)]
    struct UnsignedContent {
        redacted_because: Option<Raw<AnySyncTimelineEvent>>,
    }

    matches!(
        event.get_field::<UnsignedContent>("unsigned"),
        Ok(Some(UnsignedContent { redacted_because: Some(_) }))
    )
}

/// An inline read receipt, as a tuple.
pub(super) type ReadReceiptTuple<'a> =
    (&'a OwnedEventId, (&'a ReceiptType, (&'a UserId, &'a Receipt)));

/// A type representing `Option<ReceiptEventContent>`.
///
/// It is useful because it implements [`FromIterator`], similarly to
/// [`ReceiptEventContent`], except it produces `None` if source iterator is
/// empty instead of an empty `BTreeMap`.
pub struct MaybeReceiptEventContent(Option<ReceiptEventContent>);

impl MaybeReceiptEventContent {
    pub fn none() -> Self {
        Self(None)
    }

    #[cfg(test)]
    pub fn into_inner(self) -> Option<ReceiptEventContent> {
        self.0
    }
}

impl Deref for MaybeReceiptEventContent {
    type Target = Option<ReceiptEventContent>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for MaybeReceiptEventContent {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<'a> FromIterator<ReadReceiptTuple<'a>> for MaybeReceiptEventContent {
    fn from_iter<T>(iterator: T) -> Self
    where
        T: IntoIterator<Item = ReadReceiptTuple<'a>>,
    {
        let mut default = Self(None);

        let mut iterator = iterator.into_iter().peekable();

        if iterator.peek().is_some() {
            default.extend(iterator);
        }

        default
    }
}

impl<'a> Extend<ReadReceiptTuple<'a>> for MaybeReceiptEventContent {
    fn extend<I>(&mut self, iterator: I)
    where
        I: IntoIterator<Item = ReadReceiptTuple<'a>>,
    {
        let receipt_event_content =
            self.get_or_insert_with(|| ReceiptEventContent(BTreeMap::new()));

        for (event_id, (receipt_type, (user_id, receipt))) in iterator {
            let receipts: &mut Receipts =
                receipt_event_content.entry(event_id.clone()).or_default();
            let user_receipts: &mut UserReceipts =
                receipts.entry(receipt_type.clone()).or_default();
            user_receipts.insert(user_id.to_owned(), receipt.clone());
        }
    }
}

#[cfg(test)]
#[path = "read_receipts/redaction_notification_tests.rs"]
mod redaction_notification_tests;

#[cfg(test)]
mod tests {
    use std::{num::NonZeroUsize, ops::Not as _};

    use matrix_sdk_base::{
        read_receipts::ReadReceipts, serde_helpers::extract_relation, store::MemoryStore,
    };
    use matrix_sdk_common::{deserialized_responses::TimelineEvent, ring_buffer::RingBuffer};
    use matrix_sdk_test::{User, event_factory::EventFactory};
    use ruma::{
        EventId, MilliSecondsSinceUnixEpoch, RoomId, UserId, event_id,
        events::{
            AnySyncTimelineEvent,
            receipt::{Receipt, ReceiptThread, ReceiptType},
            room::{member::MembershipState, message::MessageType},
        },
        owned_event_id,
        push::{Action, HighlightTweakValue, Tweak},
        room_id,
        serde::Raw,
        user_id,
    };

    use super::{
        EventFilter, MaybeReceiptEventContent, ReadReceiptsExt as _, RoomReadReceiptEventFilter,
        select_best_receipt, stop_on_event_ids,
    };
    use crate::event_cache::caches::{
        event_linked_chunk::EventLinkedChunk, pagination::BackPaginationOutcome,
    };

    fn marks_as_unread(event: &Raw<AnySyncTimelineEvent>, user_id: &UserId) -> bool {
        let relation = extract_relation(event);
        super::marks_as_unread(event, user_id, relation.as_ref().map(|(relation, _)| relation))
    }

    /// `stop_on_event_ids` breaks as soon as one of its target ids is loaded;
    /// with no targets it never breaks (falls back to the batch cap).
    #[test]
    fn test_stop_on_event_ids() {
        use std::collections::HashSet;

        use matrix_sdk_test::User;

        let room = room_id!("!omelette:fromage.fr");
        let f = EventFactory::new().room(room).sender(User::Bob);
        let outcome = BackPaginationOutcome {
            reached_start: false,
            events: vec![
                f.text_msg("a").event_id(event_id!("$1")).into_event(),
                f.text_msg("b").event_id(event_id!("$2")).into_event(),
            ],
        };

        // A target present in the batch → stop.
        assert!(stop_on_event_ids(HashSet::from([owned_event_id!("$2")]))(&outcome).is_break());
        // No target in the batch → keep going.
        assert!(stop_on_event_ids(HashSet::from([owned_event_id!("$3")]))(&outcome).is_continue());
        // No targets at all → never stops on content.
        assert!(stop_on_event_ids(HashSet::new())(&outcome).is_continue());
    }

    #[test]
    fn test_room_message_marks_as_unread() {
        let user_id = user_id!("@alice:example.org");
        let other_user_id = user_id!("@bob:example.org");

        let f = EventFactory::new();

        // A message from somebody else marks the room as unread...
        let ev = f.text_msg("A").event_id(event_id!("$ida")).sender(other_user_id).into_raw_sync();
        assert!(marks_as_unread(&ev, user_id));

        // ... but a message from ourselves doesn't.
        let ev = f.text_msg("A").event_id(event_id!("$ida")).sender(user_id).into_raw_sync();
        assert!(marks_as_unread(&ev, user_id).not());
    }

    #[test]
    fn test_room_edit_does_not_mark_as_unread() {
        let user_id = user_id!("@alice:example.org");
        let other_user_id = user_id!("@bob:example.org");

        // An edit to a message from somebody else doesn't mark the room as
        // unread.
        let ev = EventFactory::new()
            .text_msg("* edited message")
            .edit(
                event_id!("$someeventid:localhost"),
                MessageType::text_plain("edited message").into(),
            )
            .event_id(event_id!("$ida"))
            .sender(other_user_id)
            .into_raw_sync();

        assert!(marks_as_unread(&ev, user_id).not());
    }

    #[test]
    fn test_redaction_does_not_mark_room_as_unread() {
        let user_id = user_id!("@alice:example.org");
        let other_user_id = user_id!("@bob:example.org");

        // A redact of a message from somebody else doesn't mark the room as
        // unread.
        let ev = EventFactory::new()
            .redaction(event_id!("$151957878228ssqrj:localhost"))
            .sender(other_user_id)
            .event_id(event_id!("$151957878228ssqrJ:localhost"))
            .into_raw_sync();

        assert!(marks_as_unread(&ev, user_id).not());
    }

    #[test]
    fn redacted_event_does_not_retain_notification_counts() {
        let own = user_id!("@alice:example.org");
        let other = user_id!("@bob:example.org");
        let f = EventFactory::new().room(room_id!("!room:example.org")).sender(other);
        let target_id = event_id!("$target:example.org");
        let mut target = f.text_msg("message").event_id(target_id).into_event();
        target.set_push_actions(vec![
            Action::Notify,
            Action::SetTweak(Tweak::Highlight(HighlightTweakValue::Yes)),
        ]);
        let mut before = ReadReceipts::default();
        before.process_event(&target, own);
        assert_eq!((before.num_unread, before.num_notifications, before.num_mentions), (1, 1, 1));
        let redaction = f.redaction(target_id).into_event();
        assert!(super::super::room::RoomEventCacheState::apply_redaction_to_event(
            &mut target,
            &redaction,
            &ruma::RoomVersionId::V10.rules().unwrap()
        ));
        // Redaction removes the notification, not the ability to anchor a
        // receipt.
        let mut later =
            f.text_msg("later unread").event_id(event_id!("$later:example.org")).into_event();
        later.set_push_actions(vec![Action::Notify]);
        let boundary =
            f.text_msg("boundary").event_id(event_id!("$boundary:example.org")).into_event();
        let events = [boundary, target.clone(), later];
        for marker in [event_id!("$boundary:example.org"), target_id] {
            let mut receipts = ReadReceipts::default();
            assert!(receipts.find_and_process_events(marker, own, events.iter().rev()));
            assert_eq!(
                (receipts.num_unread, receipts.num_notifications, receipts.num_mentions),
                (1, 1, 0)
            );
        }
        // Also cover a cache entry restored with push actions from before
        // deletion.
        for target in [
            target.clone(),
            serde_json::from_value(serde_json::to_value(&target).unwrap()).unwrap(),
        ] {
            let mut receipts = ReadReceipts::default();
            receipts.process_event(&target, own);
            assert_eq!(
                (receipts.num_unread, receipts.num_notifications, receipts.num_mentions),
                (0, 0, 0)
            );
        }
    }

    #[test]
    fn test_reaction_does_not_mark_room_as_unread() {
        let user_id = user_id!("@alice:example.org");
        let other_user_id = user_id!("@bob:example.org");

        // A reaction from somebody else to a message doesn't mark the room as
        // unread.
        let ev = EventFactory::new()
            .reaction(event_id!("$15275047031IXQRj:localhost"), "👍")
            .sender(other_user_id)
            .event_id(event_id!("$15275047031IXQRi:localhost"))
            .into_raw_sync();

        assert!(marks_as_unread(&ev, user_id).not());
    }

    #[test]
    fn test_state_event_does_not_mark_as_unread() {
        let user_id = user_id!("@alice:example.org");
        let event_id = event_id!("$1");

        let ev = EventFactory::new()
            .member(user_id)
            .membership(MembershipState::Join)
            .display_name("Alice")
            .event_id(event_id)
            .into_raw_sync();
        assert!(marks_as_unread(&ev, user_id).not());

        let other_user_id = user_id!("@bob:example.org");
        assert!(marks_as_unread(&ev, other_user_id).not());
    }

    #[test]
    fn test_redacted_event_does_not_count_as_notification() {
        use ruma::events::room::message::RedactedRoomMessageEventContent;

        let user_id = user_id!("@alice:example.org");
        let other_user_id = user_id!("@bob:example.org");

        // An event that notified when it arrived (e.g. because it was
        // undecryptable) and was redacted since: it keeps its push actions.
        let mut event = EventFactory::new()
            .redacted(other_user_id, RedactedRoomMessageEventContent::new())
            .event_id(event_id!("$ida"))
            .into_event();
        event.set_push_actions(vec![Action::Notify]);

        let mut receipts = ReadReceipts::default();
        receipts.process_event(&event, user_id);
        assert_eq!(receipts.num_unread, 0);
        assert_eq!(receipts.num_notifications, 0, "redacted event counted as a notification");
    }

    #[test]
    fn test_count_unread_and_mentions() {
        fn make_event(user_id: &UserId, push_actions: Vec<Action>) -> TimelineEvent {
            let mut ev = EventFactory::new()
                .text_msg("A")
                .sender(user_id)
                .event_id(event_id!("$ida"))
                .into_event();
            ev.set_push_actions(push_actions);
            ev
        }

        let user_id = user_id!("@alice:example.org");

        // An interesting event from oneself doesn't count as a new unread
        // message.
        let event = make_event(user_id, Vec::new());
        let mut receipts = ReadReceipts::default();
        receipts.process_event(&event, user_id);
        assert_eq!(receipts.num_unread, 0);
        assert_eq!(receipts.num_mentions, 0);
        assert_eq!(receipts.num_notifications, 0);

        // An interesting event from someone else does count as a new unread
        // message.
        let event = make_event(user_id!("@bob:example.org"), Vec::new());
        let mut receipts = ReadReceipts::default();
        receipts.process_event(&event, user_id);
        assert_eq!(receipts.num_unread, 1);
        assert_eq!(receipts.num_mentions, 0);
        assert_eq!(receipts.num_notifications, 0);

        // Push actions computed beforehand are respected.
        let event = make_event(user_id!("@bob:example.org"), vec![Action::Notify]);
        let mut receipts = ReadReceipts::default();
        receipts.process_event(&event, user_id);
        assert_eq!(receipts.num_unread, 1);
        assert_eq!(receipts.num_mentions, 0);
        assert_eq!(receipts.num_notifications, 1);

        let event = make_event(
            user_id!("@bob:example.org"),
            vec![Action::SetTweak(Tweak::Highlight(HighlightTweakValue::Yes))],
        );
        let mut receipts = ReadReceipts::default();
        receipts.process_event(&event, user_id);
        assert_eq!(receipts.num_unread, 1);
        assert_eq!(receipts.num_mentions, 1);
        assert_eq!(receipts.num_notifications, 0);

        let event = make_event(
            user_id!("@bob:example.org"),
            vec![Action::SetTweak(Tweak::Highlight(HighlightTweakValue::Yes)), Action::Notify],
        );
        let mut receipts = ReadReceipts::default();
        receipts.process_event(&event, user_id);
        assert_eq!(receipts.num_unread, 1);
        assert_eq!(receipts.num_mentions, 1);
        assert_eq!(receipts.num_notifications, 1);

        // Technically this `push_actions` set would be a bug somewhere else,
        // but let's make sure to resist against it.
        let event = make_event(user_id!("@bob:example.org"), vec![Action::Notify, Action::Notify]);
        let mut receipts = ReadReceipts::default();
        receipts.process_event(&event, user_id);
        assert_eq!(receipts.num_unread, 1);
        assert_eq!(receipts.num_mentions, 0);
        assert_eq!(receipts.num_notifications, 1);
    }

    #[test]
    fn test_find_and_process_events() {
        let ev0 = event_id!("$0");
        let user_id = user_id!("@alice:example.org");

        // When provided with no events, we report not finding the event to
        // which the receipt relates.
        let mut receipts = ReadReceipts::default();
        assert!(receipts.find_and_process_events(ev0, user_id, [].iter().rev()).not());
        assert_eq!(receipts.num_unread, 0);
        assert_eq!(receipts.num_notifications, 0);
        assert_eq!(receipts.num_mentions, 0);

        // When provided with one event, that's not the receipt event, we don't
        // count it.
        fn make_event(event_id: &EventId) -> TimelineEvent {
            EventFactory::new()
                .text_msg("A")
                .sender(user_id!("@bob:example.org"))
                .event_id(event_id)
                .into()
        }

        let mut receipts = ReadReceipts {
            num_unread: 42,
            num_notifications: 13,
            num_mentions: 37,
            ..Default::default()
        };
        assert!(
            receipts
                .find_and_process_events(ev0, user_id, [make_event(event_id!("$1"))].iter().rev())
                .not()
        );
        assert_eq!(receipts.num_unread, 42);
        assert_eq!(receipts.num_notifications, 13);
        assert_eq!(receipts.num_mentions, 37);

        // When provided with one event that's the receipt target, we find it,
        // reset the count, and since there's nothing else, we stop there and
        // end up with zero counts.
        let mut receipts = ReadReceipts {
            num_unread: 42,
            num_notifications: 13,
            num_mentions: 37,
            ..Default::default()
        };
        assert!(receipts.find_and_process_events(ev0, user_id, [make_event(ev0)].iter().rev()));
        assert_eq!(receipts.num_unread, 0);
        assert_eq!(receipts.num_notifications, 0);
        assert_eq!(receipts.num_mentions, 0);

        // When provided with multiple events and not the receipt event, we do
        // not count anything..
        let mut receipts = ReadReceipts {
            num_unread: 42,
            num_notifications: 13,
            num_mentions: 37,
            ..Default::default()
        };
        assert!(
            receipts
                .find_and_process_events(
                    ev0,
                    user_id,
                    [
                        make_event(event_id!("$1")),
                        make_event(event_id!("$2")),
                        make_event(event_id!("$3"))
                    ]
                    .iter()
                    .rev(),
                )
                .not()
        );
        assert_eq!(receipts.num_unread, 42);
        assert_eq!(receipts.num_notifications, 13);
        assert_eq!(receipts.num_mentions, 37);

        // When provided with multiple events including one that's the receipt
        // event, we find it and count from it.
        let mut receipts = ReadReceipts {
            num_unread: 42,
            num_notifications: 13,
            num_mentions: 37,
            ..Default::default()
        };
        assert!(
            receipts.find_and_process_events(
                ev0,
                user_id,
                [
                    make_event(event_id!("$1")),
                    make_event(ev0),
                    make_event(event_id!("$2")),
                    make_event(event_id!("$3"))
                ]
                .iter()
                .rev(),
            )
        );
        assert_eq!(receipts.num_unread, 2);
        assert_eq!(receipts.num_notifications, 0);
        assert_eq!(receipts.num_mentions, 0);

        // Even if duplicates are present in the new events list, the count is
        // correct.
        let mut receipts = ReadReceipts {
            num_unread: 42,
            num_notifications: 13,
            num_mentions: 37,
            ..Default::default()
        };
        assert!(
            receipts.find_and_process_events(
                ev0,
                user_id,
                [
                    make_event(ev0),
                    make_event(event_id!("$1")),
                    make_event(ev0),
                    make_event(event_id!("$2")),
                    make_event(event_id!("$3"))
                ]
                .iter()
                .rev(),
            )
        );
        assert_eq!(receipts.num_unread, 2);
        assert_eq!(receipts.num_notifications, 0);
        assert_eq!(receipts.num_mentions, 0);
    }

    #[test]
    fn test_compute_unread_counts_with_threading_enabled() {
        fn make_in_thread_event(
            user_id: &UserId,
            room_id: &RoomId,
            thread_root: &EventId,
        ) -> TimelineEvent {
            EventFactory::new()
                .room(room_id)
                .text_msg("A")
                .sender(user_id)
                .event_id(event_id!("$ida"))
                .in_thread(thread_root, event_id!("$latest_event"))
                .into_event()
        }

        let mut receipts = ReadReceipts::default();

        let state_store = MemoryStore::new();
        let room_id = room_id!("!r");
        let own_alice = user_id!("@alice:example.org");
        let bob = user_id!("@bob:example.org");

        let event_filter = RoomReadReceiptEventFilter {
            room_id,
            with_threading_support: true,
            state_store: &state_store,
            thread_reply_ids: Default::default(),
        };

        // Threaded messages from myself or other users shouldn't change the
        // unread counts.
        for event in [
            make_in_thread_event(own_alice, room_id, event_id!("$some_thread_root")),
            make_in_thread_event(own_alice, room_id, event_id!("$some_other_thread_root")),
            make_in_thread_event(bob, room_id, event_id!("$some_thread_root")),
            make_in_thread_event(bob, room_id, event_id!("$some_other_thread_root")),
        ]
        .into_iter()
        .filter(|event| event_filter.filter(event))
        {
            receipts.process_event(&event, own_alice);
        }

        assert_eq!(receipts.num_unread, 0);
        assert_eq!(receipts.num_mentions, 0);
        assert_eq!(receipts.num_notifications, 0);

        // Processing an unthreaded message should still count as unread.
        for event in [EventFactory::new()
            .room(room_id)
            .text_msg("A")
            .sender(bob)
            .event_id(event_id!("$ida"))
            .into_event()]
        .into_iter()
        .filter(|event| event_filter.filter(event))
        {
            receipts.process_event(&event, own_alice);
        }

        assert_eq!(receipts.num_unread, 1);
        assert_eq!(receipts.num_mentions, 0);
        assert_eq!(receipts.num_notifications, 0);
    }

    #[tokio::test]
    async fn thread_edit_does_not_leave_room_notification_after_thread_is_read() {
        let room_id = room_id!("!room:example.org");
        let own = user_id!("@reader:example.org");
        let f = EventFactory::new().room(room_id).sender(User::Alice);
        let root = f.text_msg("root").event_id(event_id!("$root")).into_event();
        let reply = f
            .text_msg("reply")
            .event_id(event_id!("$reply"))
            .in_thread(event_id!("$root"), event_id!("$root"))
            .into_event();
        let mut edit = f
            .text_msg("* mention")
            .event_id(event_id!("$edit"))
            .edit(event_id!("$reply"), MessageType::text_plain("mention").into())
            .into_event();
        edit.set_push_actions(vec![
            Action::Notify,
            Action::SetTweak(Tweak::Highlight(HighlightTweakValue::Yes)),
        ]);
        let state_store = MemoryStore::new();
        let event_store = matrix_sdk_base::event_cache::store::EventCacheStoreLock::new(
            matrix_sdk_base::event_cache::store::MemoryStore::new(),
            matrix_sdk_common::cross_process_lock::CrossProcessLockConfig::SingleProcess,
        );
        let store_lock = event_store.lock().await.unwrap();
        let store_guard = store_lock.as_clean().unwrap();
        for stored_reply in [false, true] {
            let mut linked_chunk = EventLinkedChunk::new();
            linked_chunk.push_events(vec![root.clone()]);
            if stored_reply {
                store_guard.save_event(room_id, reply.clone()).await.unwrap();
            } else {
                linked_chunk.push_events(vec![reply.clone()]);
            }
            linked_chunk.push_events(vec![edit.clone()]);
            let filter = RoomReadReceiptEventFilter::from_events(
                room_id,
                true,
                &linked_chunk,
                &state_store,
                store_guard,
            )
            .await
            .unwrap();
            let mut receipts = ReadReceipts {
                latest_active: Some(matrix_sdk_base::read_receipts::LatestReadReceipt {
                    event_id: owned_event_id!("$root"),
                }),
                ..Default::default()
            };
            super::compute_unread_counts(own, None, &linked_chunk, &filter, &mut receipts, None)
                .await;
            assert_eq!(receipts.num_unread, 0);
            assert_eq!(
                receipts.num_notifications, 0,
                "a thread edit belongs to the thread, not the room"
            );
            assert_eq!(receipts.num_mentions, 0);
        }
        // The edit still notifies in its own thread until that thread is read.
        let mut thread_events = EventLinkedChunk::new();
        thread_events.push_events(vec![reply, edit]);
        let filter = super::ThreadReadReceiptEventFilter {
            room_id,
            thread_id: event_id!("$root"),
            state_store: &state_store,
        };
        let mut receipts = ReadReceipts {
            latest_active: Some(matrix_sdk_base::read_receipts::LatestReadReceipt {
                event_id: owned_event_id!("$reply"),
            }),
            ..Default::default()
        };
        super::compute_unread_counts(own, None, &thread_events, &filter, &mut receipts, None).await;
        assert_eq!((receipts.num_notifications, receipts.num_mentions), (1, 1));
        receipts.latest_active.as_mut().unwrap().event_id = owned_event_id!("$edit");
        super::compute_unread_counts(own, None, &thread_events, &filter, &mut receipts, None).await;
        assert_eq!((receipts.num_notifications, receipts.num_mentions), (0, 0));
    }

    #[tokio::test]
    async fn related_thread_filter_preserves_main_notifications_and_explicit_receipts() {
        let room_id = room_id!("!room:example.org");
        let own = user_id!("@reader:example.org");
        let f = EventFactory::new().room(room_id).sender(User::Alice);
        let state_store = MemoryStore::new();
        let event_store = matrix_sdk_base::event_cache::store::EventCacheStoreLock::new(
            matrix_sdk_base::event_cache::store::MemoryStore::new(),
            matrix_sdk_common::cross_process_lock::CrossProcessLockConfig::SingleProcess,
        );
        let store_lock = event_store.lock().await.unwrap();
        let store_guard = store_lock.as_clean().unwrap();
        for (target, threading, own_edit, expected_unread, expected_notifications) in [
            ("$reply", true, false, 1, 0),
            ("$reply", true, true, 1, 0),
            ("$root", true, false, 1, 1),
            ("$unknown", true, false, 1, 1),
            ("$reply", false, false, 2, 1),
        ] {
            let mut edit = f
                .text_msg("* mention")
                .event_id(event_id!("$edit"))
                .sender(if own_edit { own } else { User::Alice.into() })
                .edit(EventId::parse(target).unwrap(), MessageType::text_plain("mention").into())
                .into_event();
            edit.set_push_actions(vec![
                Action::Notify,
                Action::SetTweak(Tweak::Highlight(HighlightTweakValue::Yes)),
            ]);
            let mut events = EventLinkedChunk::new();
            events.push_events(vec![
                f.text_msg("root").event_id(event_id!("$root")).into_event(),
                f.text_msg("reply")
                    .event_id(event_id!("$reply"))
                    .in_thread(event_id!("$root"), event_id!("$root"))
                    .into_event(),
                f.text_msg("later main").event_id(event_id!("$main")).into_event(),
                edit,
            ]);
            let filter = RoomReadReceiptEventFilter::from_events(
                room_id,
                threading,
                &events,
                &state_store,
                store_guard,
            )
            .await
            .unwrap();
            let mut receipts = ReadReceipts {
                latest_active: Some(matrix_sdk_base::read_receipts::LatestReadReceipt {
                    event_id: owned_event_id!("$root"),
                }),
                ..Default::default()
            };
            super::compute_unread_counts(own, None, &events, &filter, &mut receipts, None).await;
            assert_eq!(
                receipts.num_unread, expected_unread,
                "target={target}, threading={threading}, own={own_edit}"
            );
            assert_eq!(receipts.num_notifications, expected_notifications);
            assert_eq!(receipts.num_mentions, expected_notifications);
            // An explicit unthreaded receipt may still use the excluded edit as
            // a boundary.
            receipts.latest_active.as_mut().unwrap().event_id = owned_event_id!("$edit");
            super::compute_unread_counts(own, None, &events, &filter, &mut receipts, None).await;
            assert_eq!(
                (receipts.num_unread, receipts.num_notifications, receipts.num_mentions),
                (0, 0, 0)
            );
        }
    }

    #[tokio::test]
    async fn unthreaded_receipt_on_thread_reply_preserves_room_read_boundary() {
        let room_id = room_id!("!room:example.org");
        let own = user_id!("@reader:example.org");
        let f = EventFactory::new().room(room_id).sender(User::Alice);
        let mut already_read = f.text_msg("already read").event_id(event_id!("$root")).into_event();
        already_read.set_push_actions(vec![
            Action::Notify,
            Action::SetTweak(Tweak::Highlight(HighlightTweakValue::Yes)),
        ]);
        let mut linked_chunk = EventLinkedChunk::new();
        linked_chunk.push_events(vec![
            already_read,
            f.text_msg("reply")
                .event_id(event_id!("$reply"))
                .in_thread(event_id!("$root"), event_id!("$root"))
                .into_event(),
        ]);
        let state_store = MemoryStore::new();
        let event_filter = RoomReadReceiptEventFilter {
            room_id,
            with_threading_support: true,
            state_store: &state_store,
            thread_reply_ids: Default::default(),
        };
        let mut receipts = ReadReceipts {
            latest_active: Some(matrix_sdk_base::read_receipts::LatestReadReceipt {
                event_id: owned_event_id!("$reply"),
            }),
            ..Default::default()
        };
        super::compute_unread_counts(own, None, &linked_chunk, &event_filter, &mut receipts, None)
            .await;
        assert_eq!(
            receipts.num_unread, 0,
            "an explicit room receipt can use a reply as its chronological boundary"
        );
        assert_eq!(receipts.num_notifications, 0);
        assert_eq!(receipts.num_mentions, 0);
        // A subsequent main message counts; another thread reply does not.
        linked_chunk.push_events(vec![
            f.text_msg("new main").event_id(event_id!("$main-new")).into_event(),
            f.text_msg("new reply")
                .event_id(event_id!("$reply-new"))
                .in_thread(event_id!("$root"), event_id!("$reply"))
                .into_event(),
        ]);
        super::compute_unread_counts(own, None, &linked_chunk, &event_filter, &mut receipts, None)
            .await;
        assert_eq!(receipts.num_unread, 1);
    }

    #[tokio::test]
    async fn unthreaded_reply_receipt_is_matched_from_sync_and_store() {
        use matrix_sdk_base::{StateChanges, store::StateStore};
        let room_id = room_id!("!room:example.org");
        let own = user_id!("@reader:example.org");
        let f = EventFactory::new().room(room_id).sender(User::Alice);
        let mut linked_chunk = EventLinkedChunk::new();
        linked_chunk.push_events(vec![
            f.text_msg("old").event_id(event_id!("$root")).into_event(),
            f.text_msg("read reply")
                .event_id(event_id!("$reply"))
                .in_thread(event_id!("$root"), event_id!("$root"))
                .into_event(),
            f.text_msg("new").event_id(event_id!("$new")).into_event(),
            f.text_msg("own reply")
                .sender(own)
                .event_id(event_id!("$own-reply"))
                .in_thread(event_id!("$root"), event_id!("$reply"))
                .into_event(),
        ]);
        let receipt_event: ruma::events::receipt::ReceiptEventContent =
            serde_json::from_value(serde_json::json!({
                "$reply": {"m.read": {"@reader:example.org": {"ts": 10}}}
            }))
            .unwrap();
        let state_store = MemoryStore::new();
        let filter = RoomReadReceiptEventFilter {
            room_id,
            with_threading_support: true,
            state_store: &state_store,
            thread_reply_ids: Default::default(),
        };
        let mut receipts = ReadReceipts::default();
        super::compute_unread_counts(
            own,
            Some(&receipt_event),
            &linked_chunk,
            &filter,
            &mut receipts,
            None,
        )
        .await;
        assert_eq!(receipts.num_unread, 1);
        assert_eq!(receipts.latest_active.as_ref().unwrap().event_id, event_id!("$reply"));
        assert!(receipts.pending.is_empty());
        let mut changes = StateChanges::default();
        changes.receipts.insert(room_id.to_owned(), receipt_event);
        state_store.save_changes(&changes).await.unwrap();
        let mut restored = ReadReceipts::default();
        super::compute_unread_counts(own, None, &linked_chunk, &filter, &mut restored, None).await;
        assert_eq!(
            restored.num_unread, 1,
            "an own thread reply must not implicitly read the later main message"
        );
        assert_eq!(restored.latest_active.as_ref().unwrap().event_id, event_id!("$reply"));
    }

    #[test]
    fn test_select_best_receipt_noop() {
        let room_id = room_id!("!roomid:example.org");
        let f = EventFactory::new().room(room_id).sender(User::Alice);

        // Create a non-empty linked chunk, with no messages sent by the current
        // user.
        let mut linked_chunk = EventLinkedChunk::new();
        linked_chunk.push_events(vec![
            f.text_msg("Event 1").event_id(event_id!("$1")).into_event(),
            f.text_msg("Event 2").event_id(event_id!("$2")).into_event(),
            f.text_msg("Event 3").event_id(event_id!("$3")).into_event(),
        ]);

        let state_store = MemoryStore::new();
        let own_user_id = user_id!("@not_alice:example.org");

        let event_filter = RoomReadReceiptEventFilter {
            room_id,
            with_threading_support: false,
            state_store: &state_store,
            thread_reply_ids: Default::default(),
        };

        // When there are no pending receipts,
        let mut pending_receipts = RingBuffer::new(NonZeroUsize::new(16).unwrap());
        // And no new receipt,
        let new_receipt_event = None;
        // And no active receipt,
        let active_receipt = None;

        // Then there's no best receipt.
        let receipt = select_best_receipt(
            own_user_id,
            &linked_chunk,
            &event_filter,
            &mut pending_receipts,
            new_receipt_event,
            active_receipt,
        );
        assert!(receipt.is_none());
        // And there are no pending receipts.
        assert!(pending_receipts.is_empty());
    }

    #[test]
    fn test_select_best_receipt_implicit() {
        let room_id = room_id!("!roomid:example.org");
        let f = EventFactory::new().room(room_id).sender(User::Alice);
        let own_user_id = user_id!("@not_alice:example.org");

        // Create a non-empty linked chunk, with one message sent by the current
        // user, which will act as an implicit read receipt.
        let mut linked_chunk = EventLinkedChunk::new();
        linked_chunk.push_events(vec![
            f.text_msg("Event 1").event_id(event_id!("$1")).into_event(),
            f.text_msg("Event 2").event_id(event_id!("$2")).sender(own_user_id).into_event(),
            f.text_msg("Event 3").event_id(event_id!("$3")).into_event(),
        ]);

        // When there are no pending receipts,
        let mut pending_receipts = RingBuffer::new(NonZeroUsize::new(16).unwrap());
        // And no new receipt,
        let new_receipt_event = None;
        // And no active receipt,
        let active_receipt = None;

        let state_store = MemoryStore::new();
        let event_filter = RoomReadReceiptEventFilter {
            room_id,
            with_threading_support: false,
            state_store: &state_store,
            thread_reply_ids: Default::default(),
        };

        // Then there's a new best receipt, which is the implicit one.
        let receipt = select_best_receipt(
            own_user_id,
            &linked_chunk,
            &event_filter,
            &mut pending_receipts,
            new_receipt_event,
            active_receipt,
        );
        assert_eq!(receipt.unwrap(), "$2");
        // And there are no pending receipts.
        assert!(pending_receipts.is_empty());
    }

    #[test]
    fn test_select_best_receipt_active_receipt() {
        let room_id = room_id!("!roomid:example.org");
        let f = EventFactory::new().room(room_id).sender(User::Alice);

        // Create a non-empty linked chunk, with no messages sent by the current
        // user.
        let mut linked_chunk = EventLinkedChunk::new();
        linked_chunk.push_events(vec![
            f.text_msg("Event 1").event_id(event_id!("$1")).into_event(),
            f.text_msg("Event 2").event_id(event_id!("$2")).into_event(),
            f.text_msg("Event 3").event_id(event_id!("$3")).into_event(),
        ]);

        let own_user_id = user_id!("@not_alice:example.org");

        // When there are no pending receipts,
        let mut pending_receipts = RingBuffer::new(NonZeroUsize::new(16).unwrap());
        // And no new receipt,
        let new_receipt_event = None;
        // And an active receipt pointing at $2,
        let active_receipt = Some(event_id!("$2"));

        let state_store = MemoryStore::new();
        let event_filter = RoomReadReceiptEventFilter {
            room_id,
            with_threading_support: false,
            state_store: &state_store,
            thread_reply_ids: Default::default(),
        };

        // Then the best receipt is still $2.
        let receipt = select_best_receipt(
            own_user_id,
            &linked_chunk,
            &event_filter,
            &mut pending_receipts,
            new_receipt_event,
            active_receipt,
        );
        assert_eq!(receipt.unwrap(), "$2");
        // And there are no pending receipts.
        assert!(pending_receipts.is_empty());
    }

    #[test]
    fn test_select_best_receipt_new_receipt_event() {
        let room_id = room_id!("!roomid:example.org");
        let f = EventFactory::new().room(room_id).sender(User::Alice);
        let own_user_id = user_id!("@not_alice:example.org");

        // Create a non-empty linked chunk, with no messages sent by the current
        // user.
        let mut linked_chunk = EventLinkedChunk::new();
        linked_chunk.push_events(vec![
            f.text_msg("Event 1").event_id(event_id!("$1")).into_event(),
            f.text_msg("Event 2").event_id(event_id!("$2")).into_event(),
            f.text_msg("Event 3").event_id(event_id!("$3")).into_event(),
        ]);

        // When there are no pending receipts,
        let mut pending_receipts = RingBuffer::new(NonZeroUsize::new(16).unwrap());

        // And a new receipt event which points to $2,
        let new_receipt_event = Some(
            f.read_receipts()
                .add(event_id!("$2"), own_user_id, ReceiptType::Read, ReceiptThread::Unthreaded)
                .into_content(),
        );

        // And no active receipt,
        let active_receipt = None;

        let state_store = MemoryStore::new();
        let event_filter = RoomReadReceiptEventFilter {
            room_id,
            with_threading_support: false,
            state_store: &state_store,
            thread_reply_ids: Default::default(),
        };

        // Then there's a new best receipt, which is the explicit one from the
        // event
        let receipt = select_best_receipt(
            own_user_id,
            &linked_chunk,
            &event_filter,
            &mut pending_receipts,
            new_receipt_event.as_ref(),
            active_receipt,
        );
        assert_eq!(receipt.unwrap(), "$2");
        // And there are no pending receipts.
        assert!(pending_receipts.is_empty());
    }

    #[test]
    fn test_select_best_receipt_stashes_pending_receipts() {
        let room_id = room_id!("!roomid:example.org");
        let f = EventFactory::new().room(room_id).sender(User::Alice);
        let own_user_id = user_id!("@not_alice:example.org");

        // Create a non-empty linked chunk, with no messages sent by the current
        // user.
        let mut linked_chunk = EventLinkedChunk::new();
        linked_chunk.push_events(vec![
            f.text_msg("Event 1").event_id(event_id!("$1")).into_event(),
            f.text_msg("Event 2").event_id(event_id!("$2")).into_event(),
            f.text_msg("Event 3").event_id(event_id!("$3")).into_event(),
        ]);

        // When there are no pending receipts,
        let mut pending_receipts = RingBuffer::new(NonZeroUsize::new(16).unwrap());

        // And a new receipt event, for an event we don't know about,
        let new_receipt_event = Some(
            f.read_receipts()
                .add(event_id!("$4"), own_user_id, ReceiptType::Read, ReceiptThread::Unthreaded)
                .into_content(),
        );

        // And no active receipt,
        let active_receipt = None;

        let state_store = MemoryStore::new();
        let event_filter = RoomReadReceiptEventFilter {
            room_id,
            with_threading_support: false,
            state_store: &state_store,
            thread_reply_ids: Default::default(),
        };

        // Then there's no new best receipts.
        let receipt = select_best_receipt(
            own_user_id,
            &linked_chunk,
            &event_filter,
            &mut pending_receipts,
            new_receipt_event.as_ref(),
            active_receipt,
        );

        assert!(receipt.is_none());
        // And there's a new pending receipt for $4.
        assert_eq!(pending_receipts.len(), 1);
        assert_eq!(pending_receipts.get(0).unwrap(), "$4");
    }

    #[test]
    fn test_select_best_receipt_matched_pending_receipt() {
        let room_id = room_id!("!roomid:example.org");
        let f = EventFactory::new().room(room_id).sender(User::Alice);
        let own_user_id = user_id!("@not_alice:example.org");

        // Create a non-empty linked chunk, with no messages sent by the current
        // user.
        let mut linked_chunk = EventLinkedChunk::new();
        linked_chunk.push_events(vec![
            f.text_msg("Event 1").event_id(event_id!("$1")).into_event(),
            f.text_msg("Event 2").event_id(event_id!("$2")).into_event(),
            f.text_msg("Event 3").event_id(event_id!("$3")).into_event(),
        ]);

        // When there is a pending receipt for $2,
        let mut pending_receipts = RingBuffer::new(NonZeroUsize::new(16).unwrap());
        pending_receipts.push(owned_event_id!("$2"));

        // And no new receipt event,
        let new_receipt_event = None;

        // And no active receipt,
        let active_receipt = None;

        let state_store = MemoryStore::new();
        let event_filter = RoomReadReceiptEventFilter {
            room_id,
            with_threading_support: false,
            state_store: &state_store,
            thread_reply_ids: Default::default(),
        };

        // Then there's a new best receipt, which is the matched pending
        // receipt.
        let receipt = select_best_receipt(
            own_user_id,
            &linked_chunk,
            &event_filter,
            &mut pending_receipts,
            new_receipt_event.as_ref(),
            active_receipt,
        );
        assert_eq!(receipt.unwrap(), "$2");
        // And there are no more pending receipts.
        assert!(pending_receipts.is_empty());
    }

    #[test]
    fn test_select_best_receipt_mixed() {
        let room_id = room_id!("!roomid:example.org");
        let f = EventFactory::new().room(room_id).sender(User::Alice);
        let own_user_id = user_id!("@not_alice:example.org");

        // Create a non-empty linked chunk, with one message sent by the current
        // user, which will act as an implicit read receipt.
        let mut linked_chunk = EventLinkedChunk::new();
        linked_chunk.push_events(vec![
            f.text_msg("Event 1").event_id(event_id!("$1")).into_event(),
            f.text_msg("Event 2").event_id(event_id!("$2")).into_event(),
            f.text_msg("Event 3").event_id(event_id!("$3")).sender(own_user_id).into_event(),
            f.text_msg("Event 4").event_id(event_id!("$4")).into_event(),
            f.text_msg("Event 5").event_id(event_id!("$5")).into_event(),
        ]);

        // When there is a pending receipt for $2, and $6,
        let mut pending_receipts = RingBuffer::new(NonZeroUsize::new(16).unwrap());
        pending_receipts.push(owned_event_id!("$2"));
        pending_receipts.push(owned_event_id!("$6"));

        // And a new receipt event pointing at $4 and $6,
        let new_receipt_event = Some(
            f.read_receipts()
                .add(event_id!("$4"), own_user_id, ReceiptType::Read, ReceiptThread::Unthreaded)
                .add(event_id!("$7"), own_user_id, ReceiptType::ReadPrivate, ReceiptThread::Main)
                .into_content(),
        );

        // And an active receipt point at $1,
        let active_receipt = Some(event_id!("$1"));

        let state_store = MemoryStore::new();
        let event_filter = RoomReadReceiptEventFilter {
            room_id,
            with_threading_support: false,
            state_store: &state_store,
            thread_reply_ids: Default::default(),
        };

        // Then there's a new best receipt, which is the most advanced in the
        // linked chunk: $4.
        let receipt = select_best_receipt(
            own_user_id,
            &linked_chunk,
            &event_filter,
            &mut pending_receipts,
            new_receipt_event.as_ref(),
            active_receipt,
        );
        assert_eq!(receipt.unwrap(), "$4");

        // Receipt 6 is still pending, and there's a new pending receipt for 7
        // too. ($2 has been cleaned because it has been seen).
        assert_eq!(pending_receipts.len(), 2);
        assert!(pending_receipts.iter().any(|ev| ev == event_id!("$6")));
        assert!(pending_receipts.iter().any(|ev| ev == event_id!("$7")));
    }

    #[test]
    fn test_maybe_receipt_event_content_from_empty_iterator() {
        let maybe: MaybeReceiptEventContent = std::iter::empty().collect();

        assert!(maybe.is_none());
    }

    #[test]
    fn test_maybe_receipt_event_content_from_iterator() {
        let maybe: MaybeReceiptEventContent = vec![(
            &event_id!("$ev").to_owned(),
            (
                &ReceiptType::Read,
                (user_id!("@ali:ce"), &Receipt::new(MilliSecondsSinceUnixEpoch::now())),
            ),
        )]
        .into_iter()
        .collect();

        assert!(maybe.is_some());

        let receipt_event_content = maybe.into_inner().unwrap();
        assert_eq!(receipt_event_content.len(), 1);
        assert!(receipt_event_content.contains_key(event_id!("$ev")));
    }
}
