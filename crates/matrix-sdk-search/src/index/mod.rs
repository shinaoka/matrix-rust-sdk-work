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
//
// Modified for the Koushi desktop fork (cache-only search verification); see
// docs/upstream/matrix-rust-sdk-feedback.md in the Koushi repository.

/// A module for building a [`RoomIndex`]
pub mod builder;
mod cursor;
mod root_refresh;
#[cfg(test)]
mod root_refresh_tests;

use std::{
    collections::{HashMap, HashSet},
    fmt,
};

pub use cursor::SearchCursor;
use cursor::{CursorTopCollector, candidate_cursor};
use ruma::{
    EventId, MilliSecondsSinceUnixEpoch, OwnedEventId, OwnedRoomId, OwnedUserId, RoomId, UInt,
};
use tantivy::{
    DateTime, Index, IndexReader, Order, ReloadPolicy, TantivyDocument,
    collector::{Count, MultiCollector, TopDocs},
    directory::error::OpenDirectoryError,
    merge_policy::LogMergePolicy,
    query::{BooleanQuery, Occur, Query, QueryParser, TermQuery},
    schema::{Field, IndexRecordOption, Term, Value},
    tokenizer::{NgramTokenizer, TokenStream},
};
use tracing::{debug, error};

// Koushi fork patch surface: the shared accounting for decrypted index files,
// named by `matrix-sdk` when it threads it into the room index builders.
pub use crate::encrypted::encrypted_dir::DecryptedFileAccounting;
use crate::{
    OpStamp, TANTIVY_INDEX_MEMORY_BUDGET,
    config::SearchIndexConfig,
    error::IndexError,
    normalize::normalize_search_text,
    schema::{MatrixSearchIndexSchema, RoomMessageSchema},
    writer::SearchIndexWriter,
};

/// The result type for a search operation.
#[derive(Debug)]
pub struct SearchResult {
    /// The total count of search results that were found.
    ///
    /// Might be bigger than the length of [`SearchResult::events`] as the
    /// search is paginated.
    pub total_count: usize,

    /// A list of search results.
    ///
    /// Each entry contains the timestamp and the ID of the event that matched
    /// the search query, newest first. The list may be incomplete because the
    /// search results are paginated; use [`SearchResult::total_count`] to
    /// determine the total number of matching results.
    pub events: Vec<(MilliSecondsSinceUnixEpoch, OwnedEventId)>,
}

/// The subset of an event's data required to index it and later retrieve it.
///
/// Produced by the matrix-sdk layer, which knows how to extract searchable text
/// from each event type. This crate stays agnostic to Matrix event content.
#[derive(Clone)]
pub struct IndexableEvent {
    /// The event's own id (primary key).
    pub(crate) event_id: OwnedEventId,
    /// The id used as the deletion key: the original event id for edits,
    /// otherwise the event's own id.
    pub(crate) original_event_id: OwnedEventId,
    /// The sender of the event.
    pub(crate) sender: OwnedUserId,
    /// The origin server timestamp of the event.
    ///
    /// Please use the `matrix_sdk_common::TimelineEvent::timestamp` as much as
    /// possible as it protects against malformed `origin_server_ts`. At worst,
    /// use the `matrix_sdk_common::serde_helpers::extract_timestamp` function.
    pub(crate) timestamp: Option<MilliSecondsSinceUnixEpoch>,
    /// The text to index for this event.
    pub(crate) body: String,
}

impl fmt::Debug for IndexableEvent {
    /// Don't log bodies
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexableEvent")
            .field("event_id", &self.event_id)
            .field("original_event_id", &self.original_event_id)
            .field("sender", &self.sender)
            .field("timestamp", &self.timestamp)
            .finish_non_exhaustive()
    }
}

/// Maximum value for the timestamp to not overflow when converted to
/// nanoseconds by Tantivy. See [`IndexableEvent::new`] to learn more.
const MAX_MILLISECONDS: u64 = (i64::MAX / 1_000_000).cast_unsigned();

impl IndexableEvent {
    /// Create a new [`IndexableEvent`].
    pub fn new(
        event_id: OwnedEventId,
        original_event_id: OwnedEventId,
        sender: OwnedUserId,
        mut timestamp: Option<MilliSecondsSinceUnixEpoch>,
        body: String,
    ) -> Self {
        // Tantivy will transform the number of milliseconds to nanoseconds by
        // multiplying by 1_000_000 ([1]). If the number of milliseconds is too
        // big, the multiplication will overflow.
        //
        // To avoid this panic, we cap the number of milliseconds to a maximum
        // value.
        //
        // [1]: https://github.com/quickwit-oss/tantivy/blob/31ca1a8ba290b425f871d2e2384592045ec01b8d/common/src/datetime.rs#L62-L67
        if let Some(timestamp) = &mut timestamp {
            *timestamp = MilliSecondsSinceUnixEpoch(
                timestamp.get().min(UInt::new_saturating(MAX_MILLISECONDS)),
            );
        }

        Self { event_id, original_event_id, sender, timestamp, body }
    }
}

/// A struct to represent the operations on a [`RoomIndex`]
#[derive(Debug, Clone)]
pub enum RoomIndexOperation {
    /// Add this event to the index.
    Add(IndexableEvent),
    /// Remove all documents in the index where
    /// `MatrixSearchIndexSchema::deletion_key()` matches this event id.
    Remove(OwnedEventId),
    /// Replace all documents in the index where
    /// `MatrixSearchIndexSchema::deletion_key()` matches this event id with the
    /// new event.
    Edit(OwnedEventId, IndexableEvent),
    /// Do nothing.
    Noop,
}

/// A struct that holds all data pertaining to a particular room's message
/// index.
pub struct RoomIndex {
    index: Index,
    schema: RoomMessageSchema,
    query_parser: QueryParser,
    /// Name of the registered tokenizer for the searchable body field, used to
    /// tokenize literal queries the same way the body was indexed.
    body_tokenizer_name: String,
    /// Tokenizer for the normalized body field, always including single
    /// character grams.
    body_normalized_tokenizer_name: String,
    room_id: OwnedRoomId,
    /// Events added but not yet committed, mapping each document's primary key
    /// (event id) to its deletion key (original event id). The deletion key is
    /// needed so that a [`RoomIndex::remove`] in the same uncommitted batch,
    /// which deletes by that key, can reconcile these entries too.
    uncommitted_adds: HashMap<OwnedEventId, OwnedEventId>,
    uncommitted_removes: HashSet<OwnedEventId>,
    recent_roots: root_refresh::RecentRoots,
}

impl fmt::Debug for RoomIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RoomIndex")
            .field("schema", &self.schema)
            .field("room_id", &self.room_id)
            .finish()
    }
}

impl RoomIndex {
    pub(crate) fn new_with(
        index: Index,
        schema: RoomMessageSchema,
        room_id: &RoomId,
        config: &SearchIndexConfig,
    ) -> RoomIndex {
        register_tokenizers(&index, config);
        let query_parser = QueryParser::for_index(&index, schema.default_search_fields());
        Self {
            index,
            schema,
            query_parser,
            body_tokenizer_name: config.body_tokenizer_name(),
            body_normalized_tokenizer_name: config.body_normalized_tokenizer_name(),
            room_id: room_id.to_owned(),
            uncommitted_adds: HashMap::new(),
            uncommitted_removes: HashSet::new(),
            recent_roots: Default::default(),
        }
    }

    /// Get a [`SearchIndexWriter`] for this index.
    ///
    /// Every commit creates a segment, and opening an index opens every file of
    /// every segment, which dominates the cost of opening many room indexes.
    /// Merge as soon as there are two segments of the same layer, so a room
    /// index usually stays at a single segment.
    fn writer(&self) -> Result<SearchIndexWriter, IndexError> {
        // Each indexing worker can flush a separate segment for the same
        // room batch. Keep small commits together to avoid decrypting and
        // merging those extra segments alongside the existing room history.
        let writer = self.index.writer_with_num_threads(1, TANTIVY_INDEX_MEMORY_BUDGET)?;

        let mut merge_policy = LogMergePolicy::default();
        merge_policy.set_min_num_segments(2);
        writer.set_merge_policy(Box::new(merge_policy));

        Ok(SearchIndexWriter::new(writer, self.schema.clone()))
    }

    /// Build an [`IndexReader`] for this index.
    ///
    /// Readers are deliberately not retained. "Search reader memory plateaus
    /// under the agreed budget as indexed room/history counts grow": an
    /// encrypted index decrypts every component file into a fresh allocation
    /// when its reader is built, so keeping one reader per room kept a
    /// whole-room decrypted copy resident for the whole session (measured: 153
    /// rooms, 222.52 MiB of live decrypted buffers). Each operation builds the
    /// reader it needs and drops it when the operation ends.
    ///
    /// The reload policy is [`ReloadPolicy::Manual`]: we are the only writer of
    /// this index, and a reader built after a commit already sees that commit,
    /// so no watcher thread is needed. Tantivy's default policy would instead
    /// spawn one meta file watcher thread per index, i.e. one per room, and
    /// panics if that thread cannot be spawned.
    fn reader(&self) -> Result<IndexReader, IndexError> {
        Ok(self.index.reader_builder().reload_policy(ReloadPolicy::Manual).try_into()?)
    }

    /// Open this index's segments ahead of the first search.
    pub fn warm_up(&self) -> Result<(), IndexError> {
        self.reader().map(|_| ())
    }

    /// Commit added events to [`RoomIndex`].
    ///
    /// The changes are visible to every reader built after this returns; an
    /// operation's own reader is dropped when the operation ends.
    fn commit(&mut self, writer: &mut SearchIndexWriter) -> Result<OpStamp, IndexError> {
        let last_commit_opstamp = writer.commit()?; // TODO: This is blocking. Handle it.
        self.recent_roots = Default::default();
        self.uncommitted_adds.clear();
        self.uncommitted_removes.clear();
        Ok(last_commit_opstamp)
    }

    /// Commit added events to [`RoomIndex`].
    ///
    /// Nothing is reloaded here. The reader an operation built is dropped when
    /// that operation ends, and the next operation builds a reader from the
    /// committed metadata, so reloading a reader that is about to be discarded
    /// would only re-open and re-decrypt this room's component files twice.
    fn commit_batch(&mut self, writer: &mut SearchIndexWriter) -> Result<OpStamp, IndexError> {
        debug!(
            "RoomIndex: committing: uncommitted: {:?}, {:?}",
            self.uncommitted_adds, self.uncommitted_removes
        );
        self.commit(writer)
    }

    /// Search the [`RoomIndex`] for some query. Returns a list of results with
    /// a maximum given length. If `pagination_offset` is set then the results
    /// will start there, i.e.
    ///
    /// if `max_number_of_results = 3` and `pagination_offset = 10` (and there
    /// are a surplus of results) then this will return results `11, 12, 13`
    pub fn search(
        &self,
        query: &str,
        max_number_of_results: usize,
        pagination_offset: Option<usize>,
    ) -> Result<SearchResult, IndexError> {
        let reader = self.reader()?;
        self.search_with_reader(&reader, query, max_number_of_results, pagination_offset)
    }

    /// [`RoomIndex::search`] against a caller-held reader.
    ///
    /// A batch resolves one reader for all of its lookups, so deduplication
    /// does not pay one reader build per event.
    fn search_with_reader(
        &self,
        reader: &IndexReader,
        query: &str,
        max_number_of_results: usize,
        pagination_offset: Option<usize>,
    ) -> Result<SearchResult, IndexError> {
        let query = self.query_parser.parse_query(query)?;
        let searcher = reader.searcher();

        let offset = pagination_offset.unwrap_or(0);

        let top_docs = TopDocs::with_limit(max_number_of_results)
            .and_offset(offset)
            .order_by_fast_field::<DateTime>("date", Order::Desc);
        let mut multi = MultiCollector::new();
        let count_handle = multi.add_collector(Count);
        let top_docs_handle = multi.add_collector(top_docs);
        let mut results = searcher.search(&query, &multi)?;
        let total_count = count_handle.extract(&mut results);
        let pk = self.schema.primary_key();
        let mut events = Vec::new();
        for (date, doc_address) in top_docs_handle.extract(&mut results) {
            let timestamp = MilliSecondsSinceUnixEpoch(UInt::new_saturating(
                date.map_or(0, DateTime::into_timestamp_millis).cast_unsigned(),
            ));
            let retrieved_doc: TantivyDocument = searcher.doc(doc_address)?;
            match retrieved_doc.get_first(pk).and_then(|value| value.as_str()) {
                Some(value) => match OwnedEventId::try_from(value) {
                    Ok(event_id) => events.push((timestamp, event_id)),
                    Err(err) => error!("error while parsing event_id from search result: {err:?}"),
                },
                _ => error!("unexpected value type while searching documents"),
            }
        }
        Ok(SearchResult { total_count, events })
    }

    /// Page literal search results newest-first.
    ///
    /// Results are the union of raw and normalization-equivalent candidates. A
    /// tokenless raw branch is only reported as [`IndexError::EmptyMessage`]
    /// when the normalized branch is also empty, so callers that need raw
    /// coverage for a very short query must enforce their own minimum length.
    ///
    /// Returns at most `limit` matches strictly older than `cursor`. Pass the
    /// last returned cursor to fetch the next page, or `None` for the newest
    /// page. Unlike [`RoomIndex::search`], no offset is used, so memory stays
    /// bounded by `limit` regardless of history depth.
    pub fn search_literal_page(
        &self,
        query: &str,
        limit: usize,
        cursor: Option<SearchCursor>,
    ) -> Result<Vec<SearchCursor>, IndexError> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let query = self.literal_query(query)?;
        let reader = self.reader()?;
        let searcher = reader.searcher();
        let candidates = searcher.search(&query, &CursorTopCollector { limit, cursor })?;
        Ok(candidates.iter().filter_map(candidate_cursor).collect())
    }

    /// Build a literal query: every token the configured body tokenizer emits
    /// for `query` must be present. Operators and field syntax are inert.
    ///
    /// The query matches both the raw body and the normalized body, so that
    /// normalization-equivalent text (NFKC, case folding, dash unification) is
    /// a candidate even when the raw bytes differ.
    fn literal_query(&self, query: &str) -> Result<Box<dyn Query>, IndexError> {
        let raw = self.token_clauses(&self.body_tokenizer_name, self.schema.body_field(), query)?;
        let normalized = self.token_clauses(
            &self.body_normalized_tokenizer_name,
            self.schema.body_normalized_field(),
            &normalize_search_text(query),
        )?;

        let mut clauses: Vec<(Occur, Box<dyn Query>)> = Vec::new();
        if let Some(raw) = raw {
            clauses.push((Occur::Should, raw));
        }
        if let Some(normalized) = normalized {
            clauses.push((Occur::Should, normalized));
        }
        if clauses.is_empty() {
            return Err(IndexError::EmptyMessage);
        }
        Ok(Box::new(BooleanQuery::new(clauses)))
    }

    /// Tokenize `query` with `tokenizer_name` and require every token to be
    /// present in `field`, or `None` when the tokenizer yields no tokens.
    fn token_clauses(
        &self,
        tokenizer_name: &str,
        field: Field,
        query: &str,
    ) -> Result<Option<Box<dyn Query>>, IndexError> {
        let mut tokenizer =
            self.index.tokenizers().get(tokenizer_name).ok_or(IndexError::EmptyMessage)?;
        let mut stream = tokenizer.token_stream(query);
        let mut clauses: Vec<(Occur, Box<dyn Query>)> = Vec::new();
        while let Some(token) = stream.next() {
            clauses.push((
                Occur::Must,
                Box::new(TermQuery::new(
                    Term::from_field_text(field, &token.text),
                    IndexRecordOption::WithFreqs,
                )),
            ));
        }
        if clauses.is_empty() { Ok(None) } else { Ok(Some(Box::new(BooleanQuery::new(clauses)))) }
    }

    fn events_to_be_removed(
        &self,
        reader: &IndexReader,
        event_id: &EventId,
    ) -> Result<Vec<OwnedEventId>, IndexError> {
        // Match by primary key too: an edit document is keyed by the edit event
        // id with the original event id as its deletion key, so removing the
        // redacted edit by its own id must still find it.
        let primary = self.schema.get_field_name(self.schema.primary_key());
        let deletion = self.schema.get_field_name(self.schema.deletion_key());
        Ok(self
            .search_with_reader(
                reader,
                format!("{primary}:\"{event_id}\" OR {deletion}:\"{event_id}\"").as_str(),
                10000,
                None,
            )?
            .events
            .into_iter()
            .map(|(_, id)| id)
            .collect())
    }

    fn add(
        &mut self,
        writer: &mut SearchIndexWriter,
        reader: &IndexReader,
        event: IndexableEvent,
    ) -> Result<(), IndexError> {
        if !self.contains(reader, &event.event_id)? {
            writer.add(self.schema.make_doc(event.clone())?)?;
        }
        self.uncommitted_removes.remove(&event.event_id);
        self.uncommitted_adds.insert(event.event_id, event.original_event_id);
        Ok(())
    }

    fn remove(
        &mut self,
        writer: &mut SearchIndexWriter,
        reader: &IndexReader,
        event_id: OwnedEventId,
    ) -> Result<(), IndexError> {
        let events = self.events_to_be_removed(reader, &event_id)?;

        writer.remove(&event_id);

        // Committed documents matching either identity.
        for event in events.into_iter() {
            self.uncommitted_adds.remove(&event);
            self.uncommitted_removes.insert(event);
        }

        // Uncommitted documents added in this same batch also get deleted by
        // the term above, so reconcile them too. Otherwise `contains` would
        // still report them as present and a subsequent re-add (e.g. from an
        // edit) would be wrongly skipped, leaving the document deleted.
        let uncommitted: Vec<_> = self
            .uncommitted_adds
            .iter()
            .filter(|(primary_key, deletion_key)| {
                **primary_key == event_id || **deletion_key == event_id
            })
            .map(|(primary_key, _)| primary_key.clone())
            .collect();
        for event in uncommitted {
            self.uncommitted_adds.remove(&event);
            self.uncommitted_removes.insert(event);
        }

        Ok(())
    }

    fn execute_impl(
        &mut self,
        writer: &mut SearchIndexWriter,
        reader: &IndexReader,
        operation: &RoomIndexOperation,
    ) -> Result<(), IndexError> {
        debug!("INDEX: executing {operation:?}");
        match operation.clone() {
            RoomIndexOperation::Add(event) => {
                self.add(writer, reader, event)?;
            }
            RoomIndexOperation::Remove(event_id) => {
                self.remove(writer, reader, event_id)?;
            }
            RoomIndexOperation::Edit(remove_event_id, event) => {
                self.remove(writer, reader, remove_event_id)?;
                self.add(writer, reader, event)?;
            }
            RoomIndexOperation::Noop => {}
        }
        Ok(())
    }

    /// Execute [`RoomIndexOperation`] with retry
    fn execute_with_retry(
        mut execute: impl FnMut() -> Result<(), IndexError>,
        retries: usize,
    ) -> Result<(), IndexError> {
        let mut num_tries = 0;

        while let Err(err) = execute() {
            if num_tries == retries {
                return Err(err);
            }
            match err {
                // Retry
                IndexError::TantivyError(_)
                | IndexError::IndexSchemaError(_)
                | IndexError::IndexWriteError(_)
                | IndexError::IO(_) => {
                    num_tries += 1;
                }
                IndexError::OpenDirectoryError(ref e) => match e {
                    // Retry
                    OpenDirectoryError::IoError { io_error: _, directory_path: _ } => {
                        num_tries += 1;
                    }
                    // Bubble
                    OpenDirectoryError::DoesNotExist(_)
                    | OpenDirectoryError::FailedToCreateTempDir(_)
                    | OpenDirectoryError::NotADirectory(_) => return Err(err),
                },
                // Bubble
                IndexError::QueryParserError(_) | IndexError::EventPreparationFailed => {
                    return Err(err);
                }
                // Ignore
                IndexError::CannotIndexRedactedMessage
                | IndexError::EmptyMessage
                | IndexError::MessageTypeNotSupported => break,
            }
            debug!("Failed to execute operation in room index (try {num_tries}): {err}");
        }
        Ok(())
    }

    /// Execute [`RoomIndexOperation`]
    ///
    /// If an error occurs, retry 5 times if possible.
    ///
    /// This which will add/remove/edit an event in the index based on the
    /// operation.
    ///
    /// Prefer [`RoomIndex::bulk_execute`] for multiple operations.
    pub fn execute(&mut self, operation: RoomIndexOperation) -> Result<(), IndexError> {
        if let Some(root) = operation.canonical_root() {
            return self.refresh_roots(std::iter::once(root), false);
        }
        let mut writer = self.writer()?;
        if self.append_fresh(&writer, std::slice::from_ref(&operation))? {
            return self.commit_batch(&mut writer).map(|_| ());
        }
        let reader = self.reader()?;
        let rollback = self.begin_batch();
        let result = match Self::execute_with_retry(
            || self.execute_impl(&mut writer, &reader, &operation),
            5,
        ) {
            Ok(()) => self.commit_batch(&mut writer).map(|_| ()),
            Err(err) => Err(err),
        };
        if let Err(err) = result {
            self.rollback_batch(rollback);
            return Err(err);
        }
        Ok(())
    }

    /// Snapshot the batch bookkeeping.
    ///
    /// A batch that fails before its commit must not leave the operations it
    /// already staged looking committed: [`RoomIndex::contains`] consults these
    /// maps, so a stale entry would make a later replay skip an event that was
    /// never written.
    fn begin_batch(&self) -> (HashMap<OwnedEventId, OwnedEventId>, HashSet<OwnedEventId>) {
        (self.uncommitted_adds.clone(), self.uncommitted_removes.clone())
    }

    /// Restore the batch bookkeeping recorded by [`RoomIndex::begin_batch`].
    fn rollback_batch(
        &mut self,
        snapshot: (HashMap<OwnedEventId, OwnedEventId>, HashSet<OwnedEventId>),
    ) {
        self.uncommitted_adds = snapshot.0;
        self.uncommitted_removes = snapshot.1;
    }

    /// Bulk execute [`RoomIndexOperation`]s
    ///
    /// If an error occurs in the batch it retries 5 times if possible.
    ///
    /// This which will add/remove/edit an events in the index based on the
    /// operations.
    ///
    /// Waits for background merge threads to prevent racing with subsequent
    /// calls.
    pub fn bulk_execute(&mut self, operations: Vec<RoomIndexOperation>) -> Result<(), IndexError> {
        if !operations.is_empty() && operations.iter().all(|op| op.canonical_root().is_some()) {
            return self.refresh_roots(
                operations.iter().filter_map(RoomIndexOperation::canonical_root),
                true,
            );
        }
        let mut writer = self.writer()?;
        if self.append_fresh(&writer, &operations)? {
            self.commit_batch(&mut writer)?;
            writer.wait_merging_threads()?;
            return Ok(());
        }
        let reader = self.reader()?;
        let rollback = self.begin_batch();
        let mut operations = operations.into_iter();
        let mut next_operation = operations.next();

        let mut result = Ok(());
        while let Some(ref operation) = next_operation {
            if let Err(err) =
                Self::execute_with_retry(|| self.execute_impl(&mut writer, &reader, operation), 5)
            {
                result = Err(err);
                break;
            }
            next_operation = operations.next();
        }

        let result = result
            .and_then(|()| self.commit_batch(&mut writer).map(|_| ()))
            .and_then(|()| writer.wait_merging_threads().map_err(IndexError::from));
        if let Err(err) = result {
            self.rollback_batch(rollback);
            return Err(err);
        }

        Ok(())
    }

    fn contains(&self, reader: &IndexReader, event_id: &EventId) -> Result<bool, IndexError> {
        let results = self.search_with_reader(
            reader,
            format!("{}:\"{event_id}\"", self.schema.get_field_name(self.schema.primary_key()))
                .as_str(),
            1,
            None,
        )?;
        Ok(!self.uncommitted_removes.contains(event_id)
            && (!results.events.is_empty() || self.uncommitted_adds.contains_key(event_id)))
    }
}

fn register_tokenizers(index: &Index, config: &SearchIndexConfig) {
    for (tokenizer_name, min_gram, max_gram) in
        [config.ngram_tokenizer(), config.ngram_normalized_tokenizer()].into_iter().flatten()
    {
        let Ok(tokenizer) = NgramTokenizer::all_ngrams(min_gram, max_gram) else {
            unreachable!(
                "NgramConfig only stores bounds where min_gram > 0 and min_gram <= max_gram"
            );
        };

        index.tokenizers().register(&tokenizer_name, tokenizer);
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, error::Error};

    use matrix_sdk_test::event_factory::EventFactory;
    use ruma::{
        EventId, event_id,
        events::{
            AnySyncMessageLikeEvent,
            room::message::{
                MessageType, OriginalSyncRoomMessageEvent, Relation,
                RoomMessageEventContentWithoutRelation,
            },
        },
        room_id, user_id,
    };

    use super::{
        IndexableEvent, MAX_MILLISECONDS, MilliSecondsSinceUnixEpoch, RoomIndex,
        RoomIndexOperation, UInt, builder::RoomIndexBuilder,
    };

    /// Whether the committed index holds `event_id`.
    ///
    /// `RoomIndex::contains` takes the operation's reader and is fallible, so
    /// tests resolve a reader the way an operation does.
    fn contains(index: &RoomIndex, event_id: &EventId) -> bool {
        let reader = index.reader().expect("build reader");
        index.contains(&reader, event_id).expect("contains")
    }
    use crate::{config::SearchIndexConfig, error::IndexError};

    /// Build an [`IndexableEvent`] from a text room message (tests only handle
    /// text).
    fn to_indexable(event: &OriginalSyncRoomMessageEvent) -> IndexableEvent {
        let MessageType::Text(content) = &event.content.msgtype else {
            panic!("test helper only supports text messages")
        };
        let original_event_id = match &event.content.relates_to {
            Some(Relation::Replacement(replacement)) => replacement.event_id.clone(),
            _ => event.event_id.clone(),
        };

        IndexableEvent::new(
            event.event_id.clone(),
            original_event_id,
            event.sender.clone(),
            Some(event.origin_server_ts),
            content.body.clone(),
        )
    }

    /// Helper function to add a regular message to the index
    ///
    /// # Panic
    ///
    /// Panics when event is not an [`OriginalSyncRoomMessageEvent`] with no
    /// relations.
    fn index_message(
        index: &mut RoomIndex,
        event: AnySyncMessageLikeEvent,
    ) -> Result<(), IndexError> {
        if let AnySyncMessageLikeEvent::RoomMessage(ev) = event
            && let Some(ev) = ev.as_original()
            && ev.content.relates_to.is_none()
        {
            return index.execute(RoomIndexOperation::Add(to_indexable(ev)));
        }
        panic!("Event was not a relationless OriginalSyncRoomMessageEvent.")
    }

    /// Helper function to remove events to the index
    fn index_remove(index: &mut RoomIndex, event_id: &EventId) -> Result<(), IndexError> {
        index.execute(RoomIndexOperation::Remove(event_id.to_owned()))
    }

    /// Helper function to edit events in index
    ///
    /// Edit event with `event_id` into new [`OriginalSyncRoomMessageEvent`]
    fn index_edit(
        index: &mut RoomIndex,
        event_id: &EventId,
        new: OriginalSyncRoomMessageEvent,
    ) -> Result<(), IndexError> {
        index.execute(RoomIndexOperation::Edit(event_id.to_owned(), to_indexable(&new)))
    }

    #[test]
    fn test_remove_edit_by_primary_key_after_commit_and_in_same_batch() {
        for same_batch in [false, true] {
            let mut index = RoomIndexBuilder::new_in_memory(room_id!("!room:localhost")).build();
            let root = event_id!("$root:localhost");
            let edit = event_id!("$edit:localhost");
            index
                .execute(RoomIndexOperation::Add(IndexableEvent::new(
                    root.to_owned(),
                    root.to_owned(),
                    user_id!("@user:localhost").to_owned(),
                    None,
                    "original".to_owned(),
                )))
                .unwrap();
            let replacement = RoomIndexOperation::Edit(
                root.to_owned(),
                IndexableEvent::new(
                    edit.to_owned(),
                    root.to_owned(),
                    user_id!("@user:localhost").to_owned(),
                    None,
                    "replacementunique".to_owned(),
                ),
            );
            let remove = RoomIndexOperation::Remove(edit.to_owned());
            if same_batch {
                index.bulk_execute(vec![replacement, remove]).unwrap();
            } else {
                index.execute(replacement).unwrap();
                assert_eq!(index.search("replacementunique", 10, None).unwrap().events.len(), 1);
                index.execute(remove).unwrap();
            }
            assert!(index.search("replacementunique", 10, None).unwrap().events.is_empty());
            assert!(!contains(&index, edit));
        }
    }

    #[test]
    fn test_add_event() {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id).build();

        let event = EventFactory::new()
            .text_msg("event message")
            .event_id(event_id!("$event_id:localhost"))
            .room(room_id)
            .sender(user_id!("@user_id:localhost"))
            .into_any_sync_message_like_event();

        index_message(&mut index, event).expect("failed to add event");
    }

    #[test]
    fn test_encrypted_index_is_preserved_after_wrong_passphrase() {
        let tmpdir = tempfile::tempdir().unwrap();
        let room_id = room_id!("!r");
        let add = RoomIndexOperation::Add(IndexableEvent::new(
            event_id!("$ev").to_owned(),
            event_id!("$ev").to_owned(),
            user_id!("@mnt_io:matrix.org").to_owned(),
            None,
            "body".to_owned(),
        ));

        let mut index = RoomIndexBuilder::new_on_disk(tmpdir.path().to_path_buf(), room_id)
            .encrypted("key")
            .build()
            .unwrap();
        index.execute(add).unwrap();
        assert_eq!(index.search("body", 10, None).unwrap().events.len(), 1);
        drop(index);

        // A wrong passphrase must not erase an existing encrypted index.
        assert!(
            RoomIndexBuilder::new_on_disk(tmpdir.path().to_path_buf(), room_id)
                .encrypted("another key")
                .build()
                .is_err()
        );
        let index = RoomIndexBuilder::new_on_disk(tmpdir.path().to_path_buf(), room_id)
            .encrypted("key")
            .build()
            .unwrap();
        assert_eq!(index.search("body", 10, None).unwrap().events.len(), 1);
    }

    #[test]
    fn test_commits_are_merged_into_a_single_segment() {
        let tmpdir = tempfile::tempdir().unwrap();
        let mut index = RoomIndexBuilder::new_on_disk(tmpdir.path().to_path_buf(), room_id!("!r"))
            .unencrypted()
            .build()
            .unwrap();

        for nth in 0..10 {
            let event_id = EventId::parse(format!("$ev{nth}")).unwrap();
            index
                .bulk_execute(vec![RoomIndexOperation::Add(IndexableEvent::new(
                    event_id.clone(),
                    event_id,
                    user_id!("@mnt_io:matrix.org").to_owned(),
                    None,
                    "body".to_owned(),
                ))])
                .unwrap();
        }

        assert_eq!(index.index.searchable_segment_ids().unwrap().len(), 1);
        assert_eq!(index.search("body", 100, None).unwrap().events.len(), 10);
    }

    #[test]
    fn test_add_event_with_no_timestamp() {
        let mut index = RoomIndexBuilder::new_in_memory(room_id!("!r")).build();

        index
            .execute(RoomIndexOperation::Add(IndexableEvent::new(
                event_id!("$ev").to_owned(),
                event_id!("$ev").to_owned(),
                user_id!("@mnt_io:matrix.org").to_owned(),
                None,
                "body".to_owned(),
            )))
            .expect("failed to add event");
    }

    #[test]
    fn test_add_event_with_raw_malformed_timestamp_must_not_panic() {
        let mut index = RoomIndexBuilder::new_in_memory(room_id!("!r")).build();

        index
            .execute(RoomIndexOperation::Add(IndexableEvent::new(
                event_id!("$ev").to_owned(),
                event_id!("$ev").to_owned(),
                user_id!("@mnt_io:matrix.org").to_owned(),
                Some(MilliSecondsSinceUnixEpoch(UInt::new(151393755000000).unwrap())),
                "body".to_owned(),
            )))
            .expect("failed to add event");
    }

    #[test]
    fn test_add_event_with_malformed_timestamp_must_not_panic() {
        let room_id = room_id!("!r");
        let mut index = RoomIndexBuilder::new_in_memory(room_id).build();

        let body = "body".to_owned();
        let event = EventFactory::new()
            .server_ts(151393755000000)
            .text_msg(body.clone())
            .event_id(event_id!("$ev"))
            .room(room_id)
            .sender(user_id!("@mnt_io:matrix.org"))
            .into_event();

        index
            .execute(RoomIndexOperation::Add(IndexableEvent::new(
                event.event_id().unwrap().to_owned(),
                event.event_id().unwrap().to_owned(),
                event.sender().unwrap(),
                event.timestamp(),
                body,
            )))
            .expect("failed to add event");
    }

    #[test]
    fn test_indexable_event_timestamp_is_capped() {
        let event_id = event_id!("$ev").to_owned();
        let sender = user_id!("@mnt_io:matrix.org").to_owned();
        let body = "body".to_owned();

        // Not capped.
        let event = IndexableEvent::new(
            event_id.clone(),
            event_id.clone(),
            sender.clone(),
            Some(MilliSecondsSinceUnixEpoch(UInt::new(MAX_MILLISECONDS).unwrap())),
            body.clone(),
        );
        assert_eq!(event.timestamp.unwrap().get(), UInt::new(MAX_MILLISECONDS).unwrap());

        // Capped!
        let event = IndexableEvent::new(
            event_id.clone(),
            event_id,
            sender,
            Some(MilliSecondsSinceUnixEpoch(UInt::new(MAX_MILLISECONDS + 42).unwrap())),
            body,
        );
        assert_eq!(event.timestamp.unwrap().get(), UInt::new(MAX_MILLISECONDS).unwrap());
    }

    #[test]
    fn test_search_populated_index() -> Result<(), Box<dyn Error>> {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id).build();

        let event_id_1 = event_id!("$event_id_1:localhost");
        let event_id_2 = event_id!("$event_id_2:localhost");
        let event_id_3 = event_id!("$event_id_3:localhost");
        let user_id = user_id!("@user_id:localhost");
        let f = EventFactory::new().room(room_id).sender(user_id);

        index_message(
            &mut index,
            f.text_msg("This is a sentence")
                .event_id(event_id_1)
                .into_any_sync_message_like_event(),
        )?;

        index_message(
            &mut index,
            f.text_msg("All new words").event_id(event_id_2).into_any_sync_message_like_event(),
        )?;

        index_message(
            &mut index,
            f.text_msg("A similar sentence")
                .event_id(event_id_3)
                .into_any_sync_message_like_event(),
        )?;

        let result = index.search("sentence", 10, None).expect("search failed with: {result:?}");
        let result: HashSet<_> = result.events.iter().map(|(_, id)| id).collect();

        let true_value = [event_id_1.to_owned(), event_id_3.to_owned()];
        let true_value: HashSet<_> = true_value.iter().collect();

        assert_eq!(result, true_value, "search result not correct: {result:?}");

        Ok(())
    }

    #[test]
    fn test_ngram_search_matches_japanese_substring() -> Result<(), Box<dyn Error>> {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id)
            .config(SearchIndexConfig::ngram(2, 4).expect("ngram bounds should be valid"))
            .build();

        let event_id = event_id!("$event_id:localhost");
        let event = EventFactory::new()
            .text_msg("再アンケートです。来週確認します。")
            .event_id(event_id)
            .room(room_id)
            .sender(user_id!("@user_id:localhost"))
            .into_any_sync_message_like_event();

        index_message(&mut index, event)?;

        let result = index.search("アンケート", 10, None).expect("search failed with: {result:?}");
        let result: HashSet<_> = result.events.iter().map(|(_, id)| id).collect();

        let true_value = [event_id.to_owned()];
        let true_value: HashSet<_> = true_value.iter().collect();

        assert_eq!(result, true_value, "search result not correct: {result:?}");

        Ok(())
    }

    #[test]
    fn test_literal_search_ignores_query_parser_field_syntax() -> Result<(), Box<dyn Error>> {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id)
            .config(SearchIndexConfig::ngram(2, 4).expect("ngram bounds should be valid"))
            .build();

        let event_id = event_id!("$literal:localhost");
        let event = EventFactory::new()
            .text_msg("see report:2026.pdf now")
            .event_id(event_id)
            .room(room_id)
            .sender(user_id!("@user_id:localhost"))
            .into_any_sync_message_like_event();

        index_message(&mut index, event)?;

        // `report:2026` is not a field query: it is literal message text.
        let result =
            index.search_literal_page("report:2026", 10, None).expect("literal search failed");
        let result: Vec<String> = result.iter().map(|cursor| cursor.event_id.to_string()).collect();

        assert_eq!(result, vec![event_id.to_string()], "literal search result not correct");

        Ok(())
    }

    #[test]
    fn test_literal_search_matches_japanese_substring() -> Result<(), Box<dyn Error>> {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id)
            .config(SearchIndexConfig::ngram(2, 4).expect("ngram bounds should be valid"))
            .build();

        let event_id = event_id!("$literal_japanese:localhost");
        let event = EventFactory::new()
            .text_msg("再アンケートです。来週確認します。")
            .event_id(event_id)
            .room(room_id)
            .sender(user_id!("@user_id:localhost"))
            .into_any_sync_message_like_event();

        index_message(&mut index, event)?;

        let result =
            index.search_literal_page("アンケート", 10, None).expect("literal search failed");
        let result: Vec<String> = result.iter().map(|cursor| cursor.event_id.to_string()).collect();

        assert_eq!(result, vec![event_id.to_string()], "literal search result not correct");

        Ok(())
    }

    /// A query that produces no tokens at all gets a typed error so the caller
    /// can fall back instead of silently dropping the query.
    #[test]
    fn test_literal_search_reports_tokenless_queries() -> Result<(), Box<dyn Error>> {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id)
            .config(SearchIndexConfig::ngram(2, 4).expect("ngram bounds should be valid"))
            .build();

        let event = EventFactory::new()
            .text_msg("hello world")
            .event_id(event_id!("$short:localhost"))
            .room(room_id)
            .sender(user_id!("@user_id:localhost"))
            .into_any_sync_message_like_event();

        index_message(&mut index, event)?;

        assert!(matches!(index.search_literal_page("", 10, None), Err(IndexError::EmptyMessage)));

        Ok(())
    }

    fn add_indexable(index: &mut RoomIndex, id: &str, timestamp: u64, body: &str) {
        let event_id = EventId::parse(id).expect("valid event id");
        index
            .execute(RoomIndexOperation::Add(IndexableEvent::new(
                event_id.clone(),
                event_id,
                user_id!("@user_id:localhost").to_owned(),
                Some(MilliSecondsSinceUnixEpoch(UInt::new_saturating(timestamp))),
                body.to_owned(),
            )))
            .expect("failed to add event");
    }

    #[test]
    fn test_literal_page_is_newest_first_and_pages_exactly() {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id)
            .config(SearchIndexConfig::ngram(2, 4).expect("ngram bounds should be valid"))
            .build();

        for timestamp in 1_000..1_005u64 {
            add_indexable(
                &mut index,
                &format!("$event_{timestamp}:localhost"),
                timestamp,
                "hello world",
            );
        }

        let first = index.search_literal_page("hello", 2, None).expect("first page");
        assert_eq!(
            first.iter().map(|cursor| cursor.timestamp_millis).collect::<Vec<_>>(),
            vec![1_004, 1_003],
            "first page must be newest first"
        );

        let second =
            index.search_literal_page("hello", 2, first.last().cloned()).expect("second page");
        assert_eq!(
            second.iter().map(|cursor| cursor.timestamp_millis).collect::<Vec<_>>(),
            vec![1_002, 1_001]
        );

        let third =
            index.search_literal_page("hello", 2, second.last().cloned()).expect("third page");
        assert_eq!(
            third.iter().map(|cursor| cursor.timestamp_millis).collect::<Vec<_>>(),
            vec![1_000]
        );

        let exhausted =
            index.search_literal_page("hello", 2, third.last().cloned()).expect("exhausted page");
        assert!(exhausted.is_empty(), "paging must terminate: {exhausted:?}");
    }

    /// Ties on the timestamp are paged exactly by the event-id tiebreak: no
    /// duplicates and no skipped matches.
    #[test]
    fn test_literal_page_breaks_same_timestamp_ties() {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id)
            .config(SearchIndexConfig::ngram(2, 4).expect("ngram bounds should be valid"))
            .build();

        for name in ["a", "b", "c"] {
            add_indexable(&mut index, &format!("$event_{name}:localhost"), 1_000, "hello world");
        }

        let mut seen = Vec::new();
        let mut cursor = None;
        loop {
            let page = index.search_literal_page("hello", 2, cursor.clone()).expect("page");
            if page.is_empty() {
                break;
            }
            cursor = page.last().cloned();
            seen.extend(page.into_iter().map(|cursor| cursor.event_id.to_string()));
            assert!(seen.len() <= 3, "paging must not repeat or exceed the match set: {seen:?}");
        }

        let mut unique = seen.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), 3, "every tied match must be returned once: {seen:?}");
        assert_eq!(seen, vec!["$event_c:localhost", "$event_b:localhost", "$event_a:localhost"]);
    }

    /// A query whose normalization collapses to one scalar still matches a
    /// precomposed body through the normalized field.
    #[test]
    fn test_literal_search_matches_normalized_combining_mark_query() {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id)
            .config(SearchIndexConfig::ngram(2, 4).expect("ngram bounds should be valid"))
            .build();

        add_indexable(&mut index, "$precomposed:localhost", 1_000, "ガ");

        let page = index
            .search_literal_page("カ\u{3099}", 10, None)
            .expect("normalized query must not be empty");
        assert_eq!(page.len(), 1, "combining-mark query must match a precomposed body: {page:?}");
    }

    /// Case folding and compatibility forms are enumerated through the
    /// normalized field.
    #[test]
    fn test_literal_search_matches_case_and_width_normalized() {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id)
            .config(SearchIndexConfig::ngram(2, 4).expect("ngram bounds should be valid"))
            .build();

        add_indexable(&mut index, "$upper:localhost", 1_000, "HÉLLO WÖRLD");
        add_indexable(&mut index, "$width:localhost", 2_000, "ABC");

        let case_page =
            index.search_literal_page("héllo wörld", 10, None).expect("case-folded query");
        assert_eq!(case_page.len(), 1, "case folding must match: {case_page:?}");

        let width_page = index.search_literal_page("ＡＢＣ", 10, None).expect("full-width query");
        assert_eq!(width_page.len(), 1, "compatibility width must match: {width_page:?}");
    }

    /// A raw substring that spans a combining mark is still found through the
    /// raw field even though normalization would rewrite the body.
    #[test]
    fn test_literal_search_matches_raw_substring_across_combining_mark() {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id)
            .config(SearchIndexConfig::ngram(2, 4).expect("ngram bounds should be valid"))
            .build();

        add_indexable(&mut index, "$raw:localhost", 1_000, "xカ\u{3099} now");

        let page = index.search_literal_page("xカ", 10, None).expect("raw substring query");
        assert_eq!(page.len(), 1, "raw substring must match across normalization: {page:?}");
    }

    /// Normalization is applied per grapheme, matching the desktop verifier: a
    /// compatibility jamo sequence is not composed across grapheme boundaries.
    #[test]
    fn test_literal_search_matches_per_grapheme_normalization() {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id)
            .config(SearchIndexConfig::ngram(2, 4).expect("ngram bounds should be valid"))
            .build();

        add_indexable(&mut index, "$jamo:localhost", 1_000, "あ\u{3131}\u{314F}");

        let page = index
            .search_literal_page("あ\u{1100}", 10, None)
            .expect("per-grapheme normalized query");
        assert_eq!(page.len(), 1, "per-grapheme normalization must match: {page:?}");
    }

    #[test]
    fn test_search_empty_index() -> Result<(), Box<dyn Error>> {
        let room_id = room_id!("!room_id:localhost");
        let index = RoomIndexBuilder::new_in_memory(room_id).build();

        let result = index.search("sentence", 10, None).expect("search failed with: {result:?}");

        assert!(result.events.is_empty(), "search result not empty: {result:?}");

        Ok(())
    }

    #[test]
    fn test_index_contains_false() {
        let room_id = room_id!("!room_id:localhost");
        let index = RoomIndexBuilder::new_in_memory(room_id).build();

        let event_id = event_id!("$event_id:localhost");

        assert!(!contains(&index, event_id), "Index should not contain event");
    }

    #[test]
    fn test_index_contains_true() -> Result<(), Box<dyn Error>> {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id).build();

        let event_id = event_id!("$event_id:localhost");
        let event = EventFactory::new()
            .text_msg("This is a sentence")
            .event_id(event_id)
            .room(room_id)
            .sender(user_id!("@user_id:localhost"))
            .into_any_sync_message_like_event();

        index_message(&mut index, event)?;

        assert!(contains(&index, event_id), "Index should contain event");

        Ok(())
    }

    #[test]
    fn test_index_add_idempotency() -> Result<(), Box<dyn Error>> {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id).build();

        let event_id = event_id!("$event_id:localhost");
        let event = EventFactory::new()
            .text_msg("This is a sentence")
            .event_id(event_id)
            .room(room_id)
            .sender(user_id!("@user_id:localhost"))
            .into_any_sync_message_like_event();

        index_message(&mut index, event.clone())?;

        assert!(contains(&index, event_id), "Index should contain event");

        // indexing again should do nothing
        index_message(&mut index, event)?;

        assert!(contains(&index, event_id), "Index should still contain event");

        let result = index.search("sentence", 10, None).expect("search failed with: {result:?}");

        assert_eq!(result.events.len(), 1, "Index should have ignored second indexing");

        Ok(())
    }

    #[test]
    fn test_remove_event() -> Result<(), Box<dyn Error>> {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id).build();

        let event_id = event_id!("$event_id:localhost");
        let user_id = user_id!("@user_id:localhost");
        let f = EventFactory::new().room(room_id).sender(user_id);

        let event =
            f.text_msg("This is a sentence").event_id(event_id).into_any_sync_message_like_event();

        index_message(&mut index, event)?;

        assert!(contains(&index, event_id), "Index should contain event");

        index_remove(&mut index, event_id)?;

        assert!(!contains(&index, event_id), "Index should not contain event");

        Ok(())
    }

    #[test]
    fn test_edit_removes_old_and_adds_new_event() -> Result<(), Box<dyn Error>> {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id).build();

        let old_event_id = event_id!("$old_event_id:localhost");
        let user_id = user_id!("@user_id:localhost");
        let f = EventFactory::new().room(room_id).sender(user_id);

        let old_event = f
            .text_msg("This is a sentence")
            .event_id(old_event_id)
            .into_any_sync_message_like_event();

        index_message(&mut index, old_event)?;

        assert!(contains(&index, old_event_id), "Index should contain event");

        let new_event_id = event_id!("$new_event_id:localhost");
        let edit = f
            .text_msg("This is a brand new sentence!")
            .edit(
                old_event_id,
                RoomMessageEventContentWithoutRelation::text_plain("This is a brand new sentence!"),
            )
            .event_id(new_event_id)
            .into_original_sync_room_message_event();

        index_edit(&mut index, old_event_id, edit)?;

        assert!(!contains(&index, old_event_id), "Index should not contain old event");
        assert!(contains(&index, new_event_id), "Index should contain edited event");

        Ok(())
    }

    #[test]
    fn test_bulk_add_then_edit_same_event_keeps_it_indexed() -> Result<(), Box<dyn Error>> {
        let room_id = room_id!("!room_id:localhost");
        let mut index = RoomIndexBuilder::new_in_memory(room_id).build();

        let original_id = event_id!("$original:localhost");
        let edit_id = event_id!("$edit:localhost");
        let user_id = user_id!("@user_id:localhost");
        let f = EventFactory::new().room(room_id).sender(user_id);

        let edit = f
            .text_msg("* brand new sentence")
            .edit(
                original_id,
                RoomMessageEventContentWithoutRelation::text_plain("brand new sentence"),
            )
            .event_id(edit_id)
            .into_original_sync_room_message_event();
        let edit = to_indexable(&edit);

        // An original and its edit arriving in the same batch produce an `Add`
        // and an `Edit` of the same document. The `Edit`'s removal must not
        // drop the document added earlier in the same uncommitted batch.
        index.bulk_execute(vec![
            RoomIndexOperation::Add(edit.clone()),
            RoomIndexOperation::Edit(original_id.to_owned(), edit),
        ])?;

        assert!(contains(&index, edit_id), "Edited document should be indexed");

        let result = index.search("sentence", 10, None)?;
        assert_eq!(result.total_count, 1, "Search should return the total count of results it got");
        assert_eq!(
            result.events.len(),
            1,
            "Search should find the edited document, got {result:?}"
        );
        assert_eq!(result.events[0].1, edit_id, "unexpected event id: {result:?}");

        Ok(())
    }
}
