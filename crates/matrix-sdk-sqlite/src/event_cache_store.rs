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

// Modified for the Koushi desktop fork (#2783 position-bounded persisted chunk
// reads); see docs/upstream/matrix-rust-sdk-feedback.md in the Koushi
// repository.

//! An SQLite-based backend for the [`EventCacheStore`].

use std::{
    cell::RefCell,
    collections::HashMap,
    fmt,
    iter::once,
    ops::{Deref, Not},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use async_trait::async_trait;
use deadpool::managed::PoolConfig;
use matrix_sdk_base::{
    cross_process_lock::CrossProcessLockGeneration,
    deserialized_responses::TimelineEvent,
    event_cache::{
        Event, Gap,
        store::{
            DeferredSearchPage, DeferredSearchRoom, EventCacheStore, PersistedChunkTopology,
            PersistedEventReadDiagnostics, extract_event_relation,
            read_attribution::{
                PersistedChunkChanges, PersistedReadAttribution, PersistedReadContext,
                PersistedReadLedger, PersistedReadOperation, PersistedReadRecord,
                PersistedReadScope, PersistedReadWork,
            },
        },
        thread::ThreadInfo,
    },
    linked_chunk::{
        ChunkContent, ChunkIdentifier, ChunkIdentifierGenerator, ChunkMetadata, LinkedChunkId,
        Position, RawChunk, Update,
    },
    timer,
};
use matrix_sdk_store_encryption::StoreCipher;
use ruma::{
    EventId, MilliSecondsSinceUnixEpoch, OwnedEventId, RoomId, events::relation::RelationType,
};
use rusqlite::{OptionalExtension, ToSql, Transaction, params, params_from_iter};
use tokio::{
    fs,
    sync::{Mutex, OwnedMutexGuard},
};
use tracing::{debug, error, instrument, trace};

use crate::{
    OpenStoreError, RuntimeConfig, Secret, SqliteStoreConfig,
    connection::{
        self, Connection as SqliteAsyncConn, Pool as SqlitePool, SqliteConnections,
        SqliteConnectionsInner,
    },
    error::{Error, Result},
    utils::{
        EncryptableStore, Key, SqliteAsyncConnExt, SqliteKeyValueStoreAsyncConnExt,
        SqliteKeyValueStoreConnExt, SqliteTransactionExt, host_parameters,
    },
};

mod keys {
    // Tables
    pub const LINKED_CHUNKS: &str = "linked_chunks";
    pub const EVENTS: &str = "events";
}

/// The database name.
pub const DATABASE_NAME: &str = "matrix-sdk-event-cache.sqlite3";

// Resolve both ends of the link by their primary keys. Looking for a row
// whose next field equals the requested ID scans the room's entire chunk list.
const PREVIOUS_CHUNK_SQL: &str =
    "SELECT previous.id, previous.previous, previous.next, previous.type
     FROM linked_chunks AS current
     JOIN linked_chunks AS previous
       ON previous.linked_chunk_id = current.linked_chunk_id
      AND previous.id = current.previous AND previous.next = current.id
     WHERE current.linked_chunk_id = ? AND current.id = ?";

fn duplicate_events_sql(host_parameters: impl fmt::Display) -> String {
    // ORDER BY can make SQLite choose the primary key and scan the entire
    // room. Seek by event ID and sort only the matching positions.
    format!(
        "SELECT event_id, chunk_id, position \
         FROM event_chunks INDEXED BY event_chunks_event_id_idx \
         WHERE linked_chunk_id = ? AND event_id IN ({host_parameters}) \
         ORDER BY chunk_id ASC, position ASC",
    )
}

const LAST_CHUNK_SQL: &str =
    "SELECT id, previous, type FROM linked_chunks INDEXED BY linked_chunks_tail_idx
     WHERE linked_chunk_id = ? AND next IS NULL";

const MAX_CHUNK_ID_SQL: &str = "SELECT MAX(id) FROM linked_chunks WHERE linked_chunk_id = ?";

const CHUNK_METADATA_SQL: &str =
    "SELECT id, previous, next, CASE WHEN type = 'G' THEN 0 ELSE event_count END
     FROM linked_chunks WHERE linked_chunk_id = ? ORDER BY id";

const CHUNK_ROW_SQL: &str =
    "SELECT id, previous, next, type FROM linked_chunks WHERE linked_chunk_id = ? AND id = ?";

const EVENTS_BEFORE_POSITION_SQL: &str = "SELECT events.content \
     FROM event_chunks ec, events \
     WHERE events.event_id = ec.event_id AND ec.chunk_id = ? \
       AND ec.linked_chunk_id = ? AND ec.position < ? \
     ORDER BY ec.position ASC";

const CHUNK_HAS_EVENTS_AFTER_POSITION_SQL: &str = "SELECT EXISTS(SELECT 1 FROM event_chunks \
     WHERE linked_chunk_id = ? AND chunk_id = ? AND position > ?)";

/// The string used to identify a chunk of type events, in the `type` field in
/// the database.
const CHUNK_TYPE_EVENT_TYPE_STRING: &str = "E";
/// The string used to identify a chunk of type gap, in the `type` field in the
/// database.
const CHUNK_TYPE_GAP_TYPE_STRING: &str = "G";

/// Type to support (de)encryption of keys and values for the
/// [`SqliteEventCacheStore`].
///
/// See the [`SqliteEventCacheStore::encryption`] field.
struct Encryption {
    cipher: Option<StoreCipher>,
}

impl Encryption {
    fn encode_event(&self, event: &TimelineEvent) -> Result<EncodedEvent> {
        let serialized = serde_json::to_vec(event)?;

        // Extract the relationship info here.
        let raw_event = event.raw();
        let (relates_to, rel_type) = extract_event_relation(raw_event).unzip();

        // An event is a state event if it has a `state_key`, even if it's
        // empty. Empty state keys are encoded too, so they can be told apart
        // from a missing one.
        let state_key = raw_event
            .get_field::<String>("state_key")
            .ok()
            .flatten()
            .map(|state_key| self.encode_key(keys::EVENTS, state_key));

        // The content may be encrypted.
        let content = self.encode_value(serialized)?;

        Ok(EncodedEvent {
            content,
            rel_type,
            state_key,
            relates_to: relates_to
                .map(|relates_to| self.encode_event_id(keys::EVENTS, &relates_to)),
        })
    }

    fn decode_event(&self, raw_encoded_event: &[u8]) -> Result<Event> {
        Ok(serde_json::from_slice(&self.decode_value(raw_encoded_event)?)?)
    }

    /// Encode the event ID as a _key_: it cannot be decoded, but this is
    /// stable.
    fn encode_event_id(&self, table_name: &str, event_id: &EventId) -> Key {
        self.encode_key(table_name, event_id)
    }

    /// Encode the room ID as a _key_: it cannot be decoded, but this is stable.
    fn encode_room_id(&self, table_name: &str, room_id: &RoomId) -> Key {
        self.encode_key(table_name, room_id)
    }

    /// Encode a [`LinkedChunkId`].
    fn encode_linked_chunk(&self, table_name: &str, linked_chunk_id: &LinkedChunkId<'_>) -> Key {
        self.encode_key(table_name, linked_chunk_id.storage_key())
    }

    /// Encode a thread ID (which is an [`EventId`]).
    fn encode_thread_id(&self, thread_id: &EventId) -> Result<Vec<u8>> {
        self.encode_value(String::from(thread_id.as_str()))
    }

    /// Decode a thread ID (which is an [`EventId`]).
    #[cfg(test)]
    fn decode_thread_id(&self, encoded_thread_id: &[u8]) -> Result<OwnedEventId> {
        let as_slice = self.decode_value(encoded_thread_id)?;
        let as_str = str::from_utf8(as_slice.as_ref())?;

        Ok(EventId::parse(as_str)?)
    }

    /// Encode a [`ThreadInfo`]).
    fn encode_thread_info(&self, thread_info: &ThreadInfo) -> Result<Vec<u8>> {
        self.encode_value(serde_json::to_vec(thread_info)?)
    }

    /// Decode a [`ThreadInfo`].
    fn decode_thread_info(&self, encoded_thread_info: &[u8]) -> Result<ThreadInfo> {
        Ok(serde_json::from_slice(&self.decode_value(encoded_thread_info)?)?)
    }
}

impl EncryptableStore for Encryption {
    fn get_cypher(&self) -> Option<&StoreCipher> {
        self.cipher.as_ref()
    }
}

/// Content-free aggregate counters for persisted event-body reads.
#[derive(Default)]
struct PersistedReadCounters {
    chunk_body_opens: AtomicU64,
    bounded_chunk_body_opens: AtomicU64,
    body_rows_decoded: AtomicU64,
    bounded_body_rows_decoded: AtomicU64,
    body_bytes_decoded: AtomicU64,
    body_read_cpu_nanos: AtomicU64,
}

impl PersistedReadCounters {
    fn record_chunk_body_read(&self, rows: u64, bytes: u64, bounded: bool, cpu_nanos: u64) {
        self.chunk_body_opens.fetch_add(1, Ordering::Relaxed);
        if bounded {
            self.bounded_chunk_body_opens.fetch_add(1, Ordering::Relaxed);
        }
        self.body_rows_decoded.fetch_add(rows, Ordering::Relaxed);
        if bounded {
            self.bounded_body_rows_decoded.fetch_add(rows, Ordering::Relaxed);
        }
        self.body_bytes_decoded.fetch_add(bytes, Ordering::Relaxed);
        self.body_read_cpu_nanos.fetch_add(cpu_nanos, Ordering::Relaxed);
    }

    fn snapshot(&self) -> PersistedEventReadDiagnostics {
        PersistedEventReadDiagnostics {
            chunk_body_opens: self.chunk_body_opens.load(Ordering::Relaxed),
            bounded_chunk_body_opens: self.bounded_chunk_body_opens.load(Ordering::Relaxed),
            body_rows_decoded: self.body_rows_decoded.load(Ordering::Relaxed),
            bounded_body_rows_decoded: self.bounded_body_rows_decoded.load(Ordering::Relaxed),
            body_bytes_decoded: self.body_bytes_decoded.load(Ordering::Relaxed),
            body_read_cpu_nanos: self.body_read_cpu_nanos.load(Ordering::Relaxed),
        }
    }
}

/// CPU time of the current thread, in nanoseconds, when the platform exposes
/// it.
fn current_thread_cpu_nanos() -> u64 {
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    {
        #[repr(C)]
        struct Timespec {
            tv_sec: i64,
            tv_nsec: i64,
        }

        unsafe extern "C" {
            fn clock_gettime(clock_id: i32, tp: *mut Timespec) -> i32;
        }

        const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
        let mut timespec = Timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `clock_gettime` writes one `Timespec` to the provided
        // pointer; the pointer is valid for the duration of the call.
        let rc = unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut timespec) };
        if rc != 0 {
            return 0;
        }
        (timespec.tv_sec.max(0) as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(timespec.tv_nsec.max(0) as u64)
    }
    #[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
    {
        0
    }
}

/// A read of the persisted history that has an origin, but hasn't started.
///
/// The origin belongs to the async task, and the read is done on a database
/// thread: this carries the one to the other.
struct PendingRead {
    ledger: Arc<PersistedReadLedger>,
    context: PersistedReadContext,
    operation: PersistedReadOperation,
    scope: Option<PersistedReadScope>,
}

impl PendingRead {
    fn start(self) -> ActiveRead {
        ActiveRead { read: self, started: Instant::now(), work: RefCell::default() }
    }
}

/// A read in progress. It is counted once, when it ends, also if it finds
/// nothing or fails.
struct ActiveRead {
    read: PendingRead,
    started: Instant,
    work: RefCell<PersistedReadWork>,
}

impl ActiveRead {
    /// Count the opening of a chunk, whole or up to a position.
    fn open_chunk(&self, chunk_id: ChunkIdentifier, before_position: Option<u64>) {
        let mut work = self.work.borrow_mut();
        work.body_opens += 1;
        if let Some(scope) = self.read.scope {
            self.read.ledger.observe_chunk(scope, chunk_id.index(), before_position, &mut work);
        }
    }

    /// Count events that are read on their own.
    fn open_event(&self, encoded: &[u8]) {
        self.work.borrow_mut().body_opens += 1;
        self.row(encoded);
    }

    /// Count an event to decode.
    fn row(&self, encoded: &[u8]) {
        let mut work = self.work.borrow_mut();
        work.rows += 1;
        work.bytes += encoded.len() as u64;
    }
}

impl Drop for ActiveRead {
    fn drop(&mut self) {
        let mut work = *self.work.borrow();
        work.elapsed = self.started.elapsed();
        self.read.ledger.record(&PersistedReadRecord {
            context: self.read.context,
            operation: self.read.operation,
            work,
        });
    }
}

struct ChunkLoadContext<'a> {
    encryption: &'a Encryption,
    counters: &'a PersistedReadCounters,
    read: &'a ActiveRead,
}

/// An SQLite-based event cache store.
#[derive(Clone)]
pub struct SqliteEventCacheStore {
    /// Type to encrypt keys and values.
    encryption: Arc<Encryption>,

    /// `Some` when active, `None` when closed.
    connections: Arc<SqliteConnections>,

    /// Retained so we can rebuild the pool on reopen.
    db_path: PathBuf,

    /// Retained so we can rebuild the pool on reopen.
    pool_config: PoolConfig,

    /// Retained so we can re-apply runtime config on reopen.
    runtime_config: RuntimeConfig,

    /// Content-free aggregate counters for persisted event-body reads.
    read_counters: Arc<PersistedReadCounters>,

    /// Who asked for the reads.
    read_ledger: Arc<PersistedReadLedger>,
}

#[cfg(not(tarpaulin_include))]
impl fmt::Debug for SqliteEventCacheStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SqliteEventCacheStore").finish_non_exhaustive()
    }
}

impl SqliteEventCacheStore {
    /// Open the SQLite-based event cache store at the given path using the
    /// given passphrase to encrypt private data.
    pub async fn open(
        path: impl AsRef<Path>,
        passphrase: Option<&str>,
    ) -> Result<Self, OpenStoreError> {
        Self::open_with_config(&SqliteStoreConfig::new(path).passphrase(passphrase)).await
    }

    /// Open the SQLite-based event cache store at the given path using the
    /// given key to encrypt private data.
    pub async fn open_with_key(
        path: impl AsRef<Path>,
        key: Option<&[u8]>,
    ) -> Result<Self, OpenStoreError> {
        Self::open_with_config(&SqliteStoreConfig::new(path).key(key)).await
    }

    /// Open the SQLite-based event cache store with the config open config.
    #[instrument(skip(config), fields(path = ?config.path))]
    pub async fn open_with_config(config: &SqliteStoreConfig) -> Result<Self, OpenStoreError> {
        debug!(?config);

        let _timer = timer!("open_with_config");

        fs::create_dir_all(&config.path).await.map_err(OpenStoreError::CreateDir)?;

        let db_path = config.path.join(DATABASE_NAME);
        let pool_config = config.pool_config();
        let runtime_config = config.runtime_config();

        let pool = config.build_pool_of_connections(DATABASE_NAME)?;

        let this =
            Self::open_with_pool(pool, db_path, pool_config, runtime_config, config.secret.clone())
                .await?;

        // Apply runtime config on the write connection.
        this.write().await?.apply_runtime_config(runtime_config).await?;

        Ok(this)
    }

    /// Open an SQLite-based event cache store using the given SQLite database
    /// pool. The given secret will be used to encrypt private data.
    async fn open_with_pool(
        pool: SqlitePool,
        db_path: PathBuf,
        pool_config: PoolConfig,
        runtime_config: RuntimeConfig,
        secret: Option<Secret>,
    ) -> Result<Self, OpenStoreError> {
        let conn = pool.get().await?;

        let version = conn.db_version().await?;

        run_migrations(&conn, version).await?;

        conn.wal_checkpoint().await;

        let cipher = match secret {
            Some(s) => Some(conn.get_or_create_store_cipher(s).await?),
            None => None,
        };

        let connections = SqliteConnectionsInner {
            pool,
            // Use `conn` as our selected write connection.
            write_connection: Arc::new(Mutex::new(conn)),
        };

        Ok(Self {
            encryption: Arc::new(Encryption { cipher }),
            connections: Arc::new(SqliteConnections::new(connections).await),
            db_path,
            pool_config,
            runtime_config,
            read_counters: Arc::new(PersistedReadCounters::default()),
            read_ledger: Arc::new(PersistedReadLedger::default()),
        })
    }

    /// Prepare a read for the origin of the current task.
    fn pending_read(&self, operation: PersistedReadOperation) -> PendingRead {
        PendingRead {
            ledger: self.read_ledger.clone(),
            context: PersistedReadContext::current(),
            operation,
            scope: None,
        }
    }

    /// Like [`Self::pending_read`], for the chunks of a linked chunk.
    fn pending_chunk_read(
        &self,
        operation: PersistedReadOperation,
        linked_chunk_id: &LinkedChunkId<'_>,
    ) -> PendingRead {
        PendingRead {
            scope: Some(self.read_ledger.scope(linked_chunk_id)),
            ..self.pending_read(operation)
        }
    }

    /// Acquire a connection for executing read operations.
    #[instrument(skip_all)]
    async fn read(&self) -> Result<SqliteAsyncConn> {
        let pool = {
            let guard = self.connections.lock().await;
            let conns = guard.as_ref().ok_or(Error::StoreClosed)?;
            conns.pool.clone()
        };

        let connection = pool.get().await?;

        // Per https://www.sqlite.org/foreignkeys.html#fk_enable, foreign key
        // support must be enabled on a per-connection basis. Execute it every
        // time we try to get a connection, since we can't guarantee a previous
        // connection did enable it before.
        connection.execute_batch("PRAGMA foreign_keys = ON;").await?;

        Ok(connection)
    }

    /// Acquire a connection for executing write operations.
    #[instrument(skip_all)]
    async fn write(&self) -> Result<OwnedMutexGuard<SqliteAsyncConn>> {
        let write_connection = {
            let guard = self.connections.lock().await;
            let conns = guard.as_ref().ok_or(Error::StoreClosed)?;
            conns.write_connection.clone()
        };

        let connection = write_connection.lock_owned().await;

        // Specify a busy timeout so that operations are automatically retried,
        // in case the database was marked as locked, which can happen
        // under very peculiar circumstances in WAL mode.
        //
        // The timeout value is in milliseconds.
        //
        // See also https://www.sqlite.org/wal.html#sometimes_queries_return_sqlite_busy_in_wal_mode.
        connection.execute_batch("PRAGMA busy_timeout = 2000;").await?;

        // Per https://www.sqlite.org/foreignkeys.html#fk_enable, foreign key
        // support must be enabled on a per-connection basis. Execute it every
        // time we try to get a connection, since we can't guarantee a previous
        // connection did enable it before.
        connection.execute_batch("PRAGMA foreign_keys = ON;").await?;

        Ok(connection)
    }

    fn map_row_to_chunk(
        row: &rusqlite::Row<'_>,
    ) -> Result<(u64, Option<u64>, Option<u64>, String), rusqlite::Error> {
        Ok((
            row.get::<_, u64>(0)?,
            row.get::<_, Option<u64>>(1)?,
            row.get::<_, Option<u64>>(2)?,
            row.get::<_, String>(3)?,
        ))
    }

    pub async fn vacuum(&self) -> Result<()> {
        let write_connection = {
            let guard = self.connections.lock().await;
            let conns = guard.as_ref().ok_or(Error::StoreClosed)?;
            conns.write_connection.clone()
        };
        write_connection.lock().await.vacuum().await
    }

    async fn get_db_size(&self) -> Result<Option<usize>> {
        let pool = {
            let guard = self.connections.lock().await;
            let conns = guard.as_ref().ok_or(Error::StoreClosed)?;
            conns.pool.clone()
        };
        Ok(Some(pool.get().await?.get_db_size().await?))
    }

    pub async fn close(&self) -> Result<()> {
        connection::close_connections(&self.connections, "Event cache store").await;
        Ok(())
    }

    pub async fn reopen(&self) -> Result<()> {
        connection::reopen_connections(
            &self.connections,
            self.db_path.clone(),
            self.pool_config,
            self.runtime_config,
        )
        .await?;
        Ok(())
    }

    /// Returns the pool size status, for testing purposes.
    #[cfg(test)]
    async fn pool_max_size(&self) -> Option<usize> {
        let guard = self.connections.lock().await;
        guard.as_ref().map(|conns| conns.pool.status().max_size)
    }
}

struct EncodedEvent {
    content: Vec<u8>,
    rel_type: Option<String>,
    relates_to: Option<Key>,
    /// The (possibly) hashed `state_key` of the event, if any. An empty
    /// `state_key` is still `Some`.
    state_key: Option<Key>,
}

/// Direction of a gap-boundary walk over chunk links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BoundaryDirection {
    /// Walk toward older chunks, following `previous` links.
    Older,
    /// Walk toward newer chunks, following `next` links.
    Newer,
}

impl BoundaryDirection {
    fn order_clause(self) -> &'static str {
        match self {
            BoundaryDirection::Older => "DESC",
            BoundaryDirection::Newer => "ASC",
        }
    }
}

/// Chunk-link metadata shared by one boundary walk.
struct BoundaryWalk<'a> {
    /// Chunk identifier to `(previous, next)` link map.
    links: &'a HashMap<u64, (Option<u64>, Option<u64>)>,
    /// Chunk identifier to “is a gap chunk” map.
    is_gap: &'a HashMap<u64, bool>,
    /// Running count of decoded event bodies.
    decoded: &'a mut usize,
    /// The read this walk is a part of.
    read: &'a ActiveRead,
}

/// Walk the chunk links from `start` in `direction` until an event chunk
/// yields an ID-bearing event.
///
/// Gap chunks and event chunks without any ID-bearing decoded event are
/// skipped, mirroring the canonical `inspect_ordered_chunks` scan. The walk is
/// bounded by the number of chunks; a broken or cyclic link just ends the walk
/// (`Ok(None)`), leaving the authoritative chain validation to the caller, so
/// malformed topology keeps its existing error class.
fn walk_boundary(
    txn: &Transaction<'_>,
    encryption: &Encryption,
    linked_chunk_id: &Key,
    walk: &mut BoundaryWalk<'_>,
    start: u64,
    direction: BoundaryDirection,
) -> Result<Option<(u64, Event)>> {
    let mut cursor = start;
    for _ in 0..walk.links.len() {
        let Some(&(previous, next)) = walk.links.get(&cursor) else {
            return Ok(None);
        };
        let neighbor = match direction {
            BoundaryDirection::Older => previous,
            BoundaryDirection::Newer => next,
        };
        let Some(neighbor) = neighbor else {
            return Ok(None);
        };
        if walk.is_gap.get(&neighbor).copied().unwrap_or(false) {
            cursor = neighbor;
            continue;
        }
        if let Some(event) = txn.load_boundary_event(
            encryption,
            linked_chunk_id,
            ChunkIdentifier::new(neighbor),
            direction,
            walk.decoded,
            walk.read,
        )? {
            return Ok(Some((neighbor, event)));
        }
        cursor = neighbor;
    }
    Ok(None)
}

fn decode_event_rows(
    encryption: &Encryption,
    rows: impl Iterator<Item = rusqlite::Result<Vec<u8>>>,
    counters: &PersistedReadCounters,
    bounded: bool,
    read: &ActiveRead,
) -> Result<Vec<Event>> {
    let cpu_start = current_thread_cpu_nanos();
    let mut events = Vec::new();
    let mut bytes = 0u64;

    for event_data in rows {
        let event_data = event_data?;
        bytes = bytes.saturating_add(event_data.len() as u64);
        read.row(&event_data);
        events.push(encryption.decode_event(&event_data)?);
    }

    let cpu_nanos = current_thread_cpu_nanos().saturating_sub(cpu_start);
    counters.record_chunk_body_read(events.len() as u64, bytes, bounded, cpu_nanos);
    Ok(events)
}

trait TransactionExtForLinkedChunks {
    fn load_boundary_event(
        &self,
        encryption: &Encryption,
        linked_chunk_id: &Key,
        chunk_id: ChunkIdentifier,
        direction: BoundaryDirection,
        decoded: &mut usize,
        read: &ActiveRead,
    ) -> Result<Option<Event>>;

    fn rebuild_chunk(
        &self,
        load: &ChunkLoadContext<'_>,
        linked_chunk_id: &Key,
        previous: Option<u64>,
        index: u64,
        next: Option<u64>,
        chunk_type: &str,
    ) -> Result<RawChunk<Event, Gap>>;

    fn load_gap_content(
        &self,
        encryption: &Encryption,
        linked_chunk_id: &Key,
        chunk_id: ChunkIdentifier,
    ) -> Result<Gap>;

    fn load_events_content(
        &self,
        encryption: &Encryption,
        linked_chunk_id: &Key,
        chunk_id: ChunkIdentifier,
        counters: &PersistedReadCounters,
        read: &ActiveRead,
    ) -> Result<Vec<Event>>;

    fn load_events_content_before_position(
        &self,
        encryption: &Encryption,
        linked_chunk_id: &Key,
        chunk_id: ChunkIdentifier,
        before_position: u64,
        counters: &PersistedReadCounters,
        read: &ActiveRead,
    ) -> Result<Vec<Event>>;
}

impl TransactionExtForLinkedChunks for Transaction<'_> {
    fn rebuild_chunk(
        &self,
        load: &ChunkLoadContext<'_>,
        linked_chunk_id: &Key,
        previous: Option<u64>,
        id: u64,
        next: Option<u64>,
        chunk_type: &str,
    ) -> Result<RawChunk<Event, Gap>> {
        let encryption = load.encryption;
        let previous = previous.map(ChunkIdentifier::new);
        let next = next.map(ChunkIdentifier::new);
        let id = ChunkIdentifier::new(id);

        match chunk_type {
            CHUNK_TYPE_GAP_TYPE_STRING => {
                // It's a gap!
                let gap = self.load_gap_content(encryption, linked_chunk_id, id)?;
                Ok(RawChunk { content: ChunkContent::Gap(gap), previous, identifier: id, next })
            }

            CHUNK_TYPE_EVENT_TYPE_STRING => {
                // It's events!
                let events = self.load_events_content(
                    encryption,
                    linked_chunk_id,
                    id,
                    load.counters,
                    load.read,
                )?;
                Ok(RawChunk {
                    content: ChunkContent::Items(events),
                    previous,
                    identifier: id,
                    next,
                })
            }

            other => {
                // It's an error!
                Err(Error::InvalidData {
                    details: format!("a linked chunk has an unknown type {other}"),
                })
            }
        }
    }

    fn load_gap_content(
        &self,
        encryption: &Encryption,
        linked_chunk_id: &Key,
        chunk_id: ChunkIdentifier,
    ) -> Result<Gap> {
        // There's at most one row for it in the database, so a call to
        // `query_one` is sufficient.
        let encoded_prev_token: Vec<u8> = self.query_one(
            "SELECT prev_token FROM gap_chunks WHERE chunk_id = ? AND linked_chunk_id = ?",
            (chunk_id.index(), &linked_chunk_id),
            |row| row.get(0),
        )?;
        let prev_token_bytes = encryption.decode_value(&encoded_prev_token)?;
        let prev_token = String::from_utf8(prev_token_bytes.into_owned())?;
        Ok(Gap { token: prev_token })
    }

    /// Load the first ID-bearing event of a chunk, in the requested direction.
    ///
    /// The ordinary case is one row (the outermost item of the chunk) with an
    /// event ID; the fallback scans the whole chunk in the same direction so
    /// a cached-ID/raw-ID mismatch or a corrupted body keeps the result equal
    /// to the canonical in-memory scan. Returns `None` when the chunk is empty
    /// or none of its decoded events carries an event ID.
    fn load_boundary_event(
        &self,
        encryption: &Encryption,
        linked_chunk_id: &Key,
        chunk_id: ChunkIdentifier,
        direction: BoundaryDirection,
        decoded: &mut usize,
        read: &ActiveRead,
    ) -> Result<Option<Event>> {
        let order = direction.order_clause();
        let base_sql = format!(
            "SELECT e.content FROM event_chunks ec \
            JOIN events e ON e.event_id = ec.event_id \
            WHERE ec.linked_chunk_id = ? AND ec.chunk_id = ? \
            ORDER BY ec.position {order}"
        );

        // Fast path: the single outermost item of the chunk (`query_row` +
        // `optional`: the chunk may legitimately be empty).
        let maybe_encoded: Option<Vec<u8>> = self
            .query_row(
                &format!("{base_sql} LIMIT 1"),
                (&linked_chunk_id, chunk_id.index()),
                |row| row.get(0),
            )
            .optional()?;
        if let Some(encoded) = maybe_encoded {
            read.open_event(&encoded);
            let event = encryption.decode_event(&encoded)?;
            *decoded += 1;
            if event.event_id().is_some() {
                return Ok(Some(event));
            }
        }

        // Fallback: scan the chunk in the same direction, matching the
        // canonical `find_map` walk over the chunk's events.
        for encoded in self
            .prepare(&base_sql)?
            .query_map((&linked_chunk_id, chunk_id.index()), |row| row.get::<_, Vec<u8>>(0))?
        {
            let encoded = encoded?;
            read.row(&encoded);
            let event = encryption.decode_event(&encoded)?;
            *decoded += 1;
            if event.event_id().is_some() {
                return Ok(Some(event));
            }
        }

        Ok(None)
    }

    fn load_events_content(
        &self,
        encryption: &Encryption,
        linked_chunk_id: &Key,
        chunk_id: ChunkIdentifier,
        counters: &PersistedReadCounters,
        read: &ActiveRead,
    ) -> Result<Vec<Event>> {
        let mut statement = self.prepare(
            "SELECT events.content \
                FROM event_chunks ec, events \
                WHERE events.event_id = ec.event_id AND ec.chunk_id = ? AND ec.linked_chunk_id = ? \
                ORDER BY ec.position ASC",
        )?;
        let rows = statement
            .query_map((chunk_id.index(), &linked_chunk_id), |row| row.get::<_, Vec<u8>>(0))?;
        read.open_chunk(chunk_id, None);
        decode_event_rows(encryption, rows, counters, false, read)
    }

    fn load_events_content_before_position(
        &self,
        encryption: &Encryption,
        linked_chunk_id: &Key,
        chunk_id: ChunkIdentifier,
        before_position: u64,
        counters: &PersistedReadCounters,
        read: &ActiveRead,
    ) -> Result<Vec<Event>> {
        // Seek the chunk's primary key up to, but excluding, the anchor
        // position so already-processed bodies are not read or decoded.
        let mut statement = self.prepare(EVENTS_BEFORE_POSITION_SQL)?;
        let rows = statement
            .query_map((chunk_id.index(), &linked_chunk_id, before_position), |row| {
                row.get::<_, Vec<u8>>(0)
            })?;
        read.open_chunk(chunk_id, Some(before_position));
        decode_event_rows(encryption, rows, counters, true, read)
    }
}

/// Run migrations for the given version of the database.
async fn run_migrations(conn: &SqliteAsyncConn, version: u8) -> Result<()> {
    // Always enable foreign keys for the current connection.
    conn.execute_batch("PRAGMA foreign_keys = ON;").await?;

    if version < 1 {
        debug!("Creating database");
        // First turn on WAL mode, this can't be done in the transaction, it
        // fails with the error message: "cannot change into wal mode from
        // within a transaction".
        conn.execute_batch("PRAGMA journal_mode = wal;").await?;
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!("../migrations/event_cache_store/001_init.sql"))?;
            txn.set_db_version(1)
        })
        .await?;
    }

    if version < 2 {
        debug!("Upgrading database to version 2");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!("../migrations/event_cache_store/002_lease_locks.sql"))?;
            txn.set_db_version(2)
        })
        .await?;
    }

    if version < 3 {
        debug!("Upgrading database to version 3");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!("../migrations/event_cache_store/003_events.sql"))?;
            txn.set_db_version(3)
        })
        .await?;
    }

    if version < 4 {
        debug!("Upgrading database to version 4");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/004_ignore_policy.sql"
            ))?;
            txn.set_db_version(4)
        })
        .await?;
    }

    if version < 5 {
        debug!("Upgrading database to version 5");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/005_events_index_on_event_id.sql"
            ))?;
            txn.set_db_version(5)
        })
        .await?;
    }

    if version < 6 {
        debug!("Upgrading database to version 6");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!("../migrations/event_cache_store/006_events.sql"))?;
            txn.set_db_version(6)
        })
        .await?;
    }

    if version < 7 {
        debug!("Upgrading database to version 7");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/007_event_chunks.sql"
            ))?;
            txn.set_db_version(7)
        })
        .await?;
    }

    if version < 8 {
        debug!("Upgrading database to version 8");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/008_linked_chunk_id.sql"
            ))?;
            txn.set_db_version(8)
        })
        .await?;
    }

    if version < 9 {
        debug!("Upgrading database to version 9");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/009_related_event_index.sql"
            ))?;
            txn.set_db_version(9)
        })
        .await?;
    }

    if version < 10 {
        debug!("Upgrading database to version 10");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!("../migrations/event_cache_store/010_drop_media.sql"))?;
            txn.set_db_version(10)
        })
        .await?;

        if version >= 1 {
            // Defragment the DB and optimize its size on the filesystem now
            // that we removed the media cache.
            conn.vacuum().await?;
        }
    }

    if version < 11 {
        debug!("Upgrading database to version 11");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/011_empty_event_cache.sql"
            ))?;
            txn.set_db_version(11)
        })
        .await?;
    }

    if version < 12 {
        debug!("Upgrading database to version 12");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/012_store_event_type.sql"
            ))?;
            txn.set_db_version(12)
        })
        .await?;
    }

    if version < 13 {
        debug!("Upgrading database to version 13");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/013_lease_locks_with_generation.sql"
            ))?;
            txn.set_db_version(13)
        })
        .await?;
    }

    if version < 14 {
        debug!("Upgrading database to version 14");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/014_event_chunks_event_id_index.sql"
            ))?;
            txn.set_db_version(14)
        })
        .await?;
    }

    if version < 15 {
        debug!("Upgrading database to version 15");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/015_event_ids_are_encoded.sql"
            ))?;
            txn.set_db_version(15)
        })
        .await?;
    }

    if version < 16 {
        debug!("Upgrading database to version 16");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!("../migrations/event_cache_store/016_threads.sql"))?;
            txn.set_db_version(16)
        })
        .await?;
    }

    if version < 17 {
        debug!("Upgrading database to version 17");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/017_threads_with_thread_infos.sql"
            ))?;
            txn.set_db_version(17)
        })
        .await?;
    }

    if version < 18 {
        debug!("Upgrading database to version 18");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!("../migrations/event_cache_store/018_event_chunks_unique_linked_chunk_id_event_id.sql"))?;
            txn.set_db_version(18)
        })
        .await?;
    }

    if version < 19 {
        debug!("Upgrading database to version 19");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/019_events_timestamp.sql"
            ))?;
            txn.set_db_version(19)
        })
        .await?;
    }

    if version < 20 {
        debug!("Upgrading database to version 20");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/020_events_state_key.sql"
            ))?;
            txn.set_db_version(20)
        })
        .await?;
    }

    if version < 21 {
        debug!("Upgrading database to version 21");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/021_events_room_session_index.sql"
            ))?;
            txn.set_db_version(21)
        })
        .await?;
    }

    if version < 22 {
        debug!("Upgrading database to version 22");
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/022_index_chunk_tail_and_count_events.sql"
            ))?;
            txn.set_db_version(22)
        })
        .await?;
    }

    if version < 23 {
        conn.with_immediate_transaction(|txn| {
            txn.execute_batch(include_str!(
                "../migrations/event_cache_store/023_deferred_search.sql"
            ))?;
            txn.set_db_version(23)
        })
        .await?;
    }

    Ok(())
}

#[async_trait]
impl EventCacheStore for SqliteEventCacheStore {
    type Error = Error;

    #[instrument(skip(self))]
    async fn try_take_leased_lock(
        &self,
        lease_duration_ms: u32,
        key: &str,
        holder: &str,
    ) -> Result<Option<CrossProcessLockGeneration>> {
        let key = key.to_owned();
        let holder = holder.to_owned();

        let now: u64 = MilliSecondsSinceUnixEpoch::now().get().into();
        let expiration = now + lease_duration_ms as u64;

        // Learn about the `excluded` keyword in https://sqlite.org/lang_upsert.html.
        let generation = self
            .write()
            .await?
            .with_immediate_transaction(move |txn| {
                txn.query_one(
                    "INSERT INTO lease_locks (key, holder, expiration) \
                    VALUES (?1, ?2, ?3) \
                    ON CONFLICT (key) \
                    DO \
                        UPDATE SET \
                            holder = excluded.holder, \
                            expiration = excluded.expiration, \
                            generation = \
                                CASE holder \
                                    WHEN excluded.holder THEN generation \
                                    ELSE generation + 1 \
                                END \
                        WHERE \
                            holder = excluded.holder \
                            OR expiration < ?4 \
                    RETURNING generation",
                    (key, holder, expiration, now),
                    |row| row.get(0),
                )
                .optional()
            })
            .await?;

        Ok(generation)
    }

    #[instrument(skip(self, updates))]
    async fn handle_linked_chunk_updates(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        updates: Vec<Update<Event, Gap>>,
    ) -> Result<(), Self::Error> {
        self.persist_deferred_search(linked_chunk_id, updates, Vec::new()).await
    }

    fn supports_deferred_search(&self) -> bool {
        true
    }

    async fn persist_deferred_search(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        updates: Vec<Update<Event, Gap>>,
        deferred: Vec<OwnedEventId>,
    ) -> Result<(), Self::Error> {
        let _timer = timer!("method");

        let hashed_linked_chunk_id =
            self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        let hashed_room_id =
            self.encryption.encode_room_id(keys::EVENTS, linked_chunk_id.room_id());
        let encryption = self.encryption.clone();

        let deferred_room = if deferred.is_empty() {
            None
        } else {
            Some(encryption.encode_value(linked_chunk_id.room_id().as_str().to_owned())?)
        };

        // Use a single transaction throughout this function, so that either all
        // updates work, or none is taken into account.
        let changes = PersistedChunkChanges::from_updates(&updates);
        self.write().await?.with_immediate_transaction::<_, Self::Error, _>(move |txn| {
            if let Some(room) = deferred_room {
                let queued_ms: u64 = MilliSecondsSinceUnixEpoch::now().get().into();
                txn.execute(
                    "INSERT OR IGNORE INTO deferred_search_rooms (room_key, room_id) VALUES (?1, ?2)",
                    (&hashed_room_id, room),
                )?;

                // Redelivery can carry stronger bundled edit evidence for
                // this ID. Give it a new sequence so an in-flight drain
                // cannot acknowledge it, while keeping the original deadline.
                let mut statement = txn.prepare_cached(
                    "INSERT OR REPLACE INTO deferred_search (room_key, event_id, queued_ms)
                     VALUES (?1, ?2, COALESCE(
                        (SELECT queued_ms FROM deferred_search WHERE room_key = ?1 AND event_id = ?2),
                        ?3
                     ))",
                )?;
                for id in deferred {
                    let event_key = encryption.encode_event_id(keys::EVENTS, &id);
                    statement.execute((&hashed_room_id, event_key, queued_ms))?;
                }
            }
            for update in updates {
                match update {
                    Update::NewItemsChunk { previous, new, next } => {
                        let previous = previous.as_ref().map(ChunkIdentifier::index);
                        let new = new.index();
                        let next = next.as_ref().map(ChunkIdentifier::index);

                        trace!("new events chunk (prev={previous:?}, i={new}, next={next:?})");

                        insert_chunk(
                            txn,
                            &hashed_linked_chunk_id,
                            previous,
                            new,
                            next,
                            CHUNK_TYPE_EVENT_TYPE_STRING,
                        )?;
                    }

                    Update::NewGapChunk { previous, new, next, gap } => {
                        let hashed_prev_token = encryption.encode_value(gap.token)?;

                        let previous = previous.as_ref().map(ChunkIdentifier::index);
                        let new = new.index();
                        let next = next.as_ref().map(ChunkIdentifier::index);

                        trace!("new gap chunk (prev={previous:?}, i={new}, next={next:?})");

                        // Insert the chunk as a gap.
                        insert_chunk(
                            txn,
                            &hashed_linked_chunk_id,
                            previous,
                            new,
                            next,
                            CHUNK_TYPE_GAP_TYPE_STRING,
                        )?;

                        // Insert the gap's value.
                        txn.execute(
                            r#"
                            INSERT INTO gap_chunks(chunk_id, linked_chunk_id, prev_token)
                            VALUES (?, ?, ?)
                        "#,
                            (new, &hashed_linked_chunk_id, hashed_prev_token),
                        )?;
                    }

                    Update::RemoveChunk(chunk_identifier) => {
                        let chunk_id = chunk_identifier.index();

                        trace!("removing chunk @ {chunk_id}");

                        // Find chunk to delete.
                        let (previous, next): (Option<usize>, Option<usize>) = txn.query_one(
                            "SELECT previous, next FROM linked_chunks WHERE id = ? AND linked_chunk_id = ?",
                            (chunk_id, &hashed_linked_chunk_id),
                            |row| Ok((row.get(0)?, row.get(1)?))
                        )?;

                        // Replace its previous' next to its own next.
                        if let Some(previous) = previous {
                            txn.execute("UPDATE linked_chunks SET next = ? WHERE id = ? AND linked_chunk_id = ?", (next, previous, &hashed_linked_chunk_id))?;
                        }

                        // Replace its next' previous to its own previous.
                        if let Some(next) = next {
                            txn.execute("UPDATE linked_chunks SET previous = ? WHERE id = ? AND linked_chunk_id = ?", (previous, next, &hashed_linked_chunk_id))?;
                        }

                        // Now delete it, and let cascading delete corresponding
                        // entries in the other data tables.
                        txn.execute("DELETE FROM linked_chunks WHERE id = ? AND linked_chunk_id = ?", (chunk_id, &hashed_linked_chunk_id))?;
                    }

                    Update::PushItems { at, items } => {
                        if items.is_empty() {
                            // Should never happens, but better be safe.
                            continue;
                        }

                        let chunk_id = at.chunk_identifier().index();

                        trace!("pushing {} items @ {chunk_id}", items.len());

                        let mut chunk_statement = txn.prepare(
                            "INSERT INTO event_chunks(chunk_id, linked_chunk_id, event_id, position) VALUES (?, ?, ?, ?)"
                        )?;

                        // Note: we use `OR REPLACE` here, because the event
                        // might have been already inserted in the database.
                        // This is the case when an event is deduplicated and
                        // moved to another position; or because it was inserted
                        // outside the context of a linked chunk (e.g. pinned
                        // event).
                        let mut content_statement = txn.prepare(
                            "INSERT OR REPLACE INTO events(room_id, event_id, event_type, session_id, content, relates_to, rel_type, timestamp, state_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
                        )?;

                        let invalid_event = |event: TimelineEvent| {
                            let Some(event_id) = event.event_id() else {
                                error!("Trying to push an event with no ID");
                                return None;
                            };

                            let Some(event_type) = event.kind.event_type() else {
                                error!(%event_id, "Trying to save an event with no event type");
                                return None;
                            };

                            Some((event_id.to_owned(), event_type, event))
                        };

                        for (i, (event_id, event_type, event)) in items.into_iter().filter_map(invalid_event).enumerate() {
                            let hashed_event_id = encryption.encode_event_id(
                                // For the event ID, we need a stable hash
                                // between the `events` and `event_chunks`
                                // tables. That's why we use `keys::EVENTS` even
                                // if `hashed_event_id` is sometimes only used
                                // in `events_chunks`.
                                keys::EVENTS,
                                &event_id,
                            );

                            // Table `event_chunks`.
                            {
                                let index = at.index() + i;

                                chunk_statement.execute((chunk_id, &hashed_linked_chunk_id, &hashed_event_id, index))?;
                            }

                            // Table `events`.
                            {
                                let hashed_session_id = event.kind.session_id().map(|s| encryption.encode_key(keys::EVENTS, s));
                                let hashed_event_type = encryption.encode_key(keys::EVENTS, event_type);
                                let timestamp = event.timestamp.map(|ts| u64::from(ts.get()));
                                let encoded_event = encryption.encode_event(&event)?;

                                content_statement.execute((
                                    &hashed_room_id,
                                    &hashed_event_id,
                                    hashed_event_type,
                                    hashed_session_id,
                                    encoded_event.content,
                                    encoded_event.relates_to,
                                    encoded_event.rel_type,
                                    timestamp,
                                    encoded_event.state_key,
                                ))?;
                            }
                        }
                    }

                    Update::ReplaceItem { at, item: event } => {
                        let chunk_id = at.chunk_identifier().index();
                        let index = at.index();

                        trace!("replacing item @ {chunk_id}:{index}");

                        // The event ID should be the same, but just in case it changed…
                        let Some(event_id) = event.event_id().map(|event_id| event_id.to_owned()) else {
                            error!("Trying to replace an event with a new one that has no ID");
                            continue;
                        };

                        let Some(event_type) = event.kind.event_type() else {
                            error!(%event_id, "Trying to save an event with no event type");
                            continue;
                        };

                        let hashed_event_id = encryption.encode_event_id(keys::EVENTS, &event_id);

                        // Before updating the event in its chunk, we must
                        // ensure the event exists: either we insert it, or we
                        // update it. Note that it's possible to replace an
                        // event by itself (with different encryption info for
                        // example, or from UTD to decrypted, stuff like that).

                        // Table `events`.
                        {
                            let hashed_session_id = event.kind.session_id().map(|s| encryption.encode_key(keys::EVENTS, s));
                            let hashed_event_type = encryption.encode_key(keys::EVENTS, event_type);
                            let encoded_event = encryption.encode_event(&event)?;

                            let timestamp = event.timestamp.map(|ts| u64::from(ts.get()));
                            txn.execute(
                                "INSERT OR REPLACE INTO events(room_id, event_id, event_type, session_id, content, relates_to, rel_type, timestamp, state_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (
                                    &hashed_room_id,
                                    &hashed_event_id,
                                    hashed_event_type,
                                    hashed_session_id,
                                    encoded_event.content,
                                    encoded_event.relates_to,
                                    encoded_event.rel_type,
                                    timestamp,
                                    encoded_event.state_key,
                                ),
                            )?;
                        }

                        // Table `event_chunks`.
                        {
                            // Replace the event at position `index` in chunk `chunk_id` by updating the event ID.
                            txn.execute(
                                r#"UPDATE event_chunks SET event_id = ? WHERE linked_chunk_id = ? AND chunk_id = ? AND position = ?"#,
                                (&hashed_event_id, &hashed_linked_chunk_id, chunk_id, index)
                            )?;
                        }
                    }

                    Update::RemoveItem { at } => {
                        let chunk_id = at.chunk_identifier().index();
                        let index = at.index();

                        trace!("removing item @ {chunk_id}:{index}");

                        // Remove the entry in the chunk table.
                        txn.execute("DELETE FROM event_chunks WHERE linked_chunk_id = ? AND chunk_id = ? AND position = ?", (&hashed_linked_chunk_id, chunk_id, index))?;

                        // Decrement the index of each item after the one we are
                        // going to remove.
                        //
                        // Imagine we have the following events:
                        //
                        // | event_id | linked_chunk_id | chunk_id | position |
                        // |----------|-----------------|----------|----------|
                        // | $ev0     | !r0             | 42       | 0        |
                        // | $ev1     | !r0             | 42       | 1        |
                        // | $ev2     | !r0             | 42       | 2        |
                        // | $ev3     | !r0             | 42       | 3        |
                        // | $ev4     | !r0             | 42       | 4        |
                        //
                        // `$ev2` has been removed, then we end up in this
                        // state:
                        //
                        // | event_id | linked_chunk_id    | chunk_id | position |
                        // |----------|--------------------|----------|----------|
                        // | $ev0     | !r0                | 42       | 0        |
                        // | $ev1     | !r0                | 42       | 1        |
                        // |          |                    |          |          | <- no more `$ev2`
                        // | $ev3     | !r0                | 42       | 3        |
                        // | $ev4     | !r0                | 42       | 4        |
                        //
                        // We need to shift the `position` of `$ev3` and `$ev4`
                        // to `position - 1`, like so:
                        //
                        // | event_id | linked_chunk_id | chunk_id | position |
                        // |----------|-----------------|----------|----------|
                        // | $ev0     | !r0             | 42       | 0        |
                        // | $ev1     | !r0             | 42       | 1        |
                        // | $ev3     | !r0             | 42       | 2        |
                        // | $ev4     | !r0             | 42       | 3        |
                        //
                        // Usually, it boils down to run the following query:
                        //
                        // ```sql
                        // UPDATE event_chunks
                        // SET position = position - 1
                        // WHERE position > 2 AND …
                        // ```
                        //
                        // Okay. But `UPDATE` runs on rows in no particular
                        // order. It means that it can update `$ev4` before
                        // `$ev3` for example. What happens in this particular
                        // case? The `position` of `$ev4` becomes `3`, however
                        // `$ev3` already has `position = 3`. Because there is a
                        // `UNIQUE` constraint on
                        // `(linked_chunk_id, chunk_id, position)`, it will
                        // result in a constraint violation.
                        //
                        // There is **no way** to control the execution order of
                        // `UPDATE` in SQLite. To persuade yourself, try:
                        //
                        // ```sql
                        // UPDATE event_chunks
                        // SET position = position - 1
                        // FROM (
                        //     SELECT event_id
                        //     FROM event_chunks
                        //     WHERE position > 2 AND …
                        //     ORDER BY position ASC
                        // ) as ordered
                        // WHERE event_chunks.event_id = ordered.event_id
                        // ```
                        //
                        // It will fail the same way.
                        //
                        // Thus, we have 2 solutions:
                        //
                        // 1. Remove the `UNIQUE` constraint,
                        // 2. Be creative.
                        //
                        // The `UNIQUE` constraint is a safe belt. Normally, we
                        // have `event_cache::Deduplicator` that is responsible
                        // to ensure there is no duplicated event. However,
                        // relying on this is “fragile” in the sense it can
                        // contain bugs. Relying on the `UNIQUE` constraint from
                        // SQLite is more robust. It's “braces and belt” as we
                        // say here.
                        //
                        // So. We need to be creative.
                        //
                        // Many solutions exist. Amongst the most popular, we
                        // see _dropping and re-creating the index_, which is
                        // no-go for us, it's too expensive. I (@hywan) have
                        // adopted the following one:
                        //
                        // - Do `position = position - 1` but in the negative
                        //   space, so `position = -(position - 1)`. A position
                        //   cannot be negative; we are sure it is unique!
                        // - Once all candidate rows are updated, do
                        //   `position = -position` to move back to the positive
                        //   space.
                        //
                        // 'told you it's gonna be creative.
                        //
                        // This solution is a hack, **but** it is a small number
                        // of operations, and we can keep the `UNIQUE`
                        // constraint in place.
                        txn.execute(
                            r#"
                                UPDATE event_chunks
                                SET position = -(position - 1)
                                WHERE linked_chunk_id = ? AND chunk_id = ? AND position > ?
                            "#,
                            (&hashed_linked_chunk_id, chunk_id, index)
                        )?;
                        txn.execute(
                            r#"
                                UPDATE event_chunks
                                SET position = -position
                                WHERE position < 0 AND linked_chunk_id = ? AND chunk_id = ?
                            "#,
                            (&hashed_linked_chunk_id, chunk_id)
                        )?;

                        // We don't remove the events from `events` purposely
                        // because they can be used by another `LinkedChunkId`.
                    }

                    Update::DetachLastItems { at } => {
                        let chunk_id = at.chunk_identifier().index();
                        let index = at.index();

                        trace!("truncating items >= {chunk_id}:{index}");

                        // Remove these entries.
                        txn.execute("DELETE FROM event_chunks WHERE linked_chunk_id = ? AND chunk_id = ? AND position >= ?", (&hashed_linked_chunk_id, chunk_id, index))?;

                        // We don't remove the events from `events` purposely
                        // because they can be used by another `LinkedChunkId`.
                    }

                    Update::Clear => {
                        trace!("clearing items");

                        // Remove chunks, and let cascading do its job.
                        txn.execute(
                            "DELETE FROM linked_chunks WHERE linked_chunk_id = ?",
                            (&hashed_linked_chunk_id,),
                        )?;

                        // We don't remove the events from `events` purposely
                        // because they can be used by another `LinkedChunkId`.
                    }

                    Update::StartReattachItems | Update::EndReattachItems => {
                        // Nothing.
                    }
                }
            }

            Ok(())
        })
        .await?;

        self.read_ledger.note_updates(&linked_chunk_id, &changes);

        Ok(())
    }

    async fn deferred_search_rooms(&self) -> Result<Vec<DeferredSearchRoom>, Self::Error> {
        let read = self.pending_read(PersistedReadOperation::Metadata);
        let encryption = self.encryption.clone();
        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let _read = read.start();
                let mut statement = txn.prepare_cached(
                    "SELECT rooms.room_id,
                        (SELECT MIN(queued_ms) FROM deferred_search WHERE room_key = rooms.room_key),
                        (SELECT MAX(sequence) FROM deferred_search WHERE room_key = rooms.room_key)
                     FROM deferred_search_rooms AS rooms",
                )?;
                let mut rows = statement.query([])?;
                let mut rooms = Vec::new();
                while let Some(row) = rows.next()? {
                    let encoded: Vec<u8> = row.get(0)?;
                    let decoded = encryption.decode_value(&encoded)?;
                    rooms.push(DeferredSearchRoom {
                        room_id: RoomId::parse(std::str::from_utf8(&decoded)?)?,
                        first_pending_ms: row.get(1)?,
                        through: row.get(2)?,
                    });
                }
                Ok(rooms)
            })
            .await
    }

    async fn deferred_search_page(
        &self,
        room: &RoomId,
        through: i64,
        limit: usize,
    ) -> Result<Option<DeferredSearchPage>, Self::Error> {
        let read = self.pending_read(PersistedReadOperation::SearchBacklog);
        let room_key = self.encryption.encode_room_id(keys::EVENTS, room);
        let encryption = self.encryption.clone();
        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let read = read.start();
                let mut statement = txn.prepare_cached(
                    "SELECT pending.sequence, events.content
                     FROM deferred_search AS pending
                     LEFT JOIN events
                       ON events.room_id = pending.room_key AND events.event_id = pending.event_id
                     WHERE pending.room_key = ?1 AND pending.sequence <= ?2
                     ORDER BY pending.sequence
                     LIMIT ?3",
                )?;
                let mut rows = statement.query((room_key, through, limit))?;
                let mut page = None;
                while let Some(row) = rows.next()? {
                    let page = page.get_or_insert_with(|| DeferredSearchPage {
                        events: Vec::new(),
                        through: 0,
                    });
                    page.through = row.get(0)?;
                    if let Some(content) = row.get::<_, Option<Vec<u8>>>(1)? {
                        read.open_event(&content);
                        page.events.push(encryption.decode_event(&content)?);
                    }
                }
                Ok(page)
            })
            .await
    }

    async fn acknowledge_deferred_search(
        &self,
        room: &RoomId,
        through: i64,
    ) -> Result<u64, Self::Error> {
        let room_key = self.encryption.encode_room_id(keys::EVENTS, room);
        self.write()
            .await?
            .with_immediate_transaction(move |txn| {
                let acknowledged = txn.execute(
                    "DELETE FROM deferred_search WHERE room_key = ?1 AND sequence <= ?2",
                    (&room_key, through),
                )?;
                txn.execute(
                    "DELETE FROM deferred_search_rooms
                     WHERE room_key = ?1 AND NOT EXISTS (
                         SELECT 1 FROM deferred_search WHERE room_key = ?1
                     )",
                    (room_key,),
                )?;
                Ok(acknowledged as u64)
            })
            .await
    }

    async fn pending_search_ids(
        &self,
        room: &RoomId,
        events: Vec<OwnedEventId>,
    ) -> Result<Vec<OwnedEventId>, Self::Error> {
        let read = self.pending_read(PersistedReadOperation::Metadata);
        let encryption = self.encryption.clone();
        let room_key = encryption.encode_room_id(keys::EVENTS, room);
        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let _read = read.start();
                let mut statement = txn.prepare_cached(
                    "SELECT 1 FROM deferred_search WHERE room_key = ?1 AND event_id = ?2",
                )?;
                let mut waiting = Vec::new();
                for id in events {
                    let event_key = encryption.encode_event_id(keys::EVENTS, &id);
                    if statement.exists((&room_key, event_key))? {
                        waiting.push(id);
                    }
                }
                Ok(waiting)
            })
            .await
    }

    #[instrument(skip(self))]
    async fn load_all_chunks(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<Vec<RawChunk<Event, Gap>>, Self::Error> {
        let read = self.pending_chunk_read(PersistedReadOperation::AllChunks, &linked_chunk_id);
        let _timer = timer!("method");

        let hashed_linked_chunk_id =
            self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        let encryption = self.encryption.clone();
        let counters = self.read_counters.clone();

        let result = self
            .read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let read = read.start();
                let mut items = Vec::new();

                // Use `ORDER BY id` to get a deterministic ordering for testing purposes.
                let load = ChunkLoadContext { encryption: &encryption, counters: &counters, read: &read };
                for data in txn
                    .prepare(
                        "SELECT id, previous, next, type FROM linked_chunks WHERE linked_chunk_id = ? ORDER BY id",
                    )?
                    .query_map((&hashed_linked_chunk_id,), Self::map_row_to_chunk)?
                {
                    let (id, previous, next, chunk_type) = data?;
                    let new = txn.rebuild_chunk(
                        &load,
                        &hashed_linked_chunk_id,
                        previous,
                        id,
                        next,
                        chunk_type.as_str(),
                    )?;
                    items.push(new);
                }

                Ok(items)
            })
            .await?;

        Ok(result)
    }

    #[instrument(skip(self))]
    async fn load_chunk_topology(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<PersistedChunkTopology, Self::Error> {
        let read = self.pending_chunk_read(PersistedReadOperation::Topology, &linked_chunk_id);
        let _timer = timer!("method");

        let hashed_linked_chunk_id =
            self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        let encryption = self.encryption.clone();

        // All reads share one transaction so a concurrent writer cannot mix
        // topology with boundary events.
        self.read().await?.with_transaction(move |txn| -> Result<_> {
            let read = read.start();
            let rows = txn
                .prepare(
                    "SELECT id, previous, next, type FROM linked_chunks WHERE linked_chunk_id = ? ORDER BY id",
                )?
                .query_map((&hashed_linked_chunk_id,), Self::map_row_to_chunk)?
                .collect::<Result<Vec<_>, _>>()?;

            if rows.is_empty() {
                return Ok(PersistedChunkTopology { chunks: Vec::new(), event_bodies_decoded: 0 });
            }

            let has_gap =
                rows.iter().any(|(_, _, _, chunk_type)| chunk_type == CHUNK_TYPE_GAP_TYPE_STRING);

            // Healthy chain: no event chunk decodes anything. The caller still
            // validates and orders the chain from the metadata (link structure
            // is preserved verbatim).
            if !has_gap {
                let chunks = rows
                    .into_iter()
                    .map(|(identifier, previous, next, _)| RawChunk {
                        content: ChunkContent::Items(Vec::new()),
                        previous: previous.map(ChunkIdentifier::new),
                        identifier: ChunkIdentifier::new(identifier),
                        next: next.map(ChunkIdentifier::new),
                    })
                    .collect();
                return Ok(PersistedChunkTopology { chunks, event_bodies_decoded: 0 });
            }

            let links = rows
                .iter()
                .map(|(id, previous, next, _)| {
                    (*id, (previous.as_ref().copied(), next.as_ref().copied()))
                })
                .collect::<HashMap<_, _>>();
            let is_gap = rows
                .iter()
                .map(|(id, _, _, chunk_type)| {
                    (*id, chunk_type == CHUNK_TYPE_GAP_TYPE_STRING)
                })
                .collect::<HashMap<_, _>>();

            // Per-event-chunk boundary events, in ascending stored position:
            // `first` is the newer boundary (used by a gap that precedes the
            // chunk), `last` is the older boundary (used by a gap that follows
            // it). The walk follows links, skipping gap chunks and chunks that
            // yield no ID-bearing event, exactly like `inspect_ordered_chunks`.
            let mut first: HashMap<u64, Event> = HashMap::new();
            let mut last: HashMap<u64, Event> = HashMap::new();
            let mut decoded = 0usize;

            let mut walk = BoundaryWalk {
                links: &links,
                is_gap: &is_gap,
                decoded: &mut decoded,
                read: &read,
            };
            for (identifier, _, _, chunk_type) in &rows {
                if chunk_type != CHUNK_TYPE_GAP_TYPE_STRING {
                    continue;
                }
                if let Some((chunk, event)) = walk_boundary(
                    txn,
                    &encryption,
                    &hashed_linked_chunk_id,
                    &mut walk,
                    *identifier,
                    BoundaryDirection::Older,
                )? {
                    last.entry(chunk).or_insert(event);
                }
                if let Some((chunk, event)) = walk_boundary(
                    txn,
                    &encryption,
                    &hashed_linked_chunk_id,
                    &mut walk,
                    *identifier,
                    BoundaryDirection::Newer,
                )? {
                    first.entry(chunk).or_insert(event);
                }
            }

            let chunks = rows
                .into_iter()
                .map(|(identifier, previous, next, chunk_type)| -> Result<RawChunk<Event, Gap>> {
                    let content = if chunk_type == CHUNK_TYPE_GAP_TYPE_STRING {
                        let gap = txn.load_gap_content(
                            &encryption,
                            &hashed_linked_chunk_id,
                            ChunkIdentifier::new(identifier),
                        )?;
                        ChunkContent::Gap(gap)
                    } else {
                        let mut events = Vec::new();
                        match (first.get(&identifier), last.get(&identifier)) {
                            (Some(a), Some(b)) if a.event_id() == b.event_id() => {
                                events.push(a.clone());
                            }
                            (Some(a), Some(b)) => {
                                events.push(a.clone());
                                events.push(b.clone());
                            }
                            (Some(a), None) => events.push(a.clone()),
                            (None, Some(b)) => events.push(b.clone()),
                            (None, None) => {}
                        }
                        ChunkContent::Items(events)
                    };
                    Ok(RawChunk {
                        content,
                        previous: previous.map(ChunkIdentifier::new),
                        identifier: ChunkIdentifier::new(identifier),
                        next: next.map(ChunkIdentifier::new),
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;

            Ok(PersistedChunkTopology { chunks, event_bodies_decoded: decoded })
        })
        .await
    }

    #[instrument(skip(self))]
    async fn load_all_chunks_metadata(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<Vec<ChunkMetadata>, Self::Error> {
        let read = self.pending_chunk_read(PersistedReadOperation::Metadata, &linked_chunk_id);
        let hashed_id = self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let _read = read.start();
                Ok(txn
                    .prepare(CHUNK_METADATA_SQL)?
                    .query_map((&hashed_id,), |row| {
                        Ok(ChunkMetadata {
                            identifier: ChunkIdentifier::new(row.get(0)?),
                            previous: row.get::<_, Option<u64>>(1)?.map(ChunkIdentifier::new),
                            next: row.get::<_, Option<u64>>(2)?.map(ChunkIdentifier::new),
                            num_items: row.get(3)?,
                        })
                    })?
                    .collect::<std::result::Result<Vec<_>, _>>()?)
            })
            .await
    }

    #[instrument(skip(self))]
    async fn load_last_chunk(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
    ) -> Result<(Option<RawChunk<Event, Gap>>, ChunkIdentifierGenerator), Self::Error> {
        let read = self.pending_chunk_read(PersistedReadOperation::TailChunk, &linked_chunk_id);
        let _timer = timer!("method");

        let hashed_linked_chunk_id =
            self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        let encryption = self.encryption.clone();
        let counters = self.read_counters.clone();

        self
            .read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let read = read.start();
                // The maximum ID seeds the generator and tells us whether there
                // are any chunks. The ID order is unrelated to timeline order.
                let observed_max_identifier: Option<u64> = txn.query_one(
                    MAX_CHUNK_ID_SQL,
                    (&hashed_linked_chunk_id,),
                    |row| row.get(0),
                )?;

                let chunk_identifier_generator = match observed_max_identifier {
                    Some(max_observed_identifier) => {
                        ChunkIdentifierGenerator::new_from_previous_chunk_identifier(
                            ChunkIdentifier::new(max_observed_identifier)
                        )
                    },
                    None => ChunkIdentifierGenerator::new_from_scratch(),
                };

                // Find the last chunk.
                let Some((chunk_identifier, previous_chunk, chunk_type)) = txn
                    .prepare(LAST_CHUNK_SQL)?
                    .query_one(
                        (&hashed_linked_chunk_id,),
                        |row| {
                            Ok((
                                row.get::<_, u64>(0)?,
                                row.get::<_, Option<u64>>(1)?,
                                row.get::<_, String>(2)?,
                            ))
                        }
                    )
                    .optional()?
                else {
                    // Chunk is not found and there are zero chunks for this
                    // room, this is consistent, all good.
                    if observed_max_identifier.is_none() {
                        return Ok((None, chunk_identifier_generator));
                    }
                    // Chunk is not found **but** there are chunks for this
                    // room, this is inconsistent. The linked chunk is
                    // malformed.
                    //
                    // Returning `Ok((None, _))` would be invalid here: we must
                    // return an error.
                    else {
                        return Err(Error::InvalidData {
                            details:
                                "last chunk is not found but chunks exist: the linked chunk contains a cycle"
                                    .to_owned()
                            }
                        )
                    }
                };

                // Build the chunk.
                let load = ChunkLoadContext { encryption: &encryption, counters: &counters, read: &read };
                let last_chunk = txn.rebuild_chunk(
                    &load,
                    &hashed_linked_chunk_id,
                    previous_chunk,
                    chunk_identifier,
                    None,
                    &chunk_type,
                )?;

                Ok((Some(last_chunk), chunk_identifier_generator))
            })
            .await
    }

    #[instrument(skip(self))]
    async fn load_previous_chunk(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        before_chunk_identifier: ChunkIdentifier,
    ) -> Result<Option<RawChunk<Event, Gap>>, Self::Error> {
        let read = self.pending_chunk_read(PersistedReadOperation::PreviousChunk, &linked_chunk_id);
        let _timer = timer!("method");

        let hashed_linked_chunk_id =
            self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        let encryption = self.encryption.clone();
        let counters = self.read_counters.clone();

        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let read = read.start();
                // Find the chunk before the chunk identified by `before_chunk_identifier`.
                let Some((chunk_identifier, previous_chunk, next_chunk, chunk_type)) = txn
                    .prepare(PREVIOUS_CHUNK_SQL)?
                    .query_one(
                        (&hashed_linked_chunk_id, before_chunk_identifier.index()),
                        Self::map_row_to_chunk,
                    )
                    .optional()?
                else {
                    // Chunk is not found.
                    return Ok(None);
                };

                // Build the chunk.
                let load =
                    ChunkLoadContext { encryption: &encryption, counters: &counters, read: &read };
                let last_chunk = txn.rebuild_chunk(
                    &load,
                    &hashed_linked_chunk_id,
                    previous_chunk,
                    chunk_identifier,
                    next_chunk,
                    &chunk_type,
                )?;

                Ok(Some(last_chunk))
            })
            .await
    }

    #[instrument(skip(self))]
    async fn load_chunk_events_before_position(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        chunk_id: ChunkIdentifier,
        before_position: u64,
    ) -> Result<Option<RawChunk<Event, Gap>>, Self::Error> {
        let read = self.pending_chunk_read(PersistedReadOperation::PartialChunk, &linked_chunk_id);
        let _timer = timer!("method");

        let hashed_linked_chunk_id =
            self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        let encryption = self.encryption.clone();
        let counters = self.read_counters.clone();

        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let read = read.start();
                let Some((chunk_identifier, previous_chunk, next_chunk, chunk_type)) = txn
                    .prepare(CHUNK_ROW_SQL)?
                    .query_one((&hashed_linked_chunk_id, chunk_id.index()), Self::map_row_to_chunk)
                    .optional()?
                else {
                    return Ok(None);
                };

                let identifier = ChunkIdentifier::new(chunk_identifier);
                let previous = previous_chunk.map(ChunkIdentifier::new);
                let next = next_chunk.map(ChunkIdentifier::new);
                let content = match chunk_type.as_str() {
                    CHUNK_TYPE_GAP_TYPE_STRING => {
                        let gap =
                            txn.load_gap_content(&encryption, &hashed_linked_chunk_id, identifier)?;
                        ChunkContent::Gap(gap)
                    }
                    CHUNK_TYPE_EVENT_TYPE_STRING => {
                        let events = txn.load_events_content_before_position(
                            &encryption,
                            &hashed_linked_chunk_id,
                            identifier,
                            before_position,
                            &counters,
                            &read,
                        )?;
                        ChunkContent::Items(events)
                    }
                    other => {
                        return Err(Error::InvalidData {
                            details: format!("a linked chunk has an unknown type {other}"),
                        });
                    }
                };

                Ok(Some(RawChunk { content, previous, identifier, next }))
            })
            .await
    }

    async fn proves_gap_free_tail(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        chunk_id: ChunkIdentifier,
        position: u64,
    ) -> Result<bool, Self::Error> {
        let read = self.pending_chunk_read(PersistedReadOperation::Metadata, &linked_chunk_id);
        let linked_chunk_id =
            self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let _read = read.start();
                Ok(txn.query_row(
                    "SELECT COALESCE((SELECT id FROM linked_chunks INDEXED BY linked_chunks_tail_idx
                         WHERE linked_chunk_id = ?1 AND next IS NULL) = ?2, 0)
                     AND NOT EXISTS (SELECT 1 FROM gap_chunks WHERE linked_chunk_id = ?1)
                     AND NOT EXISTS (SELECT 1 FROM event_chunks
                         WHERE linked_chunk_id = ?1 AND chunk_id = ?2 AND position > ?3)",
                    (&linked_chunk_id, chunk_id.index(), position),
                    |row| row.get(0),
                )?)
            })
            .await
    }

    fn persisted_event_read_diagnostics(&self) -> PersistedEventReadDiagnostics {
        self.read_counters.snapshot()
    }

    fn persisted_read_attribution(&self) -> PersistedReadAttribution {
        self.read_ledger.snapshot()
    }

    #[instrument(skip(self))]
    async fn chunk_has_events_after_position(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        chunk_id: ChunkIdentifier,
        after_position: u64,
    ) -> Result<bool, Self::Error> {
        let read = self.pending_chunk_read(PersistedReadOperation::Metadata, &linked_chunk_id);
        let hashed_linked_chunk_id =
            self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let _read = read.start();
                Ok(txn.query_row(
                    CHUNK_HAS_EVENTS_AFTER_POSITION_SQL,
                    (&hashed_linked_chunk_id, chunk_id.index(), after_position),
                    |row| row.get(0),
                )?)
            })
            .await
    }

    async fn load_thread_info(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
        insert_default_if_missing: bool,
    ) -> Result<Option<ThreadInfo>, Self::Error> {
        let read = self.pending_read(PersistedReadOperation::Metadata);
        let linked_chunk_id = LinkedChunkId::Thread(room_id, thread_id);
        let hashed_linked_chunk_id =
            self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        let encryption = self.encryption.clone();

        // First off, try by selecting the thread info. It's the most common
        // case.
        //
        // We do that with 2 transactions.
        let maybe_thread_info = self
            .read()
            .await?
            .with_transaction(move |txn| {
                let _read = read.start();
                let maybe_encoded_thread_info = txn
                    .query_one(
                        "SELECT info FROM threads WHERE linked_chunk_id = ?",
                        (hashed_linked_chunk_id,),
                        |row| row.get::<_, Vec<u8>>(0),
                    )
                    .optional()?;

                maybe_encoded_thread_info
                    .map(|encoded_thread_info| {
                        encryption.decode_thread_info(encoded_thread_info.as_slice())
                    })
                    .transpose()
            })
            .await?;

        if let Some(thread_info) = maybe_thread_info {
            return Ok(Some(thread_info));
        } else if !insert_default_if_missing {
            // The thread info doesn't exist, but we don't want to create one.
            return Ok(None);
        }

        // The thread info doesn't exist, and we want to create it!

        let thread_info = ThreadInfo::default();
        let hashed_linked_chunk_id =
            self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        let hashed_room_id = self.encryption.encode_room_id(keys::EVENTS, room_id);
        let hashed_thread_id = self.encryption.encode_thread_id(thread_id)?;
        let encoded_thread_id = self.encryption.encode_thread_info(&thread_info)?;

        self.write()
            .await?
            .with_immediate_transaction(move |txn| {
                txn.execute(
                    "INSERT INTO threads VALUES (?, ?, ?, ?)",
                    (hashed_linked_chunk_id, hashed_room_id, hashed_thread_id, encoded_thread_id),
                )?;

                Ok::<(), Self::Error>(())
            })
            .await?;

        Ok(Some(thread_info))
    }

    async fn update_thread_info(
        &self,
        room_id: &RoomId,
        thread_id: &EventId,
        thread_info: &ThreadInfo,
    ) -> Result<(), Self::Error> {
        let hashed_linked_chunk_id = self
            .encryption
            .encode_linked_chunk(keys::LINKED_CHUNKS, &LinkedChunkId::Thread(room_id, thread_id));
        let encoded_thread_info = self.encryption.encode_thread_info(thread_info)?;

        self.write()
            .await?
            .with_immediate_transaction(move |txn| {
                txn.execute(
                    "UPDATE threads SET info = ? WHERE linked_chunk_id = ?",
                    (encoded_thread_info, hashed_linked_chunk_id),
                )?;

                Ok(())
            })
            .await
    }

    #[instrument(skip(self))]
    async fn clear_all_events(&self, room_id: Option<&RoomId>) -> Result<(), Self::Error> {
        let _timer = timer!("method");

        self.read_ledger.note_room_write(room_id);

        match room_id {
            // Clear all events.
            None => {
                self.write()
                    .await?
                    .with_immediate_transaction(move |txn| {
                        // Remove all the chunks, and let cascading do its job.
                        txn.execute("DELETE FROM linked_chunks", ())?;

                        // Also clear all the events' contents, and let
                        // cascading do its job.
                        txn.execute("DELETE FROM events", ())?;
                        txn.execute("DELETE FROM deferred_search_rooms", ())?;

                        Ok(())
                    })
                    .await
            }

            // Clear events for specific room.
            Some(room_id) => {
                let encryption = self.encryption.clone();
                let room_id = room_id.to_owned();

                self.write()
                    .await?
                    .with_immediate_transaction(move |txn| {
                        // Delete linked chunks for the room and pinned-events caches.
                        {
                            let mut delete =
                                txn.prepare("DELETE FROM linked_chunks WHERE linked_chunk_id = ?")?;

                            for linked_chunk_id in
                                [LinkedChunkId::Room(&room_id), LinkedChunkId::PinnedEvents(&room_id)]
                            {
                                let linked_chunk_id = encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);

                                // Remove all the chunks about the current
                                // `LinkedChunkId`, and let cascading do its
                                // job.
                                delete.execute((&linked_chunk_id,))?;
                            }
                        }

                        let encoded_room_id = encryption.encode_room_id(keys::EVENTS, &room_id);

                        // Delete linked chunks for the thread caches.
                        {
                            txn.execute(
                                "DELETE FROM linked_chunks WHERE linked_chunk_id IN (SELECT linked_chunk_id FROM threads WHERE room_id = ?)",
                                (&encoded_room_id,),
                            )?;
                        }

                        // Also clear all the events' contents.
                        txn.execute(
                            "DELETE FROM events WHERE room_id = ?",
                            (&encoded_room_id,),
                        )?;
                        txn.execute("DELETE FROM deferred_search_rooms WHERE room_key = ?1", (&encoded_room_id,))?;

                        Ok(())
                    })
                    .await
            }
        }
    }

    #[instrument(skip(self, event_ids))]
    async fn filter_duplicated_events(
        &self,
        linked_chunk_id: LinkedChunkId<'_>,
        event_ids: Vec<OwnedEventId>,
    ) -> Result<Vec<(OwnedEventId, Position)>, Self::Error> {
        let read = self.pending_chunk_read(PersistedReadOperation::Metadata, &linked_chunk_id);
        let _timer = timer!("method");

        // If there's no events for which we want to check duplicates, we can
        // return early. It's not only an optimization to do so: it's required,
        // otherwise the `host_parameters` call below will panic.
        if event_ids.is_empty() {
            return Ok(Vec::new());
        }

        // Select all events that exist in the store, i.e. the duplicates.
        let hashed_linked_chunk_id =
            self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        let event_ids_and_hashed_event_ids = event_ids
            .into_iter()
            .map(|event_id| {
                let hashed_event_id = self.encryption.encode_event_id(
                    // For the event ID, we need a stable hash between the
                    // `events` and `event_chunks` tables. That's why we use
                    // `keys::EVENTS` even if `hashed_event_id` is only used in
                    // `events_chunks`.
                    keys::EVENTS,
                    &event_id,
                );

                (event_id, hashed_event_id)
            })
            .collect::<Vec<_>>();

        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let _read = read.start();
                txn.chunk_large_query_over(
                    event_ids_and_hashed_event_ids,
                    None,
                    move |txn, event_ids_and_hashed_event_ids| {
                        let query =
                            duplicate_events_sql(event_ids_and_hashed_event_ids.host_parameters());

                        let parameters = params_from_iter(
                            // parameter for `linked_chunk_id = ?`
                            once(
                                hashed_linked_chunk_id
                                    .to_sql()
                                    // SAFETY: it cannot fail since `Key::to_sql` never fails
                                    .unwrap(),
                            )
                            // parameters for `event_id IN (…)`
                            .chain(
                                event_ids_and_hashed_event_ids.iter().map(
                                    |(_event_id, hashed_event_id)| {
                                        hashed_event_id
                                            .to_sql()
                                            // SAFETY: it cannot fail since
                                            // `Vec::<u8>::to_sql` never fails
                                            .unwrap()
                                    },
                                ),
                            ),
                        );

                        let mut duplicated_events = Vec::new();

                        for duplicated_event in
                            txn.prepare(&query)?.query_map(parameters, |row| {
                                Ok((
                                    row.get::<_, Vec<u8>>(0)?,
                                    row.get::<_, u64>(1)?,
                                    row.get::<_, usize>(2)?,
                                ))
                            })?
                        {
                            let (duplicated_hashed_event_id, chunk_identifier, index) =
                                duplicated_event?;

                            // The event ID is encoded in the database. We can't
                            // decode it. However, we can find the original
                            // event ID with the `event_ids` parameter of this
                            // method by comparing the encoded event ID!
                            let Some(duplicated_event_id) = event_ids_and_hashed_event_ids
                                .iter()
                                .find_map(|(event_id, hashed_event_id)| {
                                    (hashed_event_id.deref() == duplicated_hashed_event_id)
                                        .then_some(event_id.clone())
                                })
                            else {
                                error!(
                                    "Unreachable: found a duplicated event that was not requested"
                                );
                                continue;
                            };

                            duplicated_events.push((
                                duplicated_event_id,
                                Position::new(ChunkIdentifier::new(chunk_identifier), index),
                            ));
                        }

                        Ok(duplicated_events)
                    },
                )
            })
            .await
    }

    #[instrument(skip(self, event_id))]
    async fn find_event(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
    ) -> Result<Option<Event>, Self::Error> {
        let read = self.pending_read(PersistedReadOperation::Event);
        let _timer = timer!("method");

        let encryption = self.encryption.clone();

        let hashed_room_id = self.encryption.encode_room_id(keys::EVENTS, room_id);
        let hashed_event_id = self.encryption.encode_event_id(keys::EVENTS, event_id);

        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let read = read.start();
                let Some(event) = txn
                    .prepare("SELECT content FROM events WHERE event_id = ? AND room_id = ?")?
                    .query_one((hashed_event_id, hashed_room_id), |row| row.get::<_, Vec<u8>>(0))
                    .optional()?
                else {
                    // Event is not found.
                    return Ok(None);
                };

                read.open_event(&event);
                Ok(Some(encryption.decode_event(&event)?))
            })
            .await
    }

    #[instrument(skip(self, event_id, filters))]
    async fn find_event_relations(
        &self,
        room_id: &RoomId,
        event_id: &EventId,
        filters: Option<&[RelationType]>,
    ) -> Result<Vec<(Event, Option<Position>)>, Self::Error> {
        let read = self.pending_read(PersistedReadOperation::Relations);
        let _timer = timer!("method");

        let hashed_room_id = self.encryption.encode_room_id(keys::EVENTS, room_id);
        let hashed_linked_chunk_id =
            self.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &LinkedChunkId::Room(room_id));
        let hashed_event_id = self.encryption.encode_event_id(keys::EVENTS, event_id);

        let filters = filters.map(ToOwned::to_owned);
        let encryption = self.encryption.clone();

        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let read = read.start();
                find_event_relations_transaction(
                    &encryption,
                    hashed_room_id,
                    hashed_linked_chunk_id,
                    hashed_event_id,
                    filters,
                    txn,
                    &read,
                )
            })
            .await
    }

    #[instrument(skip(self))]
    async fn find_events_before_timestamp(
        &self,
        room_id: &RoomId,
        cutoff_ms: u64,
    ) -> Result<Vec<Event>, Self::Error> {
        let read = self.pending_read(PersistedReadOperation::RoomEvents);
        let _timer = timer!("method");

        let encryption = self.encryption.clone();
        let hashed_room_id = self.encryption.encode_room_id(keys::EVENTS, room_id);

        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let read = read.start();
                let mut results = Vec::new();
                let mut statement = txn.prepare(
                    "SELECT content \
                    FROM events \
                    WHERE room_id = ? AND timestamp < ? \
                    ORDER BY timestamp ASC",
                )?;
                let rows = statement
                    .query_map((&hashed_room_id, cutoff_ms), |row| row.get::<_, Vec<u8>>(0))?;

                for row in rows {
                    let encoded = row?;
                    read.open_event(&encoded);
                    results.push(encryption.decode_event(&encoded)?);
                }

                Ok(results)
            })
            .await
    }

    #[instrument(skip(self))]
    async fn get_room_events(
        &self,
        room_id: &RoomId,
        event_type: Option<&str>,
        session_id: Option<&str>,
    ) -> Result<Vec<Event>, Self::Error> {
        let read = self.pending_read(PersistedReadOperation::RoomEvents);
        let _timer = timer!("method");

        let encryption = self.encryption.clone();

        // Redactions are read all at once whenever a room's cache is created.
        // One row that can't be decoded must not hide the other redactions, nor
        // make the cache, and thus every sync for the room, fail. Other events
        // keep reporting the error.
        let skip_undecodable = event_type == Some("m.room.redaction");

        let hashed_room_id = self.encryption.encode_room_id(keys::EVENTS, room_id);
        let hashed_event_type = event_type.map(|e| self.encryption.encode_key(keys::EVENTS, e));
        let hashed_session_id = session_id.map(|s| self.encryption.encode_key(keys::EVENTS, s));

        self.read()
            .await?
            .with_transaction(move |txn| -> Result<_> {
                let read = read.start();
                // I'm not sure why clippy claims that the clones aren't
                // required. The compiler tells us that the lifetimes aren't
                // long enough if we remove them. Doesn't matter much so let's
                // silence things.
                #[allow(clippy::redundant_clone)]
                let (query, keys) = match (hashed_event_type, hashed_session_id) {
                    (None, None) => {
                        ("SELECT content FROM events WHERE room_id = ?", params![hashed_room_id])
                    }
                    (None, Some(session_id)) => (
                        "SELECT content FROM events WHERE room_id = ?1 AND session_id = ?2",
                        params![hashed_room_id, session_id.to_owned()],
                    ),
                    (Some(event_type), None) => (
                        "SELECT content FROM events WHERE room_id = ? AND event_type = ?",
                        params![hashed_room_id, event_type.to_owned()]
                    ),
                    (Some(event_type), Some(session_id)) => (
                        "SELECT content FROM events WHERE room_id = ?1 AND event_type = ?2 AND session_id = ?3",
                        params![hashed_room_id, event_type.to_owned(), session_id.to_owned()],
                    ),
                };

                let mut statement = txn.prepare(query)?;

                let mut events = Vec::new();

                for encoded_event in statement.query_map(keys, |row| row.get::<_, Vec<u8>>(0))? {
                    let encoded_event = encoded_event?;
                    read.open_event(&encoded_event);
                    match encryption.decode_event(&encoded_event) {
                        Ok(event) => events.push(event),
                        Err(err) if skip_undecodable => {
                            error!("skipping a stored redaction that can't be decoded: {err}");
                        }
                        Err(err) => return Err(err),
                    }
                }

                Ok(events)
            })
            .await
    }

    #[instrument(skip(self, event))]
    async fn save_event(&self, room_id: &RoomId, event: Event) -> Result<(), Self::Error> {
        let _timer = timer!("method");

        let Some(event_id) = event.event_id() else {
            error!("Trying to save an event with no ID");
            return Ok(());
        };

        let Some(event_type) = event.kind.event_type() else {
            error!(%event_id, "Trying to save an event with no event type");
            return Ok(());
        };

        let hashed_event_type = self.encryption.encode_key(keys::EVENTS, event_type);
        let hashed_session_id =
            event.kind.session_id().map(|s| self.encryption.encode_key(keys::EVENTS, s));

        let hashed_room_id = self.encryption.encode_room_id(keys::EVENTS, room_id);
        let hashed_event_id = self.encryption.encode_event_id(keys::EVENTS, event_id);
        let encoded_event = self.encryption.encode_event(&event)?;

        self.write()
            .await?
            .with_immediate_transaction(move |txn| -> Result<_> {
                let timestamp = event.timestamp.map(|ts| u64::from(ts.get()));
                txn.execute(
                    "INSERT OR REPLACE INTO events(room_id, event_id, event_type, session_id, content, relates_to, rel_type, timestamp, state_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        &hashed_room_id,
                        hashed_event_id,
                        hashed_event_type,
                        hashed_session_id,
                        encoded_event.content,
                        encoded_event.relates_to,
                        encoded_event.rel_type,
                        timestamp,
                        encoded_event.state_key,
                    )
                )?;

                Ok(())
            })
            .await?;

        self.read_ledger.note_room_write(Some(room_id));

        Ok(())
    }

    async fn close(&self) -> Result<(), Self::Error> {
        SqliteEventCacheStore::close(self).await
    }

    async fn reopen(&self) -> Result<(), Self::Error> {
        SqliteEventCacheStore::reopen(self).await
    }

    async fn optimize(&self) -> Result<(), Self::Error> {
        Ok(self.vacuum().await?)
    }

    async fn get_size(&self) -> Result<Option<usize>, Self::Error> {
        self.get_db_size().await
    }
}

fn find_event_relations_transaction(
    encryption: &Encryption,
    hashed_room_id: Key,
    hashed_linked_chunk_id: Key,
    hashed_event_id: Key,
    filters: Option<Vec<RelationType>>,
    txn: &Transaction<'_>,
    read: &ActiveRead,
) -> Result<Vec<(Event, Option<Position>)>> {
    let get_rows = |row: &rusqlite::Row<'_>| {
        Ok((
            row.get::<_, Vec<u8>>(0)?,
            row.get::<_, Option<u64>>(1)?,
            row.get::<_, Option<usize>>(2)?,
        ))
    };

    // Collect related events.
    let collect_results = |transaction| {
        let mut related = Vec::new();

        for result in transaction {
            let (event, chunk_id, index): (Vec<u8>, Option<u64>, _) = result?;
            read.open_event(&event);
            let event = encryption.decode_event(&event)?;

            // Only build the position if both the chunk_id and position were
            // present; in theory, they should either be present at the same
            // time, or not at all.
            let pos = chunk_id
                .zip(index)
                .map(|(chunk_id, index)| Position::new(ChunkIdentifier::new(chunk_id), index));

            related.push((event, pos));
        }

        Ok(related)
    };

    if let Some(filters) = filters
        && filters.is_empty().not()
    {
        let query = format!(
            "SELECT events.content, event_chunks.chunk_id, event_chunks.position \
            FROM events \
            LEFT JOIN event_chunks ON events.event_id = event_chunks.event_id AND event_chunks.linked_chunk_id = ? \
            WHERE events.relates_to = ? AND events.room_id = ? AND events.rel_type IN ({})",
            host_parameters(filters.len())
        );

        // First the filters need to be stringified; because `.to_sql()` will
        // borrow from them, they also need to be stringified onto the stack, so
        // as to get a stable address (to avoid returning a temporary reference
        // in the map closure below).
        let filter_strings: Vec<_> = filters.iter().map(|f| f.to_string()).collect();
        let filters_params: Vec<_> = filter_strings
            .iter()
            .map(|f| f.to_sql().expect("converting a string to SQL should work"))
            .collect();

        let parameters = params_from_iter(
            [
                hashed_linked_chunk_id.to_sql().expect(
                    "We should be able to convert a hashed linked chunk ID to a SQLite value",
                ),
                hashed_event_id
                    .to_sql()
                    .expect("We should be able to convert an event ID to a SQLite value"),
                hashed_room_id
                    .to_sql()
                    .expect("We should be able to convert a room ID to a SQLite value"),
            ]
            .into_iter()
            .chain(filters_params),
        );

        let mut transaction = txn.prepare(&query)?;
        let transaction = transaction.query_map(parameters, get_rows)?;

        collect_results(transaction)
    } else {
        let query = "SELECT events.content, event_chunks.chunk_id, event_chunks.position \
            FROM events \
            LEFT JOIN event_chunks ON events.event_id = event_chunks.event_id AND event_chunks.linked_chunk_id = ? \
            WHERE events.relates_to = ? AND events.room_id = ?";
        let parameters = (hashed_linked_chunk_id, hashed_event_id, hashed_room_id);

        let mut transaction = txn.prepare(query)?;
        let transaction = transaction.query_map(parameters, get_rows)?;

        collect_results(transaction)
    }
}

fn insert_chunk(
    txn: &Transaction<'_>,
    linked_chunk_id: &Key,
    previous: Option<u64>,
    new: u64,
    next: Option<u64>,
    type_str: &str,
) -> rusqlite::Result<()> {
    // First, insert the new chunk.
    txn.execute(
        r#"
            INSERT INTO linked_chunks(id, linked_chunk_id, previous, next, type)
            VALUES (?, ?, ?, ?, ?)
        "#,
        (new, linked_chunk_id, previous, next, type_str),
    )?;

    // If this chunk has a previous one, update its `next` field.
    if let Some(previous) = previous {
        let updated = txn.execute(
            r#"
                UPDATE linked_chunks
                SET next = ?
                WHERE id = ? AND linked_chunk_id = ?
            "#,
            (new, previous, linked_chunk_id),
        )?;
        if updated < 1 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        if updated > 1 {
            return Err(rusqlite::Error::QueryReturnedMoreThanOneRow);
        }
    }

    // If this chunk has a next one, update its `previous` field.
    if let Some(next) = next {
        let updated = txn.execute(
            r#"
                UPDATE linked_chunks
                SET previous = ?
                WHERE id = ? AND linked_chunk_id = ?
            "#,
            (new, next, linked_chunk_id),
        )?;
        if updated < 1 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        if updated > 1 {
            return Err(rusqlite::Error::QueryReturnedMoreThanOneRow);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{
        path::PathBuf,
        sync::{
            Arc, LazyLock,
            atomic::{AtomicU32, Ordering::SeqCst},
        },
    };

    use assert_matches::assert_matches;
    use matrix_sdk_base::{
        event_cache::{
            Event, Gap,
            store::{
                EventCacheStore, EventCacheStoreError, IntoEventCacheStore,
                integration_tests::EventCacheStoreIntegrationTests,
                read_attribution::{
                    PersistedReadAttribution, PersistedReadOperation, PersistedReadOrigin,
                    PersistedReadWork, with_read_origin,
                },
            },
        },
        event_cache_store_integration_tests, event_cache_store_integration_tests_time,
        linked_chunk::{
            ChunkContent, ChunkIdentifier, ChunkIdentifier as CId, LinkedChunkId, Position,
            RawChunk, Update,
        },
    };
    use matrix_sdk_test::{TestRoom, User, async_test, event_factory::EventFactory};
    use ruma::{EventId, OwnedEventId, RoomId, event_id, room_id, user_id};
    use tempfile::{TempDir, tempdir};

    use super::{SqliteEventCacheStore, keys};
    use crate::{
        SqliteStoreConfig,
        utils::{EncryptableStore, SqliteAsyncConnExt},
    };

    static TMP_DIR: LazyLock<TempDir> = LazyLock::new(|| tempdir().unwrap());
    static NUM: AtomicU32 = AtomicU32::new(0);

    fn new_event_cache_store_workspace() -> PathBuf {
        let name = NUM.fetch_add(1, SeqCst).to_string();
        TMP_DIR.path().join(name)
    }

    async fn get_event_cache_store() -> Result<SqliteEventCacheStore, EventCacheStoreError> {
        let tmpdir_path = new_event_cache_store_workspace();

        tracing::info!("using event cache store @ {}", tmpdir_path.to_str().unwrap());

        Ok(SqliteEventCacheStore::open(tmpdir_path.to_str().unwrap(), None).await.unwrap())
    }

    // Use the production statements and schema keys. Counting SQLite VM steps
    // catches a scan even when the database fits entirely in the page cache.
    #[test]
    fn search_cursor_reads_use_index_lookups() {
        use rusqlite::{Connection, StatementStatus};

        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "PRAGMA foreign_keys = ON;
            CREATE TABLE linked_chunks (
                linked_chunk_id BLOB, id INTEGER, previous INTEGER, next INTEGER, type TEXT,
                PRIMARY KEY (linked_chunk_id, id)
            ) WITHOUT ROWID;
            CREATE TABLE event_chunks (
                linked_chunk_id BLOB, chunk_id INTEGER, position INTEGER, event_id BLOB NOT NULL,
                PRIMARY KEY (linked_chunk_id, chunk_id, position),
                UNIQUE (linked_chunk_id, event_id),
                FOREIGN KEY (linked_chunk_id, chunk_id)
                    REFERENCES linked_chunks(linked_chunk_id, id) ON DELETE CASCADE
            ) WITHOUT ROWID;
            CREATE INDEX event_chunks_event_id_idx ON event_chunks(event_id);
            CREATE TABLE events (
                event_id BLOB, content BLOB NOT NULL,
                PRIMARY KEY (event_id)
            ) WITHOUT ROWID;
            WITH RECURSIVE seq(i) AS (
                VALUES(0) UNION ALL SELECT i + 1 FROM seq WHERE i < 9999
            )
            INSERT INTO linked_chunks
            SELECT 'room', i, NULLIF(i - 1, -1), NULLIF(i + 1, 10000), 'E' FROM seq;
            WITH positions(p) AS (VALUES(0),(1),(2),(3),(4),(5),(6),(7),(8),(9))
            INSERT INTO event_chunks
            SELECT linked_chunk_id, id, p, 'event' || id || ':' || p
            FROM linked_chunks CROSS JOIN positions;
            WITH positions(p) AS (VALUES(0),(1),(2),(3),(4),(5),(6),(7),(8),(9))
            INSERT INTO events
            SELECT 'event' || id || ':' || p, 'event' || id || ':' || p
            FROM linked_chunks CROSS JOIN positions;
            INSERT INTO linked_chunks VALUES ('other', 0, NULL, NULL, 'E');",
        )
        .unwrap();

        db.execute_batch(include_str!(
            "../migrations/event_cache_store/022_index_chunk_tail_and_count_events.sql"
        ))
        .unwrap();

        let mut previous = db.prepare(super::PREVIOUS_CHUNK_SQL).unwrap();
        let chunks = previous
            .query_map(("room", 9500), |row| row.get::<_, u64>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(chunks, [9499]);

        let mut duplicates = db.prepare(&super::duplicate_events_sql("?,?")).unwrap();
        let positions = duplicates
            .query_map(("room", "event9000:2", "event3:7"), |row| row.get::<_, u64>(1))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(positions, [3, 9000]);

        let mut tail = db.prepare(super::LAST_CHUNK_SQL).unwrap();
        let tail_ids = tail
            .query_map(["room"], |row| row.get::<_, u64>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(tail_ids, [9999]);
        let mut max_id = db.prepare(super::MAX_CHUNK_ID_SQL).unwrap();
        assert_eq!(max_id.query_row(["room"], |row| row.get::<_, u64>(0)).unwrap(), 9999);

        let mut chunk_row = db.prepare(super::CHUNK_ROW_SQL).unwrap();
        assert_eq!(chunk_row.query_row(("room", 9000), |row| row.get::<_, u64>(0)).unwrap(), 9000);
        let mut before_position = db.prepare(super::EVENTS_BEFORE_POSITION_SQL).unwrap();
        let older_positions = before_position
            .query_map((9000, "room", 5), |row| row.get::<_, String>(0))
            .unwrap()
            .collect::<rusqlite::Result<Vec<_>>>()
            .unwrap();
        assert_eq!(older_positions.len(), 5);
        assert!(older_positions.iter().all(|content| content.starts_with("event9000:")));

        let mut has_after = db.prepare(super::CHUNK_HAS_EVENTS_AFTER_POSITION_SQL).unwrap();
        assert!(has_after.query_row(("room", 9000, 8), |row| row.get::<_, bool>(0)).unwrap());
        assert!(!has_after.query_row(("room", 9000, 9), |row| row.get::<_, bool>(0)).unwrap());

        let lookup_steps = [
            previous.get_status(StatementStatus::VmStep),
            duplicates.get_status(StatementStatus::VmStep),
            tail.get_status(StatementStatus::VmStep),
            max_id.get_status(StatementStatus::VmStep),
            chunk_row.get_status(StatementStatus::VmStep),
            before_position.get_status(StatementStatus::VmStep),
            has_after.get_status(StatementStatus::VmStep),
        ];
        assert!(lookup_steps.iter().all(|steps| *steps < 200), "{lookup_steps:?}");

        let mut metadata = db.prepare(super::CHUNK_METADATA_SQL).unwrap();
        let read_counts = |stmt: &mut rusqlite::Statement<'_>, room: &str| {
            stmt.query_map([room], |row| row.get::<_, usize>(3))
                .unwrap()
                .collect::<rusqlite::Result<Vec<_>>>()
                .unwrap()
        };
        let counts = read_counts(&mut metadata, "room");
        assert_eq!(counts, vec![10; 10000]);
        let metadata_steps = metadata.get_status(StatementStatus::VmStep);
        assert!(metadata_steps < 200000, "metadata walked event rows: {metadata_steps} steps");

        // Counts from the migration and subsequent writes agree, including an
        // old writer that only names the original columns and a rolled-back
        // write.
        db.execute_batch(
            "BEGIN;
             DELETE FROM event_chunks WHERE linked_chunk_id = 'room' AND chunk_id = 0;
             ROLLBACK;
             UPDATE event_chunks SET linked_chunk_id = 'other'
                WHERE linked_chunk_id = 'room' AND chunk_id = 0 AND position = 0;
             DELETE FROM event_chunks
                WHERE linked_chunk_id = 'room' AND chunk_id = 0 AND position = 1;
             INSERT INTO event_chunks (linked_chunk_id,chunk_id,position,event_id)
                VALUES ('room',0,11,'new-event');
             DELETE FROM linked_chunks WHERE linked_chunk_id = 'room' AND id = 1;",
        )
        .unwrap();
        let counts = read_counts(&mut metadata, "room");
        assert_eq!(counts.len(), 9999);
        assert_eq!(counts[0], 9);
        assert!(counts[1..].iter().all(|count| *count == 10));
        assert_eq!(read_counts(&mut metadata, "other"), [1]);
    }

    event_cache_store_integration_tests!();
    event_cache_store_integration_tests_time!();

    #[async_test]
    async fn test_encryption_encode_decode_thread_id_roundtrip() {
        let store = get_event_cache_store().await.expect("creating cache store failed");
        let thread_id: OwnedEventId = event_id!("$event").to_owned();

        let encoded_thread_id = store.encryption.encode_thread_id(&thread_id).unwrap();
        let decoded_thread_id: OwnedEventId =
            store.encryption.decode_thread_id(&encoded_thread_id).unwrap();

        assert_eq!(thread_id, decoded_thread_id);
    }

    #[async_test]
    async fn test_state_key_column() {
        let store = get_event_cache_store().await.expect("creating cache store failed");

        let room_id = room_id!("!test:localhost");
        let f = EventFactory::new().room(room_id).sender(User::Alice);

        let message_id = event_id!("$message");
        let empty_state_key_ev_id = event_id!("$empty_state_key");
        let state_key_ev_id = event_id!("$state_key");
        let state_key = User::Bob.as_str();

        // A message-like event, without a `state_key`.
        store
            .save_event(room_id, f.text_msg("hello").event_id(message_id).into_event())
            .await
            .unwrap();
        // A state event with an empty `state_key`.
        store
            .save_event(
                room_id,
                f.room_topic("topic").state_key("").event_id(empty_state_key_ev_id).into_event(),
            )
            .await
            .unwrap();
        // A state event with a non-empty `state_key` (in this case, Bob's user
        // id).
        store
            .save_event(room_id, f.member(User::Bob).event_id(state_key_ev_id).into_event())
            .await
            .unwrap();

        let stored_state_key = async |event_id: &EventId| -> Option<Vec<u8>> {
            let hashed_event_id = store.encryption.encode_event_id(keys::EVENTS, event_id);
            store
                .read()
                .await
                .unwrap()
                .with_transaction(move |txn| {
                    txn.query_one(
                        "SELECT state_key FROM events WHERE event_id = ?",
                        (hashed_event_id,),
                        |row| row.get::<_, Option<Vec<u8>>>(0),
                    )
                })
                .await
                .unwrap()
        };
        let encoded_state_key =
            |state_key: &str| store.encryption.encode_key(keys::EVENTS, state_key).to_vec();

        assert_eq!(stored_state_key(message_id).await, None);
        assert_eq!(stored_state_key(empty_state_key_ev_id).await, Some(encoded_state_key("")));
        assert_eq!(stored_state_key(state_key_ev_id).await, Some(encoded_state_key(state_key)));
    }

    #[async_test]
    async fn test_pool_size() {
        let tmpdir_path = new_event_cache_store_workspace();
        let store_open_config = SqliteStoreConfig::new(tmpdir_path).pool_max_size(42);

        let store = SqliteEventCacheStore::open_with_config(&store_open_config).await.unwrap();

        assert_eq!(store.pool_max_size().await, Some(42));
    }

    #[async_test]
    async fn test_linked_chunk_remove_chunk() {
        let store = get_event_cache_store().await.expect("creating cache store failed");

        // Run corresponding integration test
        store.clone().into_event_cache_store().test_linked_chunk_remove_chunk().await;

        // Check that cascading worked. Yes, SQLite, I doubt you.
        let gaps = store
            .read()
            .await
            .unwrap()
            .with_transaction(|txn| -> rusqlite::Result<_> {
                let mut gaps = Vec::new();
                for data in txn
                    .prepare("SELECT chunk_id FROM gap_chunks ORDER BY chunk_id")?
                    .query_map((), |row| row.get::<_, u64>(0))?
                {
                    gaps.push(data?);
                }
                Ok(gaps)
            })
            .await
            .unwrap();

        // Check that the gaps match those set up in the corresponding
        // integration test above
        assert_eq!(gaps, vec![42, 44]);
    }

    #[async_test]
    async fn test_linked_chunk_remove_item() {
        let store = get_event_cache_store().await.expect("creating cache store failed");

        // Run corresponding integration test
        store.clone().into_event_cache_store().test_linked_chunk_remove_item().await;

        let hashed_linked_chunk_id = store.encryption.encode_linked_chunk(
            keys::LINKED_CHUNKS,
            &LinkedChunkId::Room(TestRoom::Default.into()),
        );

        // Make sure the position have been updated for the remaining events.
        let num_rows: u64 = store
            .read()
            .await
            .unwrap()
            .with_transaction(move |txn| {
                txn.query_one(
                    "SELECT COUNT(*) FROM event_chunks WHERE chunk_id = 42 AND linked_chunk_id = ? AND position IN (2, 3, 4)",
                    (hashed_linked_chunk_id,),
                    |row| row.get(0),
                )
            })
            .await
            .unwrap();
        assert_eq!(num_rows, 3);
    }

    #[async_test]
    async fn test_linked_chunk_clear() {
        let store = get_event_cache_store().await.expect("creating cache store failed");

        // Run corresponding integration test
        store.clone().into_event_cache_store().test_linked_chunk_clear().await;

        // Check that cascading worked. Yes, SQLite, I doubt you.
        store
            .read()
            .await
            .unwrap()
            .with_transaction(|txn| -> rusqlite::Result<_> {
                let num_gaps = txn
                    .prepare("SELECT COUNT(chunk_id) FROM gap_chunks ORDER BY chunk_id")?
                    .query_one((), |row| row.get::<_, u64>(0))?;
                assert_eq!(num_gaps, 0);

                let num_events = txn
                    .prepare("SELECT COUNT(event_id) FROM event_chunks ORDER BY chunk_id")?
                    .query_one((), |row| row.get::<_, u64>(0))?;
                assert_eq!(num_events, 0);

                Ok(())
            })
            .await
            .unwrap();
    }

    #[async_test]
    async fn test_linked_chunk_update_is_a_transaction() {
        let store = get_event_cache_store().await.expect("creating cache store failed");

        let linked_chunk_id = LinkedChunkId::Room(TestRoom::Default.into());

        // Trigger a violation of the unique constraint on the (room id, chunk
        // id) couple.
        let err = store
            .handle_linked_chunk_updates(
                linked_chunk_id,
                vec![
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(42),
                        next: None,
                    },
                    Update::NewItemsChunk {
                        previous: None,
                        new: ChunkIdentifier::new(42),
                        next: None,
                    },
                ],
            )
            .await
            .unwrap_err();

        // The operation fails with a constraint violation error.
        assert_matches!(err, crate::error::Error::Sqlite(err) => {
            assert_matches!(err.sqlite_error_code(), Some(rusqlite::ErrorCode::ConstraintViolation));
        });

        // If the updates have been handled transactionally, then no new chunks
        // should have been added; failure of the second update leads to the
        // first one being rolled back.
        let chunks = store.load_all_chunks(linked_chunk_id).await.unwrap();
        assert!(chunks.is_empty());
    }

    /// Collect the event IDs of a sparse chunk's carried events, in stored
    /// order.
    fn chunk_boundary_ids(chunk: &RawChunk<Event, Gap>) -> Vec<&str> {
        match &chunk.content {
            ChunkContent::Items(events) => events
                .iter()
                .filter_map(|event| event.event_id().map(|id| id.as_str()))
                .collect::<Vec<_>>(),
            ChunkContent::Gap(_) => Vec::new(),
        }
    }

    /// Overwrite every event body of a room with garbage.
    async fn corrupt_all_event_contents(store: &SqliteEventCacheStore, room_id: &RoomId) {
        let guard = store.connections.lock().await;
        let conns = guard.as_ref().expect("store must be open");
        let write_connection = &*conns.write_connection.lock().await;
        let hashed_room_id = store.encryption.encode_room_id(keys::EVENTS, room_id);
        let updated = write_connection
            .execute(
                "UPDATE events SET content = x'DEADBEEF' WHERE room_id = ?1",
                (hashed_room_id,),
            )
            .await
            .expect("corrupting event contents must succeed");
        assert!(updated > 0, "at least one event body must be corrupted");
    }

    /// Overwrite one event body with garbage.
    async fn corrupt_event_content(store: &SqliteEventCacheStore, event_id: &EventId) {
        let guard = store.connections.lock().await;
        let conns = guard.as_ref().expect("store must be open");
        let write_connection = &*conns.write_connection.lock().await;
        let hashed_event_id = store.encryption.encode_event_id(keys::EVENTS, event_id);
        let updated = write_connection
            .execute(
                "UPDATE events SET content = x'DEADBEEF' WHERE event_id = ?1",
                (hashed_event_id,),
            )
            .await
            .expect("corrupting an event body must succeed");
        assert_eq!(updated, 1, "exactly one event body must be corrupted");
    }

    /// A healthy chain performs zero event-body reads: the topology snapshot
    /// succeeds even when every stored event body is corrupted, while the
    /// full-chunk loader fails on the same data.
    /// Two chunks: `$a` and `$b`, then `$c`.
    async fn store_two_chunks(store: &SqliteEventCacheStore, room_id: &RoomId) {
        let f = EventFactory::new().room(room_id).sender(user_id!("@alice:example.invalid"));
        let text = |body: &str, id: &EventId| f.text_msg(body).event_id(id).into_event();
        store
            .handle_linked_chunk_updates(
                LinkedChunkId::Room(room_id),
                vec![
                    Update::NewItemsChunk { previous: None, new: CId::new(0), next: None },
                    Update::PushItems {
                        at: Position::new(CId::new(0), 0),
                        items: vec![text("a", event_id!("$a")), text("b", event_id!("$b"))],
                    },
                    Update::NewItemsChunk {
                        previous: Some(CId::new(0)),
                        new: CId::new(1),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(CId::new(1), 0),
                        items: vec![text("c", event_id!("$c"))],
                    },
                ],
            )
            .await
            .unwrap();
    }

    #[async_test]
    async fn test_interleaved_reads_are_counted_once_for_their_origin() {
        let store = get_event_cache_store().await.expect("creating cache store failed");
        let room_id = room_id!("!r0:example.invalid");
        store_two_chunks(&store, room_id).await;
        assert_eq!(store.persisted_read_attribution(), PersistedReadAttribution::default());

        // All the tasks are in their scope before the first one reads, and they
        // meet again between two reads.
        let barrier = Arc::new(tokio::sync::Barrier::new(3));
        let tasks = [
            (PersistedReadOrigin::Crawler, 1),
            (PersistedReadOrigin::Hydration, 2),
            (PersistedReadOrigin::Unknown, 3),
        ]
        .map(|(origin, previous_reads)| {
            let (store, barrier) = (store.clone(), barrier.clone());
            tokio::spawn(with_read_origin(origin, async move {
                let room = LinkedChunkId::Room(room_id);
                barrier.wait().await;
                store.load_last_chunk(room).await.unwrap();
                barrier.wait().await;
                for _ in 0..previous_reads {
                    store.load_previous_chunk(room, CId::new(1)).await.unwrap();
                }
            }))
        });
        for task in tasks {
            task.await.unwrap();
        }

        let reads = store.persisted_read_attribution();
        for (origin, previous_reads) in [
            (PersistedReadOrigin::Crawler, 1),
            (PersistedReadOrigin::Hydration, 2),
            (PersistedReadOrigin::Unknown, 3),
        ] {
            assert_eq!(reads.calls(origin, PersistedReadOperation::TailChunk), 1);
            assert_eq!(reads.calls(origin, PersistedReadOperation::PreviousChunk), previous_reads);
            assert_eq!(reads.work(origin).body_opens, 1 + previous_reads);
            assert_eq!(reads.work(origin).rows, 1 + 2 * previous_reads);
        }

        // The sum over the origins is what the store counted on its own.
        let sum = |value: fn(PersistedReadWork) -> u64| -> u64 {
            PersistedReadOrigin::ALL.iter().map(|origin| value(reads.work(*origin))).sum()
        };
        let store_reads = store.persisted_event_read_diagnostics();
        assert_eq!(sum(|work| work.body_opens), store_reads.chunk_body_opens);
        assert_eq!(sum(|work| work.rows), store_reads.body_rows_decoded);
        assert_eq!(sum(|work| work.bytes), store_reads.body_bytes_decoded);
        // Nine reads of two chunks that nobody wrote: seven were repeated.
        assert_eq!(sum(|work| work.repeated_chunks), 7);
        assert_eq!(sum(|work| work.changed_chunks), 0);
    }

    #[async_test]
    async fn test_reads_that_find_nothing_or_fail_are_counted() {
        let store = get_event_cache_store().await.expect("creating cache store failed");
        let room_id = room_id!("!r0:example.invalid");
        let room = LinkedChunkId::Room(room_id);
        let origin = PersistedReadOrigin::RoomProjection;

        with_read_origin(origin, async {
            assert!(store.load_last_chunk(room).await.unwrap().0.is_none());
            assert!(store.find_event(room_id, event_id!("$a")).await.unwrap().is_none());
            store_two_chunks(&store, room_id).await;
            corrupt_all_event_contents(&store, room_id).await;
            assert!(store.load_last_chunk(room).await.is_err());
            store.load_all_chunks_metadata(room).await.unwrap();
        })
        .await;

        let reads = store.persisted_read_attribution();
        assert_eq!(reads.calls(origin, PersistedReadOperation::TailChunk), 2);
        assert_eq!(reads.calls(origin, PersistedReadOperation::Event), 1);
        assert_eq!(reads.calls(origin, PersistedReadOperation::Metadata), 1);
        assert_eq!(reads.total_calls(origin), 4);
        assert_eq!(reads.total_calls(PersistedReadOrigin::Unknown), 0);
    }

    #[async_test]
    async fn test_repeated_reads_know_the_account_and_the_writes() {
        let store = get_event_cache_store().await.expect("creating cache store failed");
        let other_account = get_event_cache_store().await.expect("creating cache store failed");
        let room_id = room_id!("!r0:example.invalid");
        let room = LinkedChunkId::Room(room_id);
        store_two_chunks(&store, room_id).await;
        store_two_chunks(&other_account, room_id).await;
        let repeated = |store: &SqliteEventCacheStore| {
            let work = store.persisted_read_attribution().work(PersistedReadOrigin::Unknown);
            (work.repeated_chunks, work.changed_chunks)
        };

        store.load_last_chunk(room).await.unwrap();
        other_account.load_last_chunk(room).await.unwrap();
        assert_eq!(repeated(&store), (0, 0));
        assert_eq!(repeated(&other_account), (0, 0), "the same room of another account");

        store.load_last_chunk(room).await.unwrap();
        assert_eq!(repeated(&store), (1, 0));

        // The tail grows: reading it again is useful.
        let f = EventFactory::new().room(room_id).sender(user_id!("@alice:example.invalid"));
        store
            .handle_linked_chunk_updates(
                room,
                vec![Update::PushItems {
                    at: Position::new(CId::new(1), 1),
                    items: vec![f.text_msg("d").event_id(event_id!("$d")).into_event()],
                }],
            )
            .await
            .unwrap();
        store.load_last_chunk(room).await.unwrap();
        assert_eq!(repeated(&store), (1, 1));
        assert_eq!(repeated(&other_account), (0, 0));
    }

    #[async_test]
    async fn test_load_chunk_topology_healthy_chain_never_decodes_bodies() {
        let store = get_event_cache_store().await.expect("creating cache store failed");
        let room_id = room_id!("!r0:example.invalid");
        let linked_chunk_id = LinkedChunkId::Room(room_id);
        let f = EventFactory::new().room(room_id).sender(user_id!("@alice:example.invalid"));

        store
            .handle_linked_chunk_updates(
                linked_chunk_id,
                vec![
                    Update::NewItemsChunk { previous: None, new: CId::new(0), next: None },
                    Update::PushItems {
                        at: Position::new(CId::new(0), 0),
                        items: vec![
                            f.text_msg("a").event_id(event_id!("$a")).into_event(),
                            f.text_msg("b").event_id(event_id!("$b")).into_event(),
                        ],
                    },
                    Update::NewItemsChunk {
                        previous: Some(CId::new(0)),
                        new: CId::new(1),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(CId::new(1), 0),
                        items: vec![f.text_msg("c").event_id(event_id!("$c")).into_event()],
                    },
                ],
            )
            .await
            .unwrap();

        corrupt_all_event_contents(&store, room_id).await;

        let topology = store.load_chunk_topology(linked_chunk_id).await.unwrap();
        assert_eq!(topology.event_bodies_decoded, 0);
        assert_eq!(topology.chunks.len(), 2);
        for chunk in &topology.chunks {
            let events = match &chunk.content {
                ChunkContent::Items(events) => events,
                ChunkContent::Gap(_) => panic!("a healthy chain has no gap chunk"),
            };
            assert!(events.is_empty(), "healthy event chunks carry no boundary events");
        }

        // The corruption is real: the full-chunk loader fails on the same data.
        assert!(store.load_all_chunks(linked_chunk_id).await.is_err());

        // The erased production wrapper must forward to the optimized path.
        let erased = store.into_event_cache_store();
        let topology = erased.load_chunk_topology(linked_chunk_id).await.unwrap();
        assert_eq!(topology.event_bodies_decoded, 0);
        assert_eq!(topology.chunks.len(), 2);
    }

    /// A gapped chain decodes only the boundary events; corrupted non-boundary
    /// bodies never get read.
    #[async_test]
    async fn test_load_chunk_topology_gapped_chain_decodes_only_boundary_events() {
        let store = get_event_cache_store().await.expect("creating cache store failed");
        let room_id = room_id!("!r1:example.invalid");
        let linked_chunk_id = LinkedChunkId::Room(room_id);
        let f = EventFactory::new().room(room_id).sender(user_id!("@alice:example.invalid"));

        // C0[$a, $b] -> gap -> C2[$c, $d]. Boundaries are $b (older) and $c
        // (newer); $a and $d are never read by the topology path.
        store
            .handle_linked_chunk_updates(
                linked_chunk_id,
                vec![
                    Update::NewItemsChunk { previous: None, new: CId::new(0), next: None },
                    Update::PushItems {
                        at: Position::new(CId::new(0), 0),
                        items: vec![
                            f.text_msg("a").event_id(event_id!("$a")).into_event(),
                            f.text_msg("b").event_id(event_id!("$b")).into_event(),
                        ],
                    },
                    Update::NewGapChunk {
                        previous: Some(CId::new(0)),
                        new: CId::new(1),
                        next: None,
                        gap: Gap { token: "opaque-token".to_owned() },
                    },
                    Update::NewItemsChunk {
                        previous: Some(CId::new(1)),
                        new: CId::new(2),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(CId::new(2), 0),
                        items: vec![
                            f.text_msg("c").event_id(event_id!("$c")).into_event(),
                            f.text_msg("d").event_id(event_id!("$d")).into_event(),
                        ],
                    },
                ],
            )
            .await
            .unwrap();

        let metadata = store.load_all_chunks_metadata(linked_chunk_id).await.unwrap();
        assert_eq!(metadata.iter().map(|chunk| chunk.num_items).collect::<Vec<_>>(), [2, 0, 2]);
        assert_eq!(metadata[0].next, Some(CId::new(1)));
        assert_eq!(metadata[2].previous, Some(CId::new(1)));

        // Corrupt only the non-boundary bodies.
        corrupt_event_content(&store, event_id!("$a")).await;
        corrupt_event_content(&store, event_id!("$d")).await;

        let topology = store.load_chunk_topology(linked_chunk_id).await.unwrap();
        assert_eq!(topology.event_bodies_decoded, 2, "exactly the two boundary bodies");
        assert_eq!(topology.chunks.len(), 3);

        let ids = chunk_boundary_ids;
        assert_eq!(ids(&topology.chunks[0]), vec!["$b"]);
        assert_eq!(ids(&topology.chunks[1]), Vec::<&str>::new());
        match &topology.chunks[1].content {
            ChunkContent::Gap(gap) => assert_eq!(gap.token, "opaque-token"),
            ChunkContent::Items(_) => panic!("chunk 1 is a gap"),
        }
        assert_eq!(ids(&topology.chunks[2]), vec!["$c"]);

        // The corrupted bodies are real: the full-chunk loader fails on them.
        assert!(store.load_all_chunks(linked_chunk_id).await.is_err());
    }

    /// One event chunk bordering two gaps must carry its first and last
    /// ID-bearing events in ascending stored position, decoding only the
    /// boundary bodies.
    #[async_test]
    async fn test_load_chunk_topology_shared_boundary_chunk_keeps_first_and_last() {
        let store = get_event_cache_store().await.expect("creating cache store failed");
        let room_id = room_id!("!r2:example.invalid");
        let linked_chunk_id = LinkedChunkId::Room(room_id);
        let f = EventFactory::new().room(room_id).sender(user_id!("@alice:example.invalid"));

        // C0[$a0, $a1] -> gap1 -> C2[$b0, $b1, $b2] -> gap3 -> C4[$c0, $c1]
        store
            .handle_linked_chunk_updates(
                linked_chunk_id,
                vec![
                    Update::NewItemsChunk { previous: None, new: CId::new(0), next: None },
                    Update::PushItems {
                        at: Position::new(CId::new(0), 0),
                        items: vec![
                            f.text_msg("a0").event_id(event_id!("$a0")).into_event(),
                            f.text_msg("a1").event_id(event_id!("$a1")).into_event(),
                        ],
                    },
                    Update::NewGapChunk {
                        previous: Some(CId::new(0)),
                        new: CId::new(1),
                        next: None,
                        gap: Gap { token: "tok1".to_owned() },
                    },
                    Update::NewItemsChunk {
                        previous: Some(CId::new(1)),
                        new: CId::new(2),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(CId::new(2), 0),
                        items: vec![
                            f.text_msg("b0").event_id(event_id!("$b0")).into_event(),
                            f.text_msg("b1").event_id(event_id!("$b1")).into_event(),
                            f.text_msg("b2").event_id(event_id!("$b2")).into_event(),
                        ],
                    },
                    Update::NewGapChunk {
                        previous: Some(CId::new(2)),
                        new: CId::new(3),
                        next: None,
                        gap: Gap { token: "tok3".to_owned() },
                    },
                    Update::NewItemsChunk {
                        previous: Some(CId::new(3)),
                        new: CId::new(4),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(CId::new(4), 0),
                        items: vec![
                            f.text_msg("c0").event_id(event_id!("$c0")).into_event(),
                            f.text_msg("c1").event_id(event_id!("$c1")).into_event(),
                        ],
                    },
                ],
            )
            .await
            .unwrap();

        let topology = store.load_chunk_topology(linked_chunk_id).await.unwrap();
        assert_eq!(topology.event_bodies_decoded, 4, "two boundary bodies per gap");

        let ids = chunk_boundary_ids;
        assert_eq!(ids(&topology.chunks[0]), vec!["$a1"], "older boundary of gap1");
        assert_eq!(
            ids(&topology.chunks[2]),
            vec!["$b0", "$b2"],
            "shared chunk keeps first and last in stored order"
        );
        assert_eq!(ids(&topology.chunks[4]), vec!["$c0"], "newer boundary of gap3");
    }

    /// Synthetic healthy-history benchmark (no timing assertions, for flake
    /// safety; results print for the #1392 evidence record): a room with many
    /// persisted events must be inspectable through `load_chunk_topology` with
    /// zero event-body decodes, while the unchanged `load_all_chunks` baseline
    /// decodes every event.
    #[async_test]
    async fn test_load_chunk_topology_healthy_history_scales_with_chunks_not_events() {
        let store = get_event_cache_store().await.expect("creating cache store failed");
        let room_id = room_id!("!r9:example.invalid");
        let linked_chunk_id = LinkedChunkId::Room(room_id);
        let f = EventFactory::new().room(room_id).sender(user_id!("@alice:example.invalid"));

        const CHUNKS: u64 = 40;
        const EVENTS_PER_CHUNK: usize = 40;
        let mut updates = Vec::with_capacity(CHUNKS as usize * 2 + 1);
        for chunk in 0..CHUNKS {
            updates.push(Update::NewItemsChunk {
                previous: (chunk > 0).then(|| CId::new(chunk - 1)),
                new: CId::new(chunk),
                next: None,
            });
            let events = (0..EVENTS_PER_CHUNK)
                .map(|index| {
                    let event_id = EventId::parse(format!("$bench-{chunk}-{index}"))
                        .expect("a valid event id");
                    f.text_msg(format!("m{chunk}-{index}")).event_id(&event_id).into_event()
                })
                .collect::<Vec<_>>();
            updates
                .push(Update::PushItems { at: Position::new(CId::new(chunk), 0), items: events });
        }
        store.handle_linked_chunk_updates(linked_chunk_id, updates).await.unwrap();

        // Warm the page cache once, then measure both paths over the same data.
        assert_eq!(store.load_all_chunks(linked_chunk_id).await.unwrap().len(), CHUNKS as usize);

        let iterations = 50usize;
        let mut topology_durations = Vec::with_capacity(iterations);
        let mut baseline_durations = Vec::with_capacity(iterations);
        let mut decodes = None;
        for _ in 0..iterations {
            let started = std::time::Instant::now();
            let topology = store.load_chunk_topology(linked_chunk_id).await.unwrap();
            topology_durations.push(started.elapsed());
            assert_eq!(topology.event_bodies_decoded, 0, "healthy inspection decodes nothing");
            decodes = Some(topology.event_bodies_decoded);

            let started = std::time::Instant::now();
            let all = store.load_all_chunks(linked_chunk_id).await.unwrap();
            baseline_durations.push(started.elapsed());
            assert_eq!(
                all.iter()
                    .filter_map(|chunk| match &chunk.content {
                        ChunkContent::Items(items) => Some(items.len()),
                        ChunkContent::Gap(_) => None,
                    })
                    .sum::<usize>(),
                CHUNKS as usize * EVENTS_PER_CHUNK,
            );
        }

        let pct = |mut samples: Vec<std::time::Duration>| {
            samples.sort();
            let p50 = samples[iterations / 2];
            let p95 = samples[(iterations * 95) / 100];
            (p50, p95)
        };
        let (top_p50, top_p95) = pct(topology_durations);
        let (base_p50, base_p95) = pct(baseline_durations);
        eprintln!(
            "#1392 perf: chunks={CHUNKS} events={} iterations={iterations} \
             load_chunk_topology p50={top_p50:?} p95={top_p95:?} decodes={} \
             load_all_chunks p50={base_p50:?} p95={base_p95:?} decodes={}",
            CHUNKS as usize * EVENTS_PER_CHUNK,
            decodes.unwrap(),
            CHUNKS as usize * EVENTS_PER_CHUNK,
        );
    }

    /// A gap at the head of the chain has no older boundary and one at the
    /// tail has no newer boundary; both must resolve to `None` without error,
    /// and a gap whose direct newer neighbor is an empty chunk must resolve
    /// its newer boundary from the chunk beyond it.
    #[async_test]
    async fn test_load_chunk_topology_head_tail_gaps_and_empty_newer_neighbor() {
        let store = get_event_cache_store().await.expect("creating cache store failed");
        let room_id = room_id!("!r4:example.invalid");
        let linked_chunk_id = LinkedChunkId::Room(room_id);
        let f = EventFactory::new().room(room_id).sender(user_id!("@alice:example.invalid"));

        // gap0 at the head -> C1[] (empty) -> C2[$x, $y] -> gap3 at the tail
        store
            .handle_linked_chunk_updates(
                linked_chunk_id,
                vec![
                    Update::NewGapChunk {
                        previous: None,
                        new: CId::new(0),
                        next: None,
                        gap: Gap { token: "head-token".to_owned() },
                    },
                    Update::NewItemsChunk {
                        previous: Some(CId::new(0)),
                        new: CId::new(1),
                        next: None,
                    },
                    Update::NewItemsChunk {
                        previous: Some(CId::new(1)),
                        new: CId::new(2),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(CId::new(2), 0),
                        items: vec![
                            f.text_msg("x").event_id(event_id!("$x")).into_event(),
                            f.text_msg("y").event_id(event_id!("$y")).into_event(),
                        ],
                    },
                    Update::NewGapChunk {
                        previous: Some(CId::new(2)),
                        new: CId::new(3),
                        next: None,
                        gap: Gap { token: "tail-token".to_owned() },
                    },
                ],
            )
            .await
            .unwrap();

        let topology = store.load_chunk_topology(linked_chunk_id).await.unwrap();
        assert_eq!(topology.event_bodies_decoded, 2, "one boundary per flanking gap");

        let ids = chunk_boundary_ids;
        // Head gap: only a newer boundary, resolved past the empty chunk 1.
        assert_eq!(ids(&topology.chunks[0]), Vec::<&str>::new());
        match &topology.chunks[0].content {
            ChunkContent::Gap(gap) => assert_eq!(gap.token, "head-token"),
            ChunkContent::Items(_) => panic!("chunk 0 is a gap"),
        }
        assert_eq!(ids(&topology.chunks[1]), Vec::<&str>::new(), "empty chunk stays empty");
        // Chunk 2 borders both gaps: $x is the head gap's newer boundary and
        // $y the tail gap's older boundary, in stored order.
        assert_eq!(ids(&topology.chunks[2]), vec!["$x", "$y"]);
        // Tail gap: only an older boundary, $y from chunk 2.
        match &topology.chunks[3].content {
            ChunkContent::Gap(gap) => assert_eq!(gap.token, "tail-token"),
            ChunkContent::Items(_) => panic!("chunk 3 is a gap"),
        }
    }

    /// A broken link (a chunk referencing a removed `previous`) must not make
    /// the topology read error: the walk ends as exhausted and the caller's
    /// chain validation keeps raising the malformed-topology error class.
    #[async_test]
    async fn test_load_chunk_topology_broken_link_ends_walk_without_error() {
        let store = get_event_cache_store().await.expect("creating cache store failed");
        let room_id = room_id!("!r5:example.invalid");
        let linked_chunk_id = LinkedChunkId::Room(room_id);
        let f = EventFactory::new().room(room_id).sender(user_id!("@alice:example.invalid"));

        store
            .handle_linked_chunk_updates(
                linked_chunk_id,
                vec![
                    Update::NewItemsChunk { previous: None, new: CId::new(0), next: None },
                    Update::PushItems {
                        at: Position::new(CId::new(0), 0),
                        items: vec![f.text_msg("a").event_id(event_id!("$a")).into_event()],
                    },
                    Update::NewGapChunk {
                        previous: Some(CId::new(0)),
                        new: CId::new(1),
                        next: None,
                        gap: Gap { token: "tok".to_owned() },
                    },
                    Update::NewItemsChunk {
                        previous: Some(CId::new(1)),
                        new: CId::new(2),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(CId::new(2), 0),
                        items: vec![f.text_msg("b").event_id(event_id!("$b")).into_event()],
                    },
                ],
            )
            .await
            .unwrap();

        // Sever the link between chunk 1 and its older neighbor chunk 0.
        let hashed_linked_chunk_id =
            store.encryption.encode_linked_chunk(keys::LINKED_CHUNKS, &linked_chunk_id);
        {
            let guard = store.connections.lock().await;
            let conns = guard.as_ref().expect("store must be open");
            let write_connection = &*conns.write_connection.lock().await;
            write_connection
                .execute(
                    "DELETE FROM linked_chunks WHERE linked_chunk_id = ?1 AND id = 0",
                    (hashed_linked_chunk_id,),
                )
                .await
                .unwrap();
        }

        // The topology read must succeed; the older boundary is unresolvable
        // (the walk terminates at the severed link), the newer boundary still
        // resolves, and the walk never decodes more than the reachable chunk.
        let topology = store.load_chunk_topology(linked_chunk_id).await.unwrap();
        let ids = chunk_boundary_ids;
        assert_eq!(topology.chunks.len(), 2, "the severed chunk row is no longer returned");
        assert_eq!(ids(&topology.chunks[0]), Vec::<&str>::new());
        match &topology.chunks[0].content {
            ChunkContent::Gap(gap) => assert_eq!(gap.token, "tok"),
            ChunkContent::Items(_) => panic!("chunk 0 is a gap"),
        }
        assert_eq!(ids(&topology.chunks[1]), vec!["$b"]);
        assert_eq!(topology.event_bodies_decoded, 1);
    }

    /// A single-event chunk bordering two gaps is deduplicated instead of
    /// appearing twice.
    #[async_test]
    async fn test_load_chunk_topology_single_event_shared_chunk_is_deduplicated() {
        let store = get_event_cache_store().await.expect("creating cache store failed");
        let room_id = room_id!("!r3:example.invalid");
        let linked_chunk_id = LinkedChunkId::Room(room_id);
        let f = EventFactory::new().room(room_id).sender(user_id!("@alice:example.invalid"));

        // C0[$x] -> gap1 -> C2[$y] -> gap3 -> C4[$z]
        store
            .handle_linked_chunk_updates(
                linked_chunk_id,
                vec![
                    Update::NewItemsChunk { previous: None, new: CId::new(0), next: None },
                    Update::PushItems {
                        at: Position::new(CId::new(0), 0),
                        items: vec![f.text_msg("x").event_id(event_id!("$x")).into_event()],
                    },
                    Update::NewGapChunk {
                        previous: Some(CId::new(0)),
                        new: CId::new(1),
                        next: None,
                        gap: Gap { token: "tok1".to_owned() },
                    },
                    Update::NewItemsChunk {
                        previous: Some(CId::new(1)),
                        new: CId::new(2),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(CId::new(2), 0),
                        items: vec![f.text_msg("y").event_id(event_id!("$y")).into_event()],
                    },
                    Update::NewGapChunk {
                        previous: Some(CId::new(2)),
                        new: CId::new(3),
                        next: None,
                        gap: Gap { token: "tok3".to_owned() },
                    },
                    Update::NewItemsChunk {
                        previous: Some(CId::new(3)),
                        new: CId::new(4),
                        next: None,
                    },
                    Update::PushItems {
                        at: Position::new(CId::new(4), 0),
                        items: vec![f.text_msg("z").event_id(event_id!("$z")).into_event()],
                    },
                ],
            )
            .await
            .unwrap();

        let topology = store.load_chunk_topology(linked_chunk_id).await.unwrap();
        assert_eq!(topology.event_bodies_decoded, 4);
        let ids = chunk_boundary_ids;
        assert_eq!(ids(&topology.chunks[0]), vec!["$x"]);
        assert_eq!(ids(&topology.chunks[2]), vec!["$y"], "a single boundary is not duplicated");
        assert_eq!(ids(&topology.chunks[4]), vec!["$z"]);
    }
}

#[cfg(test)]
mod encrypted_tests {
    use std::sync::{
        LazyLock,
        atomic::{AtomicU32, Ordering::SeqCst},
    };

    use matrix_sdk_base::{
        event_cache::store::{EventCacheStore, EventCacheStoreError},
        event_cache_store_integration_tests, event_cache_store_integration_tests_time,
    };
    use matrix_sdk_test::{async_test, event_factory::EventFactory};
    use ruma::{
        event_id,
        events::{relation::RelationType, room::message::RoomMessageEventContentWithoutRelation},
        room_id, user_id,
    };
    use tempfile::{TempDir, tempdir};

    use super::SqliteEventCacheStore;

    static TMP_DIR: LazyLock<TempDir> = LazyLock::new(|| tempdir().unwrap());
    static NUM: AtomicU32 = AtomicU32::new(0);

    async fn get_event_cache_store() -> Result<SqliteEventCacheStore, EventCacheStoreError> {
        let name = NUM.fetch_add(1, SeqCst).to_string();
        let tmpdir_path = TMP_DIR.path().join(name);

        tracing::info!("using event cache store @ {}", tmpdir_path.to_str().unwrap());

        Ok(SqliteEventCacheStore::open(
            tmpdir_path.to_str().unwrap(),
            Some("default_test_password"),
        )
        .await
        .unwrap())
    }

    event_cache_store_integration_tests!();
    event_cache_store_integration_tests_time!();

    #[async_test]
    async fn test_no_sqlite_injection_in_find_event_relations() {
        let room_id = room_id!("!test:localhost");
        let another_room_id = room_id!("!r1:matrix.org");
        let sender = user_id!("@alice:localhost");

        let store = get_event_cache_store()
            .await
            .expect("We should be able to create a new, empty, event cache store");

        let f = EventFactory::new().room(room_id).sender(sender);

        // Create an event for the first room.
        let event_id = event_id!("$DO_NOT_FIND_ME:matrix.org");
        let event = f.text_msg("DO NOT FIND").event_id(event_id).into_event();

        // Create a related event.
        let edit_id = event_id!("$find_me:matrix.org");
        let edit = f
            .text_msg("Find me")
            .event_id(edit_id)
            .edit(event_id, RoomMessageEventContentWithoutRelation::text_plain("jebote"))
            .into_event();

        // Create an event for the second room.
        let f = f.room(another_room_id);

        let another_event_id = event_id!("$DO_NOT_FIND_ME_EITHER:matrix.org");
        let another_event =
            f.text_msg("DO NOT FIND ME EITHER").event_id(another_event_id).into_event();

        // Save the events in the DB.
        store.save_event(room_id, event).await.unwrap();
        store.save_event(room_id, edit).await.unwrap();
        store.save_event(another_room_id, another_event).await.unwrap();

        // Craft a `RelationType` that will inject some SQL to be executed. The
        // `OR 1=1` ensures that all the previous parameters, the room ID and
        // event ID are ignored.
        let filter = Some(vec![RelationType::Replacement, "x\") OR 1=1; --".into()]);

        // Attempt to find events in the first room.
        let results = store
            .find_event_relations(room_id, event_id, filter.as_deref())
            .await
            .expect("We should be able to attempt to find event relations");

        // Ensure that we only got the single related event the first room
        // contains.
        similar_asserts::assert_eq!(
            results.len(),
            1,
            "We should only have loaded events for the first room {results:#?}"
        );

        // The event needs to be the edit event, otherwise something is wrong.
        let (found_event, _) = &results[0];
        assert_eq!(
            found_event.event_id(),
            Some(edit_id),
            "The single event we found should be the edit event"
        );
    }
}

#[cfg(test)]
mod close_reopen_tests {
    use std::sync::{
        LazyLock,
        atomic::{AtomicU32, Ordering::SeqCst},
    };

    use matrix_sdk_base::{event_cache::store::EventCacheStore, linked_chunk::LinkedChunkId};
    use matrix_sdk_test::{TestRoom, async_test};
    use tempfile::{TempDir, tempdir};

    use super::SqliteEventCacheStore;

    static TMP_DIR: LazyLock<TempDir> = LazyLock::new(|| tempdir().unwrap());
    static NUM: AtomicU32 = AtomicU32::new(0);

    async fn new_store() -> SqliteEventCacheStore {
        let name = NUM.fetch_add(1, SeqCst).to_string();
        let tmpdir_path = TMP_DIR.path().join(name);
        SqliteEventCacheStore::open(tmpdir_path, None).await.unwrap()
    }

    #[async_test]
    async fn test_close_completes_without_timeout() {
        let store = new_store().await;

        // Close should complete quickly without hitting the 5s timeout.
        let start = std::time::Instant::now();
        store.close().await.unwrap();
        let elapsed = start.elapsed();

        assert!(
            elapsed < std::time::Duration::from_secs(2),
            "close() took {elapsed:?}, expected < 2s (no timeout)"
        );

        // Connections should be None after close.
        let guard = store.connections.lock().await;
        assert!(guard.is_none(), "connections should be None after close");
    }

    #[async_test]
    async fn test_reopen_restores_connections() {
        let store = new_store().await;

        store.close().await.unwrap();

        {
            let guard = store.connections.lock().await;
            assert!(guard.is_none());
        }

        store.reopen().await.unwrap();

        {
            let guard = store.connections.lock().await;
            assert!(guard.is_some(), "connections should be Some after reopen");
        }
    }

    #[async_test]
    async fn test_close_is_idempotent() {
        let store = new_store().await;

        store.close().await.unwrap();
        // Second close should be a no-op.
        store.close().await.unwrap();

        let guard = store.connections.lock().await;
        assert!(guard.is_none());
    }

    #[async_test]
    async fn test_reopen_is_idempotent() {
        let store = new_store().await;

        // Reopen on an active store should be a no-op.
        store.reopen().await.unwrap();

        let guard = store.connections.lock().await;
        assert!(guard.is_some());
    }

    #[async_test]
    async fn test_read_fails_when_closed() {
        let store = new_store().await;
        store.close().await.unwrap();

        let err = store.load_all_chunks(LinkedChunkId::Room(TestRoom::Default.into())).await;
        assert!(err.is_err(), "read should fail when closed");

        let err_msg = err.unwrap_err().to_string();
        assert!(err_msg.contains("closed"), "error should mention 'closed', got: {err_msg}");
    }

    #[async_test]
    async fn test_write_fails_when_closed() {
        let store = new_store().await;
        store.close().await.unwrap();

        let err = store.try_take_leased_lock(1000, "test_lock", "holder").await;
        assert!(err.is_err(), "write should fail when closed");

        let err_msg = err.unwrap_err().to_string();
        assert!(err_msg.contains("closed"), "error should mention 'closed', got: {err_msg}");
    }

    #[async_test]
    async fn test_data_persists_across_close_reopen() {
        let store = new_store().await;

        // Take a lease lock — this is persisted in the database.
        let result = store.try_take_leased_lock(60_000, "test_lock", "holder").await.unwrap();
        assert!(result.is_some(), "should have acquired the lock");

        // Close and reopen.
        store.close().await.unwrap();
        store.reopen().await.unwrap();

        // The lock should still be held by the original holder after reopen.
        let result = store.try_take_leased_lock(60_000, "test_lock", "other_holder").await.unwrap();
        assert!(result.is_none(), "lock should still be held by the original holder after reopen");
    }

    #[async_test]
    async fn test_multiple_close_reopen_cycles() {
        let store = new_store().await;

        for _ in 0..5 {
            store.close().await.unwrap();
            store.reopen().await.unwrap();

            // After each cycle, the store should be fully operational.
            let result = store.load_all_chunks(LinkedChunkId::Room(TestRoom::Default.into())).await;
            assert!(result.is_ok(), "store should work after close/reopen cycle");
        }
    }

    #[async_test]
    async fn test_pool_is_fully_drained_after_close() {
        let store = new_store().await;

        // Do a few reads to exercise the pool.
        let _ = store.load_all_chunks(LinkedChunkId::Room(TestRoom::Default.into())).await;
        let _ = store.load_all_chunks(LinkedChunkId::Room(TestRoom::Default.into())).await;

        store.close().await.unwrap();

        // After close, the connections field should be None (pool and write
        // connection have been fully torn down).
        let guard = store.connections.lock().await;
        assert!(guard.is_none(), "all connections should be released after close");
    }

    #[async_test]
    async fn test_operations_work_immediately_after_reopen() {
        let store = new_store().await;

        store.close().await.unwrap();
        store.reopen().await.unwrap();

        // Read should work immediately after reopen.
        let result = store.load_all_chunks(LinkedChunkId::Room(TestRoom::Default.into())).await;
        assert!(result.is_ok(), "read should succeed immediately after reopen");

        // Write should work immediately after reopen.
        let result = store.try_take_leased_lock(1000, "test_lock", "holder").await;
        assert!(result.is_ok(), "write should succeed immediately after reopen");
    }

    #[async_test]
    async fn test_close_waits_for_held_read_connection_to_drain() {
        let store = new_store().await;

        // Acquire a read connection and hold it, simulating an in-flight read.
        let held_conn = store.read().await.unwrap();

        // Spawn close in a background task — it will close the pool and then
        // poll-wait for pool.status().size == 0 in the drain loop.
        let store_clone = store.clone();
        let close_handle = tokio::spawn(async move {
            store_clone.close().await.unwrap();
        });

        // Give close() a moment to close the pool and enter the drain loop.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;

        // The close task should still be running because we hold a connection.
        assert!(!close_handle.is_finished(), "close should be waiting for the held connection");

        // Release the held connection — this lets pool.status().size drop to 0.
        drop(held_conn);

        // Now close should complete promptly (well within the 5s timeout).
        let timeout = tokio::time::timeout(std::time::Duration::from_secs(3), close_handle).await;
        assert!(timeout.is_ok(), "close should complete after the held connection is released");
        timeout.unwrap().unwrap();

        // Verify the store is fully closed.
        let guard = store.connections.lock().await;
        assert!(guard.is_none(), "connections should be None after close");
    }
}
