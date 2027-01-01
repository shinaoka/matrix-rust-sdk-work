//! Tests for the partial indexes of the pending work queues, see
//! `migrations/crypto_store/pending_work_indexes.sql`.

use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::Instant,
};

use matrix_sdk_crypto::{
    GossipRequest, SecretInfo,
    olm::{Account, InboundGroupSession},
    store::{CryptoStore, types::Changes},
    types::events::room_key_request::MegolmV1AesSha2Content,
};
use matrix_sdk_test::async_test;
use ruma::{TransactionId, device_id, owned_user_id, room_id, user_id};
use rusqlite::{Connection, StatementStatus, params_from_iter};
use tempfile::{TempDir, tempdir};

use super::{
    DATABASE_NAME, INBOUND_GROUP_SESSIONS_FOR_BACKUP_QUERY, SqliteCryptoStore,
    UNSENT_SECRET_REQUESTS_QUERY,
};

const BACKUP_INDEX: &str = "inbound_group_session_not_backed_up_idx";
const REQUEST_INDEX: &str = "key_requests_unsent_idx";
const BATCH: usize = 100;
const BACKUP_VERSION: &str = "1";

struct Db {
    dir: TempDir,
}

impl Db {
    fn new() -> Self {
        Self { dir: tempdir().unwrap() }
    }

    fn file(&self) -> PathBuf {
        self.dir.path().join(DATABASE_NAME)
    }

    fn dir(&self) -> &Path {
        self.dir.path()
    }

    async fn open(&self) -> SqliteCryptoStore {
        SqliteCryptoStore::open(self.dir(), Some("passphrase")).await.unwrap()
    }

    /// A second connection, which sees what the store committed.
    fn raw(&self) -> Connection {
        Connection::open(self.file()).unwrap()
    }

    /// Create the store as an SDK without the indexes leaves it.
    async fn create_without_indexes(&self) -> SqliteCryptoStore {
        let store = self.open().await;
        drop_indexes(&self.raw());
        store
    }
}

fn drop_indexes(conn: &Connection) {
    conn.execute_batch(&format!(
        "DROP INDEX IF EXISTS {BACKUP_INDEX}; DROP INDEX IF EXISTS {REQUEST_INDEX};"
    ))
    .unwrap();
}

fn pending_indexes(conn: &Connection) -> Vec<String> {
    conn.prepare(
        "SELECT name FROM sqlite_schema WHERE type = 'index' AND name IN (?1, ?2) ORDER BY name",
    )
    .unwrap()
    .query_map((BACKUP_INDEX, REQUEST_INDEX), |row| row.get(0))
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

fn schema_version(conn: &Connection) -> Vec<u8> {
    conn.query_row("SELECT value FROM kv WHERE key = 'version'", (), |row| row.get(0)).unwrap()
}

/// Check that both indexes hold exactly the pending rows of their table.
fn assert_consistent(conn: &Connection) {
    let result: String = conn.query_row("PRAGMA integrity_check", (), |row| row.get(0)).unwrap();
    assert_eq!(result, "ok");
}

/// Add rows which are already backed up, or sent.
fn add_completed_rows(conn: &Connection, count: usize) {
    conn.execute_batch(&format!(
        "BEGIN;
         WITH RECURSIVE i(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM i WHERE x < {count})
         INSERT INTO inbound_group_session (session_id, room_id, backed_up, data)
         SELECT randomblob(32), zeroblob(32), TRUE, zeroblob(700) FROM i;
         WITH RECURSIVE i(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM i WHERE x < {count})
         INSERT INTO key_requests (request_id, sent_out, data, info)
         SELECT randomblob(32), TRUE, zeroblob(300), randomblob(32) FROM i;
         COMMIT;"
    ))
    .unwrap();
}

/// What running a query costs, whatever the size of the rows.
#[derive(Debug, PartialEq)]
struct Work {
    rows: usize,
    full_scan_steps: i32,
    vm_steps: i32,
}

fn work(conn: &Connection, query: &str, params: &[usize]) -> Work {
    let mut statement = conn.prepare(query).unwrap();
    let rows = statement
        .query_map(params_from_iter(params), |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .map(Result::unwrap)
        .count();

    Work {
        rows,
        full_scan_steps: statement.get_status(StatementStatus::FullscanStep),
        vm_steps: statement.get_status(StatementStatus::VmStep),
    }
}

fn backup_work(conn: &Connection) -> Work {
    work(conn, INBOUND_GROUP_SESSIONS_FOR_BACKUP_QUERY, &[BATCH])
}

fn request_work(conn: &Connection) -> Work {
    work(conn, UNSENT_SECRET_REQUESTS_QUERY, &[])
}

async fn new_sessions(count: usize) -> Vec<InboundGroupSession> {
    let account =
        Account::with_device_id(user_id!("@alice:example.org"), device_id!("ALICEDEVICE"));
    let mut sessions = Vec::with_capacity(count);

    for _ in 0..count {
        sessions.push(
            account.create_group_session_pair_with_defaults(room_id!("!test:localhost")).await.1,
        );
    }

    sessions
}

fn ids(sessions: &[InboundGroupSession]) -> BTreeSet<String> {
    sessions.iter().map(|session| session.session_id().to_owned()).collect()
}

async fn sessions_for_backup(store: &SqliteCryptoStore) -> Vec<InboundGroupSession> {
    store.inbound_group_sessions_for_backup(BACKUP_VERSION, BATCH).await.unwrap()
}

async fn mark_as_backed_up(store: &SqliteCryptoStore, sessions: &[InboundGroupSession]) {
    let ids: Vec<_> =
        sessions.iter().map(|session| (session.room_id(), session.session_id())).collect();
    store.mark_inbound_group_sessions_as_backed_up(BACKUP_VERSION, &ids).await.unwrap();
}

fn new_request(sent_out: bool) -> GossipRequest {
    let request_id = TransactionId::new();

    GossipRequest {
        request_recipient: owned_user_id!("@alice:example.org"),
        info: SecretInfo::KeyRequest(
            MegolmV1AesSha2Content {
                room_id: room_id!("!test:localhost").to_owned(),
                // Only one request is kept for each session.
                session_id: request_id.to_string(),
                sender_key: None,
            }
            .into(),
        ),
        request_id,
        sent_out,
    }
}

async fn save_request(store: &SqliteCryptoStore, request: &GossipRequest) {
    store
        .save_changes(Changes { key_requests: vec![request.clone()], ..Default::default() })
        .await
        .unwrap();
}

async fn unsent_requests(store: &SqliteCryptoStore) -> BTreeSet<String> {
    store
        .get_unsent_secret_requests()
        .await
        .unwrap()
        .into_iter()
        .map(|request| request.request_id.to_string())
        .collect()
}

#[async_test]
async fn test_new_store_has_the_indexes_at_an_unchanged_version() {
    let db = Db::new();
    let _store = db.open().await;
    let conn = db.raw();

    assert_eq!(pending_indexes(&conn), [BACKUP_INDEX, REQUEST_INDEX]);
    assert_eq!(schema_version(&conn), [super::DATABASE_VERSION]);
}

#[async_test]
async fn test_existing_store_gets_the_indexes_and_keeps_its_rows() {
    let db = Db::new();
    let sessions = new_sessions(5).await;
    let (sent, unsent) = (new_request(true), new_request(false));

    let version = {
        let store = db.create_without_indexes().await;
        store.save_inbound_group_sessions(sessions.clone(), None).await.unwrap();
        mark_as_backed_up(&store, &sessions[..3]).await;
        save_request(&store, &sent).await;
        save_request(&store, &unsent).await;
        store.close().await.unwrap();

        let conn = db.raw();
        assert!(pending_indexes(&conn).is_empty());
        schema_version(&conn)
    };

    // The second open finds the indexes and has nothing to do.
    for _ in 0..2 {
        let store = db.open().await;
        let conn = db.raw();

        assert_eq!(pending_indexes(&conn), [BACKUP_INDEX, REQUEST_INDEX]);
        // An SDK without the indexes must still know the version.
        assert_eq!(schema_version(&conn), version);
        assert_consistent(&conn);

        assert_eq!(ids(&sessions_for_backup(&store).await), ids(&sessions[3..]));
        assert_eq!(unsent_requests(&store).await, [unsent.request_id.to_string()].into());

        let counts = store.inbound_group_session_counts(None).await.unwrap();
        assert_eq!((counts.total, counts.backed_up), (5, 3));
        assert!(store.get_outgoing_secret_requests(&sent.request_id).await.unwrap().is_some());

        store.close().await.unwrap();
    }
}

#[async_test]
async fn test_failure_to_create_an_index_is_retried_by_the_next_open() {
    let db = Db::new();
    let sessions = new_sessions(2).await;
    let store = db.create_without_indexes().await;
    store.save_inbound_group_sessions(sessions.clone(), None).await.unwrap();
    store.close().await.unwrap();

    // Make the second statement fail: its name is taken.
    let conn = db.raw();
    conn.execute_batch(&format!("CREATE TABLE {REQUEST_INDEX} (x)")).unwrap();
    let version = schema_version(&conn);

    SqliteCryptoStore::open(db.dir(), Some("passphrase")).await.unwrap_err();
    assert_eq!(pending_indexes(&conn), [BACKUP_INDEX]);
    assert_eq!(schema_version(&conn), version);
    assert_consistent(&conn);

    // The next open succeeds once the cause is gone.
    conn.execute_batch(&format!("DROP TABLE {REQUEST_INDEX}")).unwrap();
    let store = db.open().await;
    assert_eq!(pending_indexes(&conn), [BACKUP_INDEX, REQUEST_INDEX]);
    assert_eq!(ids(&sessions_for_backup(&store).await), ids(&sessions));
}

/// Once the indexes exist, opening the store must not wait for another writer
/// because of them.
#[async_test]
async fn test_existing_indexes_need_no_write_lock() {
    let db = Db::new();
    let store = db.open().await;
    let conn = db.raw();
    conn.execute_batch("BEGIN IMMEDIATE").unwrap();

    super::create_pending_work_indexes(&store.read().await.unwrap()).await.unwrap();

    conn.execute_batch("ROLLBACK").unwrap();
}

#[async_test]
async fn test_sessions_enter_and_leave_the_backup_queue() {
    let db = Db::new();
    let store = db.open().await;
    let sessions = new_sessions(4).await;

    store.save_inbound_group_sessions(sessions[..3].to_vec(), None).await.unwrap();
    // This one never enters the queue.
    sessions[3].mark_as_backed_up();
    store.save_inbound_group_sessions(sessions[3..].to_vec(), Some(BACKUP_VERSION)).await.unwrap();
    assert_eq!(ids(&sessions_for_backup(&store).await), ids(&sessions[..3]));

    mark_as_backed_up(&store, &sessions[..2]).await;
    assert_eq!(ids(&sessions_for_backup(&store).await), ids(&sessions[2..3]));

    // Saving a session again, for example a better version of it, puts it back.
    store.save_inbound_group_sessions(sessions[..1].to_vec(), None).await.unwrap();
    assert_eq!(
        ids(&sessions_for_backup(&store).await),
        ids(&[sessions[0].clone(), sessions[2].clone()])
    );

    mark_as_backed_up(&store, &sessions).await;
    assert!(sessions_for_backup(&store).await.is_empty());

    // A new backup version starts over.
    store.reset_backup_state().await.unwrap();
    assert_eq!(ids(&sessions_for_backup(&store).await), ids(&sessions));

    assert_consistent(&db.raw());
}

#[async_test]
async fn test_requests_enter_and_leave_the_unsent_queue() {
    let db = Db::new();
    let store = db.open().await;
    let mut first = new_request(false);
    let second = new_request(false);
    let id = |request: &GossipRequest| request.request_id.to_string();

    save_request(&store, &first).await;
    save_request(&store, &second).await;
    assert_eq!(unsent_requests(&store).await, [id(&first), id(&second)].into());

    first.sent_out = true;
    save_request(&store, &first).await;
    assert_eq!(unsent_requests(&store).await, [id(&second)].into());

    first.sent_out = false;
    save_request(&store, &first).await;
    assert_eq!(unsent_requests(&store).await, [id(&first), id(&second)].into());

    store.delete_outgoing_secret_requests(&second.request_id).await.unwrap();
    assert_eq!(unsent_requests(&store).await, [id(&first)].into());

    // A new request for the same key replaces the old one.
    let replacement = GossipRequest { request_id: TransactionId::new(), ..first.clone() };
    save_request(&store, &replacement).await;
    assert_eq!(unsent_requests(&store).await, [id(&replacement)].into());

    assert_consistent(&db.raw());
}

#[async_test]
async fn test_rolled_back_changes_leave_the_queues_unchanged() {
    let db = Db::new();
    let store = db.open().await;
    let sessions = new_sessions(4).await;
    let (sent, unsent) = (new_request(true), new_request(false));

    store.save_inbound_group_sessions(sessions.clone(), None).await.unwrap();
    mark_as_backed_up(&store, &sessions[..2]).await;
    save_request(&store, &sent).await;
    save_request(&store, &unsent).await;

    let mut conn = db.raw();
    let transaction = conn.transaction().unwrap();
    transaction
        .execute_batch(
            "UPDATE inbound_group_session SET backed_up = NOT backed_up;
             UPDATE key_requests SET sent_out = NOT sent_out;",
        )
        .unwrap();
    add_pending_rows(&transaction);
    assert_eq!(backup_work(&transaction).rows, 3);
    assert_eq!(request_work(&transaction).rows, 2);
    transaction.rollback().unwrap();

    assert_eq!(ids(&sessions_for_backup(&store).await), ids(&sessions[2..]));
    assert_eq!(unsent_requests(&store).await, [unsent.request_id.to_string()].into());
    assert_consistent(&conn);
}

/// A failed upload marks nothing, so that the same batch is offered again,
/// also after a restart. A backlog larger than a batch is drained without
/// losing or repeating a session.
#[async_test]
async fn test_large_backlog_is_drained_in_batches_with_a_retry() {
    let db = Db::new();
    let mut store = db.open().await;
    let sessions = new_sessions(2 * BATCH + 50).await;
    store.save_inbound_group_sessions(sessions.clone(), None).await.unwrap();

    let failed = ids(&sessions_for_backup(&store).await);
    assert_eq!(failed.len(), BATCH);
    assert_eq!(ids(&sessions_for_backup(&store).await), failed);

    store.close().await.unwrap();
    store = db.open().await;
    assert_eq!(ids(&sessions_for_backup(&store).await), failed);

    let mut uploaded = BTreeSet::new();
    let mut batch_sizes = Vec::new();
    loop {
        let batch = sessions_for_backup(&store).await;
        if batch.is_empty() {
            break;
        }
        batch_sizes.push(batch.len());
        for id in ids(&batch) {
            assert!(uploaded.insert(id), "a session was offered again after its upload");
        }
        mark_as_backed_up(&store, &batch).await;
    }

    assert_eq!(batch_sizes, [BATCH, BATCH, 50]);
    assert_eq!(uploaded, ids(&sessions));
    assert_consistent(&db.raw());
}

/// The batches come in the order in which the full scan returned them.
#[async_test]
async fn test_the_backup_index_keeps_the_order_of_the_batch() {
    let db = Db::new();
    let _store = db.open().await;
    let conn = db.raw();
    add_completed_rows(&conn, 1_000);
    conn.execute_batch(
        "UPDATE inbound_group_session SET backed_up = FALSE, data = session_id WHERE rowid % 7 = 0",
    )
    .unwrap();

    let batch = || -> Vec<Vec<u8>> {
        conn.prepare(INBOUND_GROUP_SESSIONS_FOR_BACKUP_QUERY)
            .unwrap()
            .query_map([BATCH], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };

    let with_index = batch();
    drop_indexes(&conn);
    assert_eq!(with_index.len(), BATCH);
    assert!(with_index == batch());
}

fn add_pending_rows(conn: &Connection) {
    conn.execute_batch(
        "INSERT INTO inbound_group_session (session_id, room_id, backed_up, data)
         VALUES (randomblob(32), zeroblob(32), FALSE, zeroblob(700));
         INSERT INTO key_requests (request_id, sent_out, data, info)
         VALUES (randomblob(32), FALSE, zeroblob(300), randomblob(32));",
    )
    .unwrap();
}

/// The work of both queries depends on what is pending, never on how much was
/// completed before. This also holds with the statistics of `PRAGMA optimize`.
#[async_test]
async fn test_pending_work_queries_do_not_scan_completed_rows() {
    let mut costs = Vec::new();

    for completed in [1_000, 10_000] {
        let db = Db::new();
        db.open().await.close().await.unwrap();
        add_completed_rows(&db.raw(), completed);

        let mut cost = Vec::new();
        for pending in [0, 1] {
            if pending == 1 {
                add_pending_rows(&db.raw());
            }
            for analyze in [false, true] {
                if analyze {
                    db.raw().execute_batch("ANALYZE").unwrap();
                }
                // The store may analyze its tables when it opens.
                db.open().await.close().await.unwrap();
                let conn = db.raw();
                for work in [backup_work(&conn), request_work(&conn)] {
                    assert_eq!(work.rows, pending);
                    assert_eq!(work.full_scan_steps, 0, "{completed} completed: {work:?}");
                    cost.push(work);
                }
            }
        }
        costs.push(cost);
    }

    assert_eq!(costs[0], costs[1], "the cost must not grow with the completed rows");
}

/// Print what the indexes cost: creating them, their size, and each write.
///
/// `cargo test -p matrix-sdk-sqlite --release --features bundled,crypto-store
/// --lib measure_pending_work_indexes -- --ignored --nocapture`
#[async_test]
#[ignore = "a measurement, not a check"]
async fn test_measure_pending_work_indexes() {
    const ROWS: usize = 100_000;
    const WRITES: usize = 2_000;

    fn pages(conn: &Connection) -> i64 {
        conn.query_row("PRAGMA page_count", (), |row| row.get(0)).unwrap()
    }

    for indexed in [false, true] {
        let db = Db::new();
        let store = db.create_without_indexes().await;
        store.close().await.unwrap();
        let conn = db.raw();
        add_completed_rows(&conn, ROWS);

        if indexed {
            let before = pages(&conn);
            let start = Instant::now();
            conn.execute_batch(super::PENDING_WORK_INDEXES).unwrap();
            println!("create: {:?}, {} pages", start.elapsed(), pages(&conn) - before);
        }

        // Each write is a transaction, like those of the store.
        conn.execute_batch("PRAGMA wal_autocheckpoint = 0; PRAGMA wal_checkpoint(TRUNCATE)")
            .unwrap();
        let wal = db.dir().join(format!("{DATABASE_NAME}-wal"));
        for (name, query) in [
            (
                "insert a pending session",
                "INSERT INTO inbound_group_session (session_id, room_id, backed_up, data)
                 VALUES (randomblob(32), zeroblob(32), FALSE, zeroblob(700))",
            ),
            (
                "mark a session as backed up",
                "UPDATE inbound_group_session SET backed_up = TRUE WHERE rowid = ?1",
            ),
        ] {
            let mut statement = conn.prepare(query).unwrap();
            let size = || std::fs::metadata(&wal).unwrap().len();
            let before = size();
            let start = Instant::now();
            for i in 0..WRITES {
                let params = (statement.parameter_count() == 1).then_some(ROWS + 1 + i);
                statement.execute(params_from_iter(params)).unwrap();
            }
            println!(
                "indexed: {indexed}, {name}: {:?} and {} WAL bytes for each",
                start.elapsed() / WRITES as u32,
                (size() - before) / WRITES as u64,
            );
        }

        let before = pages(&conn);
        let start = Instant::now();
        conn.execute_batch("UPDATE inbound_group_session SET backed_up = FALSE").unwrap();
        println!(
            "indexed: {indexed}, reset the backup state: {:?}, {} pages",
            start.elapsed(),
            pages(&conn) - before,
        );
    }
}
