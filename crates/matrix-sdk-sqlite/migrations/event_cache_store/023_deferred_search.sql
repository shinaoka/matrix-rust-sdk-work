CREATE TABLE deferred_search_rooms (
    room_key BLOB PRIMARY KEY NOT NULL,
    room_id BLOB NOT NULL
) WITHOUT ROWID;

CREATE TABLE deferred_search (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    room_key BLOB NOT NULL REFERENCES deferred_search_rooms (room_key) ON DELETE CASCADE,
    event_id BLOB NOT NULL,
    queued_ms INTEGER NOT NULL,
    UNIQUE (room_key, event_id)
);

CREATE INDEX deferred_search_room_sequence ON deferred_search (room_key, sequence);
CREATE INDEX deferred_search_room_queue_time ON deferred_search (room_key, queued_ms);
