-- Tail lookups must not scan the room's whole linked chunk.
CREATE INDEX linked_chunks_tail_idx ON linked_chunks (linked_chunk_id)
    WHERE next IS NULL;

-- Keep exact counts even if there are holes in the stored event positions.
ALTER TABLE linked_chunks ADD COLUMN event_count INTEGER NOT NULL DEFAULT 0;
UPDATE linked_chunks
SET event_count = (
    SELECT COUNT(*) FROM event_chunks
    WHERE event_chunks.linked_chunk_id = linked_chunks.linked_chunk_id
      AND event_chunks.chunk_id = linked_chunks.id
);

CREATE TRIGGER linked_chunks_count_insert AFTER INSERT ON event_chunks BEGIN
    UPDATE linked_chunks SET event_count = event_count + 1
    WHERE linked_chunk_id = NEW.linked_chunk_id AND id = NEW.chunk_id;
END;

CREATE TRIGGER linked_chunks_count_delete AFTER DELETE ON event_chunks BEGIN
    UPDATE linked_chunks SET event_count = event_count - 1
    WHERE linked_chunk_id = OLD.linked_chunk_id AND id = OLD.chunk_id;
END;

CREATE TRIGGER linked_chunks_count_move AFTER UPDATE OF linked_chunk_id, chunk_id ON event_chunks
WHEN OLD.linked_chunk_id <> NEW.linked_chunk_id OR OLD.chunk_id <> NEW.chunk_id BEGIN
    UPDATE linked_chunks SET event_count = event_count - 1
    WHERE linked_chunk_id = OLD.linked_chunk_id AND id = OLD.chunk_id;
    UPDATE linked_chunks SET event_count = event_count + 1
    WHERE linked_chunk_id = NEW.linked_chunk_id AND id = NEW.chunk_id;
END;
