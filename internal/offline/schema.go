package offline

// schemaSQL defines the offline case database. Timestamps are stored as INTEGER
// Unix seconds already normalized to UTC at import time (see import.go); NULL
// means the export did not supply that timestamp. Report-table membership is a
// normalized many-to-many relationship rather than a serialized blob so that
// filtering by report table can use an index.
const schemaSQL = `
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence_objects (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    size        INTEGER NOT NULL DEFAULT 0,
    filesystem  TEXT NOT NULL DEFAULT '',
    md5         TEXT NOT NULL DEFAULT '',
    sha1        TEXT NOT NULL DEFAULT '',
    sha256      TEXT NOT NULL DEFAULT '',
    volume_info TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS items (
    ev_obj_id      INTEGER NOT NULL,
    item_id        INTEGER NOT NULL,
    parent_id      INTEGER NOT NULL DEFAULT -1,
    full_path      TEXT NOT NULL DEFAULT '',
    name           TEXT NOT NULL DEFAULT '',
    size           INTEGER NOT NULL DEFAULT 0,
    type           TEXT NOT NULL DEFAULT '',
    type_category  TEXT NOT NULL DEFAULT '',
    created        INTEGER,
    modified       INTEGER,
    accessed       INTEGER,
    record_changed INTEGER,
    deleted        INTEGER NOT NULL DEFAULT 0,
    md5            TEXT NOT NULL DEFAULT '',
    sha1           TEXT NOT NULL DEFAULT '',
    sha256         TEXT NOT NULL DEFAULT '',
    comment        TEXT NOT NULL DEFAULT '',
    rel_path       TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (ev_obj_id, item_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_items_path       ON items (full_path);
CREATE INDEX IF NOT EXISTS idx_items_name       ON items (name);
CREATE INDEX IF NOT EXISTS idx_items_category   ON items (type_category);
CREATE INDEX IF NOT EXISTS idx_items_modified   ON items (modified);
CREATE INDEX IF NOT EXISTS idx_items_created    ON items (created);
CREATE INDEX IF NOT EXISTS idx_items_md5        ON items (md5);
CREATE INDEX IF NOT EXISTS idx_items_sha1       ON items (sha1);
CREATE INDEX IF NOT EXISTS idx_items_sha256     ON items (sha256);
CREATE INDEX IF NOT EXISTS idx_items_parent     ON items (ev_obj_id, parent_id, item_id);

CREATE TABLE IF NOT EXISTS report_tables (
    id   INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS item_report_tables (
    table_id  INTEGER NOT NULL REFERENCES report_tables(id),
    ev_obj_id INTEGER NOT NULL,
    item_id   INTEGER NOT NULL,
    PRIMARY KEY (table_id, ev_obj_id, item_id)
) WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS idx_irt_item ON item_report_tables (ev_obj_id, item_id);

CREATE TABLE IF NOT EXISTS events (
    seq       INTEGER PRIMARY KEY,
    ev_obj_id INTEGER NOT NULL,
    item_id   INTEGER NOT NULL DEFAULT -1,
    ts        INTEGER,
    type      TEXT NOT NULL DEFAULT '',
    source    TEXT NOT NULL DEFAULT '',
    detail    TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_events_ts     ON events (ts);
CREATE INDEX IF NOT EXISTS idx_events_type   ON events (type);
CREATE INDEX IF NOT EXISTS idx_events_source ON events (source);
CREATE INDEX IF NOT EXISTS idx_events_evobj  ON events (ev_obj_id, ts);

CREATE TABLE IF NOT EXISTS search_hits (
    seq         INTEGER PRIMARY KEY,
    ev_obj_id   INTEGER NOT NULL,
    item_id     INTEGER NOT NULL DEFAULT -1,
    search_term TEXT NOT NULL DEFAULT '',
    full_path   TEXT NOT NULL DEFAULT '',
    ofs         INTEGER NOT NULL DEFAULT 0,
    preview     TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_hits_term  ON search_hits (search_term);
CREATE INDEX IF NOT EXISTS idx_hits_item  ON search_hits (ev_obj_id, item_id);
`

// Meta keys recorded at import time.
const (
	metaCaseName   = "case_name"
	metaExaminer   = "examiner"
	metaTZOffset   = "display_tz_offset"
	metaImportedAt = "imported_at"
	metaFilesRoot  = "files_root"
	metaSchemaVer  = "schema_version"
)

const schemaVersion = "1"
