package store

import (
	"database/sql"
	"fmt"
	"strings"
)

// SchemaVersion is the current database schema version (compatible with NoseyParker v70).
const SchemaVersion = 70

// CreateSchema creates the database schema if it doesn't exist.
// This matches NoseyParker's schema v70 for compatibility.
func CreateSchema(db *sql.DB) error {
	// Create schema_version table
	if err := createSchemaVersionTable(db); err != nil {
		return fmt.Errorf("creating schema_version table: %w", err)
	}

	// Create main tables
	if err := createBlobsTable(db); err != nil {
		return fmt.Errorf("creating blobs table: %w", err)
	}

	if err := createRulesTable(db); err != nil {
		return fmt.Errorf("creating rules table: %w", err)
	}

	if err := createMatchesTable(db); err != nil {
		return fmt.Errorf("creating matches table: %w", err)
	}

	if err := createFindingsTable(db); err != nil {
		return fmt.Errorf("creating findings table: %w", err)
	}

	if err := createProvenanceTable(db); err != nil {
		return fmt.Errorf("creating provenance table: %w", err)
	}

	if err := createBlobLocationsTable(db); err != nil {
		return fmt.Errorf("creating blob_locations table: %w", err)
	}

	if _, err := db.Exec(imageFilesSchema); err != nil {
		return fmt.Errorf("creating image tables: %w", err)
	}

	if err := createAnnotationsTable(db); err != nil {
		return fmt.Errorf("creating annotations table: %w", err)
	}
	if _, err := db.Exec(`CREATE TABLE IF NOT EXISTS docker_layers (
		digest TEXT PRIMARY KEY NOT NULL,
		scanned INTEGER NOT NULL DEFAULT 0
	)`); err != nil {
		return fmt.Errorf("creating docker_layers table: %w", err)
	}

	return nil
}

func createSchemaVersionTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS schema_version (
			version INTEGER NOT NULL
		)
	`)
	if err != nil {
		return err
	}

	// Insert version if table is empty
	var count int
	err = db.QueryRow("SELECT COUNT(*) FROM schema_version").Scan(&count)
	if err != nil {
		return err
	}

	if count == 0 {
		_, err = db.Exec("INSERT INTO schema_version (version) VALUES (?)", SchemaVersion)
		return err
	}

	return nil
}

func createBlobsTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS blobs (
			id TEXT PRIMARY KEY NOT NULL,
			size INTEGER NOT NULL
		)
	`)
	return err
}

func createRulesTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS rules (
			id TEXT PRIMARY KEY NOT NULL,
			name TEXT NOT NULL,
			pattern TEXT NOT NULL,
			structural_id TEXT NOT NULL
		)
	`)
	return err
}

func createMatchesTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS matches (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			blob_id TEXT NOT NULL REFERENCES blobs(id),
			rule_id TEXT NOT NULL REFERENCES rules(id),
			structural_id TEXT NOT NULL UNIQUE,
			offset_start INTEGER NOT NULL,
			offset_end INTEGER NOT NULL,
			snippet_before BLOB,
			snippet_matching BLOB,
			snippet_after BLOB,
			groups_json TEXT,
			validation_status TEXT,
			validation_confidence REAL,
			validation_message TEXT,
			validation_timestamp TEXT,
			finding_id INTEGER,
			start_line INTEGER,
			start_column INTEGER,
			end_line INTEGER,
			end_column INTEGER
		)
	`)
	if err != nil {
		return err
	}
	// GetMatches looks matches up by blob_id once per already-stored blob
	// on an --incremental rescan, so it must not scan the whole table.
	_, err = db.Exec(`CREATE INDEX IF NOT EXISTS idx_matches_blob_id ON matches(blob_id)`)
	return err
}

func createFindingsTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS findings (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			structural_id TEXT NOT NULL UNIQUE,
			rule_id TEXT NOT NULL,
			groups_json TEXT,
			score_final INTEGER,
			score_base INTEGER,
			score_suggested_severity TEXT,
			score_applied_json TEXT
		)
	`)
	if err != nil {
		return err
	}

	// Migrate old datastores: add score and owner columns if missing.
	// ALTER TABLE ADD COLUMN errors (column already exists) are ignored,
	// following the same pattern as provenance table migration.
	for _, col := range []string{
		"score_final INTEGER",
		"score_base INTEGER",
		"score_suggested_severity TEXT",
		"score_applied_json TEXT",
		"owner_json TEXT",
		"resources_json TEXT",
	} {
		_, _ = db.Exec("ALTER TABLE findings ADD COLUMN " + col)
	}

	return addFindingsAddedAtColumn(db)
}

// addFindingsAddedAtColumn adds findings.added_at, the Unix time in seconds at
// which a finding was first stored. Rows from before the column existed read 0.
// Only SQLite's "duplicate column name" error is ignored.
func addFindingsAddedAtColumn(db *sql.DB) error {
	const alter = "ALTER TABLE findings ADD COLUMN added_at INTEGER NOT NULL DEFAULT 0"
	_, err := db.Exec(alter)
	if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
		return fmt.Errorf("adding findings.added_at: %w", err)
	}
	return nil
}

func createProvenanceTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS provenance (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			blob_id TEXT NOT NULL REFERENCES blobs(id),
			type TEXT NOT NULL,
			path TEXT,
			repo_path TEXT,
			commit_hash TEXT,
			author_name TEXT,
			author_email TEXT,
			author_timestamp TEXT,
			committer_name TEXT,
			committer_email TEXT,
			committer_timestamp TEXT,
			commit_message TEXT,
			locations_truncated INTEGER NOT NULL DEFAULT 0,
			UNIQUE(blob_id, type, path, repo_path, commit_hash)
		)
	`)
	if err != nil {
		return err
	}

	// Migrate old datastores: add commit metadata columns if missing.
	// ALTER TABLE ADD COLUMN is safe in SQLite — it's a no-op if the column exists
	// only in newer SQLite versions, so we ignore errors (column already exists).
	for _, col := range []string{
		"author_name TEXT",
		"author_email TEXT",
		"author_timestamp TEXT",
		"committer_name TEXT",
		"committer_email TEXT",
		"committer_timestamp TEXT",
		"commit_message TEXT",
	} {
		_, _ = db.Exec("ALTER TABLE provenance ADD COLUMN " + col)
	}
	if err := addLocationsTruncatedColumn(db); err != nil {
		return err
	}
	if err := addProvenanceHostColumn(db); err != nil {
		return err
	}

	dropRedundantIndex(db, "idx_provenance_blob_id")
	return nil
}

// dropRedundantIndex removes a blob_id index that older versions created. The
// index of the table's UNIQUE key starts with blob_id and serves the same
// lookups. Failure, for example while a scan holds the write lock, is harmless:
// the next open tries again.
func dropRedundantIndex(db *sql.DB, name string) {
	_, _ = db.Exec("DROP INDEX IF EXISTS " + name)
}

// addLocationsTruncatedColumn adds provenance.locations_truncated to a
// datastore created before the column existed. Existing rows read 0 (false).
// Only SQLite's "duplicate column name" error, which means the column is
// already there, is ignored; any other error fails the schema setup.
func addLocationsTruncatedColumn(db *sql.DB) error {
	const alter = "ALTER TABLE provenance ADD COLUMN locations_truncated INTEGER NOT NULL DEFAULT 0"
	_, err := db.Exec(alter)
	if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
		return fmt.Errorf("adding provenance.locations_truncated: %w", err)
	}
	return nil
}

// addProvenanceHostColumn adds provenance.host to a datastore created before
// the column existed. The column is nullable: NULL marks a row written before
// the host was recorded, and every new write binds a string (empty when no
// host was resolved). Only SQLite's "duplicate column name" error is ignored.
func addProvenanceHostColumn(db *sql.DB) error {
	const alter = "ALTER TABLE provenance ADD COLUMN host TEXT"
	_, err := db.Exec(alter)
	if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
		return fmt.Errorf("adding provenance.host: %w", err)
	}
	return nil
}

// addBlobLocationsHostColumn adds blob_locations.host to a datastore whose
// table predates the column. Existing rows read as empty (no host recorded). The
// column is outside the UNIQUE key. Only SQLite's "duplicate column name"
// error is ignored.
func addBlobLocationsHostColumn(db *sql.DB) error {
	const alter = "ALTER TABLE blob_locations ADD COLUMN host TEXT NOT NULL DEFAULT ''"
	_, err := db.Exec(alter)
	if err != nil && !strings.Contains(err.Error(), "duplicate column name") {
		return fmt.Errorf("adding blob_locations.host: %w", err)
	}
	return nil
}

// createBlobLocationsTable adds the table of every location of a matched
// blob. It is additive and idempotent, so an older datastore gains it on its
// next open and SchemaVersion is unchanged. Every UNIQUE column is NOT NULL
// with an empty-string or 0 default, because SQLite treats NULLs as distinct and the key
// must be total for INSERT OR IGNORE to deduplicate.
func createBlobLocationsTable(db *sql.DB) error {
	if _, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS blob_locations (
			id            INTEGER PRIMARY KEY,
			blob_id       TEXT    NOT NULL REFERENCES blobs(id),
			kind          TEXT    NOT NULL,
			repository    TEXT    NOT NULL DEFAULT '',
			path          TEXT    NOT NULL,
			absolute_path TEXT    NOT NULL DEFAULT '',
			commit_hash   TEXT    NOT NULL DEFAULT '',
			commit_ts     INTEGER NOT NULL DEFAULT 0,
			working_tree  INTEGER NOT NULL DEFAULT 0,
			UNIQUE(blob_id, kind, repository, path, absolute_path, commit_hash, working_tree)
		)
	`); err != nil {
		return err
	}
	if err := addBlobLocationsHostColumn(db); err != nil {
		return err
	}
	dropRedundantIndex(db, "idx_blob_locations_blob_id")
	return nil
}

func createAnnotationsTable(db *sql.DB) error {
	_, err := db.Exec(`
		CREATE TABLE IF NOT EXISTS annotations (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			target_type TEXT NOT NULL,
			target_id TEXT NOT NULL,
			status TEXT,
			comment TEXT,
			updated_at TEXT NOT NULL,
			UNIQUE(target_type, target_id)
		)
	`)
	return err
}

// Files in container image layers are stored apart from provenance. A layer's
// digest fixes its content, so every image with the layer has the same files in
// it. image_files records each file of a layer once, image_layer_refs each
// layer of an image once, and a file's locations are the two joined. Storing
// one row per image and file instead repeats long texts millions of times when
// scanning a registry.
const imageFilesSchema = `
	CREATE TABLE IF NOT EXISTS image_names (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
	CREATE TABLE IF NOT EXISTS image_layers (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
	CREATE TABLE IF NOT EXISTS image_blobs (id INTEGER PRIMARY KEY, blob_id TEXT NOT NULL UNIQUE REFERENCES blobs(id));
	CREATE TABLE IF NOT EXISTS image_paths (
		id INTEGER PRIMARY KEY,
		archive TEXT NOT NULL, -- the rest of the archive path after the layer
		member TEXT NOT NULL,
		UNIQUE(archive, member)
	);
	CREATE TABLE IF NOT EXISTS image_layer_refs (
		layer INTEGER NOT NULL, image INTEGER NOT NULL,
		PRIMARY KEY(layer, image)
	) WITHOUT ROWID;
	CREATE TABLE IF NOT EXISTS image_files (
		blob INTEGER NOT NULL, layer INTEGER NOT NULL, path INTEGER NOT NULL,
		PRIMARY KEY(blob, layer, path)
	) WITHOUT ROWID;
`
