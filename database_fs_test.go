package main

import (
	"database/sql"
	"io"
	"os"
	"testing"

	_ "modernc.org/sqlite"
)

func testDatabaseFS(t *testing.T) (*databaseFileSystem, *sql.DB) {
	t.Helper()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil { t.Fatal(err) }
	_, err = db.Exec(`CREATE TABLE sftp_files (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id INTEGER NOT NULL,
		path TEXT NOT NULL,
		is_directory BOOLEAN NOT NULL,
		content BLOB,
		mode INTEGER NOT NULL,
		size INTEGER NOT NULL,
		mod_time DATETIME NOT NULL,
		access_time DATETIME NOT NULL,
		UNIQUE(user_id,path)
	)`)
	if err != nil { db.Close(); t.Fatal(err) }
	fs := &databaseFileSystem{db:db, dbType:"sqlite", userID:7}
	if err := fs.ensureRoot(); err != nil { db.Close(); t.Fatal(err) }
	return fs, db
}

func TestDatabaseFilesystemRoundTripAndRename(t *testing.T) {
	fs, db := testDatabaseFS(t)
	defer db.Close()

	if err := fs.mkdir("docs", 0755); err != nil { t.Fatal(err) }
	writer, err := fs.write("docs/report.txt")
	if err != nil { t.Fatal(err) }
	if _, err := writer.WriteAt([]byte("world"), 5); err != nil { t.Fatal(err) }
	if _, err := writer.WriteAt([]byte("hello"), 0); err != nil { t.Fatal(err) }
	if closer, ok := writer.(io.Closer); ok { if err := closer.Close(); err != nil { t.Fatal(err) } } else { t.Fatal("database writer must be closeable") }

	reader, err := fs.read("docs/report.txt")
	if err != nil { t.Fatal(err) }
	got := make([]byte, 10)
	if n, err := reader.ReadAt(got, 0); err != nil && err != io.EOF { t.Fatal(err) } else if n != 10 { t.Fatalf("read %d bytes, want 10", n) }
	if string(got) != "helloworld" { t.Fatalf("read %q, want %q", got, "helloworld") }

	entries, err := fs.list("docs")
	if err != nil { t.Fatal(err) }
	if len(entries) != 1 || entries[0].Name() != "report.txt" { t.Fatalf("unexpected directory entries: %#v", entries) }

	if err := fs.rename("docs/report.txt", "docs/renamed.txt"); err != nil { t.Fatal(err) }
	if _, err := fs.stat("docs/renamed.txt"); err != nil { t.Fatal(err) }
	if err := fs.remove("docs/renamed.txt", false); err != nil { t.Fatal(err) }
	if _, err := fs.stat("docs/renamed.txt"); !os.IsNotExist(err) { t.Fatalf("removed file stat error = %v, want not-exist", err) }
}

func TestDatabaseFilesystemUserIsolationAndTraversal(t *testing.T) {
	fs, db := testDatabaseFS(t)
	defer db.Close()
	other := &databaseFileSystem{db:db, dbType:"sqlite", userID:8}
	if err := other.ensureRoot(); err != nil { t.Fatal(err) }
	if err := fs.mkdir("private", 0755); err != nil { t.Fatal(err) }
	writer, err := fs.write("private/secret")
	if err != nil { t.Fatal(err) }
	if _, err := writer.WriteAt([]byte("secret"), 0); err != nil { t.Fatal(err) }
	if err := writer.(io.Closer).Close(); err != nil { t.Fatal(err) }
	if _, err := other.stat("private"); !os.IsNotExist(err) { t.Fatalf("other user can see private directory (stat error: %v)", err) }
	if _, err := fs.stat("../outside"); !os.IsPermission(err) { t.Fatalf("traversal error = %v, want permission denied", err) }
}
