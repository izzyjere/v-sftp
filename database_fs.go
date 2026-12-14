package main

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
)

// databaseFileSystem stores each user's virtual tree and file payloads in the
// configured SQL database. Paths are always slash-separated and user-scoped.
type databaseFileSystem struct {
	db *sql.DB
	dbType string
	userID int
}

func (fs *databaseFileSystem) q(query string) string {
	if strings.EqualFold(fs.dbType, "postgres") {
		var b strings.Builder
		n := 1
		for _, r := range query {
			if r == '?' { fmt.Fprintf(&b, "$%d", n); n++ } else { b.WriteRune(r) }
		}
		return b.String()
	}
	return query
}

func (fs *databaseFileSystem) clean(name string) (string, error) {
	if strings.ContainsRune(name, 0) { return "", os.ErrInvalid }
	name = strings.ReplaceAll(name, "\\", "/")
	for _, segment := range strings.Split(name, "/") { if segment == ".." { return "", os.ErrPermission } }
	name = strings.TrimLeft(name, "/")
	clean := path.Clean("/" + name)
	if clean == "/.." || strings.HasPrefix(clean, "/../") { return "", os.ErrPermission }
	if clean == "/" { return "", nil }
	return strings.TrimPrefix(clean, "/"), nil
}

func (fs *databaseFileSystem) ensureRoot() error {
	_, err := fs.db.Exec(fs.q(`INSERT INTO sftp_files (user_id, path, is_directory, content, mode, size, mod_time, access_time)
		VALUES (?, '', TRUE, NULL, 493, 0, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
		ON CONFLICT(user_id, path) DO NOTHING`), fs.userID)
	return err
}

type dbEntry struct {
	path string
	dir bool
	data []byte
	mode os.FileMode
	mod time.Time
	atime time.Time
}

func (fs *databaseFileSystem) get(name string) (*dbEntry, error) {
	name, err := fs.clean(name); if err != nil { return nil, err }
	var e dbEntry
	var mode int64
	var mod, atime time.Time
	err = fs.db.QueryRow(fs.q("SELECT path,is_directory,content,mode,mod_time,access_time FROM sftp_files WHERE user_id=? AND path=?"), fs.userID, name).
		Scan(&e.path, &e.dir, &e.data, &mode, &mod, &atime)
	if errors.Is(err, sql.ErrNoRows) { return nil, os.ErrNotExist }; if err != nil { return nil, err }
	e.mode, e.mod, e.atime = os.FileMode(mode), mod, atime
	if e.dir { e.mode |= os.ModeDir }
	return &e, nil
}

func (fs *databaseFileSystem) parent(name string) string { p := path.Dir(name); if p == "." { return "" }; return p }
func (fs *databaseFileSystem) mkdir(name string, mode os.FileMode) error {
	name, err := fs.clean(name); if err != nil { return err }
	if name == "" { return fs.ensureRoot() }
	parent := fs.parent(name)
	parentEntry, parentErr := fs.get(parent); if parentErr != nil || !parentEntry.dir { return os.ErrNotExist }
	if _, err = fs.db.Exec(fs.q(`INSERT INTO sftp_files(user_id,path,is_directory,content,mode,size,mod_time,access_time)
		VALUES(?,?,TRUE,NULL,?,0,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)`), fs.userID, name, int64(mode.Perm())); err != nil { return err }
	return nil
}

func (fs *databaseFileSystem) read(name string) (io.ReaderAt, error) {
	e, err := fs.get(name); if err != nil { return nil, err }
	if e.dir { return nil, errors.New("is a directory") }
	_, _ = fs.db.Exec(fs.q("UPDATE sftp_files SET access_time=CURRENT_TIMESTAMP WHERE user_id=? AND path=?"), fs.userID, e.path)
	return bytes.NewReader(e.data), nil
}

type dbWriter struct {
	mu sync.Mutex
	fs *databaseFileSystem
	name string
	data []byte
	mode os.FileMode
	closed bool
}
func (w *dbWriter) WriteAt(p []byte, off int64) (int, error) {
	w.mu.Lock(); defer w.mu.Unlock()
	if w.closed { return 0, os.ErrClosed }
	if off < 0 { return 0, os.ErrInvalid }
	end := off + int64(len(p)); if end < off { return 0, os.ErrInvalid }
	if end > int64(len(w.data)) { w.data = append(w.data, make([]byte, int(end)-len(w.data))...) }
	copy(w.data[int(off):int(end)], p)
	return len(p), nil
}
func (w *dbWriter) Close() error {
	w.mu.Lock(); defer w.mu.Unlock()
	if w.closed { return nil }; w.closed = true
	tx, err := w.fs.db.Begin(); if err != nil { return err }
	defer tx.Rollback()
	parent := w.fs.parent(w.name)
	var parentOK int
	err = tx.QueryRow(w.fs.q("SELECT 1 FROM sftp_files WHERE user_id=? AND path=? AND is_directory=TRUE"), w.fs.userID, parent).Scan(&parentOK)
	if err != nil { return os.ErrNotExist }
	_, err = tx.Exec(w.fs.q(`INSERT INTO sftp_files(user_id,path,is_directory,content,mode,size,mod_time,access_time)
		VALUES(?,?,FALSE,?,?,?,CURRENT_TIMESTAMP,CURRENT_TIMESTAMP)
		ON CONFLICT(user_id,path) DO UPDATE SET is_directory=FALSE,content=excluded.content,mode=excluded.mode,size=excluded.size,mod_time=CURRENT_TIMESTAMP`),
		w.fs.userID, w.name, w.data, int64(w.mode.Perm()), len(w.data))
	if err != nil { return err }
	return tx.Commit()
}
func (fs *databaseFileSystem) write(name string) (io.WriterAt, error) {
	name, err := fs.clean(name); if err != nil { return nil, err }
	if name == "" { return nil, errors.New("cannot write root directory") }
	if _, err := fs.get(name); err == nil {
		e, _ := fs.get(name); if e.dir { return nil, errors.New("is a directory") }
	} else if !errors.Is(err, os.ErrNotExist) { return nil, err }
	parent := fs.parent(name)
	parentEntry, parentErr := fs.get(parent); if parentErr != nil || !parentEntry.dir { return nil, os.ErrNotExist }
	return &dbWriter{fs:fs, name:name, mode:0644, data:[]byte{}}, nil
}

func (fs *databaseFileSystem) list(name string) ([]os.FileInfo, error) {
	name, err := fs.clean(name); if err != nil { return nil, err }
	e, err := fs.get(name); if err != nil { return nil, err }; if !e.dir { return nil, errors.New("not a directory") }
	rows, err := fs.db.Query(fs.q("SELECT path,is_directory,mode,size,mod_time,access_time FROM sftp_files WHERE user_id=?"), fs.userID)
	if err != nil { return nil, err }; defer rows.Close()
	var out []os.FileInfo
	for rows.Next() {
		var p string; var dir bool; var mode, size int64; var mod, atime time.Time
		if err := rows.Scan(&p,&dir,&mode,&size,&mod,&atime); err != nil { return nil, err }
		if p == name || fs.parent(p) != name { continue }
		m := os.FileMode(mode); if dir { m |= os.ModeDir }
		out = append(out, dbFileInfo{name:path.Base(p), size:size, mode:m, mod:mod})
	}
	return out, rows.Err()
}
func (fs *databaseFileSystem) remove(name string, recursive bool) error {
	name, err := fs.clean(name); if err != nil { return err }; if name == "" { return os.ErrPermission }
	e, err := fs.get(name); if err != nil { return err }
	if recursive && !e.dir { return errors.New("not a directory") }
	if !recursive && e.dir { return errors.New("is a directory") }
	if e.dir && !recursive {
		var count int
		err = fs.db.QueryRow(fs.q("SELECT COUNT(*) FROM sftp_files WHERE user_id=? AND substr(path,1,?)=?"), fs.userID, len(name)+1, name+"/").Scan(&count)
		if err != nil { return err }; if count > 0 { return errors.New("directory not empty") }
	}
	_, err = fs.db.Exec(fs.q("DELETE FROM sftp_files WHERE user_id=? AND (path=? OR substr(path,1,?)=?)"), fs.userID, name, len(name)+1, name+"/")
	return err
}

func (fs *databaseFileSystem) rename(oldName, newName string) error {
	oldName, err := fs.clean(oldName); if err != nil { return err }
	newName, err = fs.clean(newName); if err != nil { return err }
	if oldName == "" || newName == "" || strings.HasPrefix(newName, oldName+"/") { return os.ErrInvalid }
	if _, err = fs.get(oldName); err != nil { return err }
	if _, err = fs.get(newName); err == nil { return os.ErrExist } else if !errors.Is(err, os.ErrNotExist) { return err }
	parent := fs.parent(newName); parentEntry, parentErr := fs.get(parent); if parentErr != nil || !parentEntry.dir { return os.ErrNotExist }
	tx, err := fs.db.Begin(); if err != nil { return err }; defer tx.Rollback()
	rows, err := tx.Query(fs.q("SELECT path,is_directory,content,mode,size,mod_time,access_time FROM sftp_files WHERE user_id=? AND (path=? OR substr(path,1,?)=?)"), fs.userID, oldName, len(oldName)+1, oldName+"/")
	if err != nil { return err }
	type item struct { p string; d bool; b []byte; m, s int64; mt, at time.Time }
	var items []item
	for rows.Next() { var v item; if err := rows.Scan(&v.p,&v.d,&v.b,&v.m,&v.s,&v.mt,&v.at); err != nil { rows.Close(); return err }; items=append(items,v) }
	if err := rows.Err(); err != nil { rows.Close(); return err }; rows.Close()
	_, err = tx.Exec(fs.q("DELETE FROM sftp_files WHERE user_id=? AND (path=? OR substr(path,1,?)=?)"), fs.userID, newName, len(newName)+1, newName+"/"); if err != nil { return err }
	_, err = tx.Exec(fs.q("DELETE FROM sftp_files WHERE user_id=? AND (path=? OR substr(path,1,?)=?)"), fs.userID, oldName, len(oldName)+1, oldName+"/"); if err != nil { return err }
	for _, v := range items {
		dest := newName + strings.TrimPrefix(v.p, oldName)
		_, err = tx.Exec(fs.q("INSERT INTO sftp_files(user_id,path,is_directory,content,mode,size,mod_time,access_time) VALUES(?,?,?,?,?,?,?,?)"), fs.userID,dest,v.d,v.b,v.m,v.s,v.mt,v.at)
		if err != nil { return err }
	}
	return tx.Commit()
}

func (fs *databaseFileSystem) stat(name string) (os.FileInfo, error) {
	e, err := fs.get(name); if err != nil { return nil, err }
	var size int64 = int64(len(e.data)); if e.dir { size = 0 }
	return dbFileInfo{name:path.Base(e.path), size:size, mode:e.mode, mod:e.mod}, nil
}
func (fs *databaseFileSystem) setstat(name string, attrs *sftp.Attributes) error {
	if attrs == nil { return nil }
	name, err := fs.clean(name); if err != nil { return err }
	e, err := fs.get(name); if err != nil { return err }
	mode, mod, atime := int64(e.mode.Perm()), e.mod, e.atime
	if attrs.Mode != 0 { mode = int64(attrs.Mode & 0777) }
	if attrs.Mtime != 0 { mod = time.Unix(int64(attrs.Mtime),0) }
	if attrs.Atime != 0 { atime = time.Unix(int64(attrs.Atime),0) }
	targetSize := int64(attrs.Size)
	if targetSize > 0 && !e.dir { if int64(len(e.data)) > targetSize { e.data=e.data[:int(targetSize)] } else { e.data=append(e.data,make([]byte,int(targetSize)-len(e.data))...) } }
	_, err = fs.db.Exec(fs.q("UPDATE sftp_files SET mode=?,content=?,size=?,mod_time=?,access_time=? WHERE user_id=? AND path=?"), mode, nullableContent(e.dir,e.data),len(e.data),mod,atime,fs.userID,name)
	return err
}
func nullableContent(dir bool, b []byte) any { if dir { return nil }; return b }

type dbFileInfo struct { name string; size int64; mode os.FileMode; mod time.Time }
func (i dbFileInfo) Name() string { return i.name }
func (i dbFileInfo) Size() int64 { return i.size }
func (i dbFileInfo) Mode() os.FileMode { return i.mode }
func (i dbFileInfo) ModTime() time.Time { return i.mod }
func (i dbFileInfo) IsDir() bool { return i.mode.IsDir() }
func (i dbFileInfo) Sys() any { return nil }
