package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/charlesgibbons/taisclann/backend/internal/auth"
	"github.com/charlesgibbons/taisclann/backend/internal/store"
)

// Scheduled encrypted backups.
//
// With TAISCLANN_BACKUP_DIR set, Taisclann copies its whole database there
// every TAISCLANN_BACKUP_EVERY_HOURS (24 by default), while it runs: a
// consistent copy (COPY FROM DATABASE), encrypted with the backup key
// (TAISCLANN_BACKUP_KEY), not the database key, so a backup is kept safe by a
// key that is kept apart. Each copy is checked after it is written, by opening
// it with the backup key and counting its documents, and described in a
// manifest beside it. Copies older than TAISCLANN_BACKUP_KEEP_DAYS go.
//
// To restore: stop Taisclann, put the backup in place of
// data/taisclann.duckdb, and start it with the backup key as the database key
// (or rotate to a new key with `taisclann key rotate`).

type backupState struct {
	mu      sync.Mutex
	running bool
	lastErr string
	lastAt  time.Time
}

type backupInfo struct {
	File          string         `json:"file"`
	At            time.Time      `json:"at"`
	Bytes         int64          `json:"bytes"`
	SHA256        string         `json:"sha256"`
	Engine        string         `json:"engine"`
	Documents     int            `json:"documents"`
	Collections   map[string]int `json:"collections"`
	Verified      bool           `json:"verified"`
	TookSeconds   float64        `json:"tookSeconds"`
	FieldKeyApart bool           `json:"fieldKeyApart"`
}

// copier is the DuckDB store's part that backups and rotation use.
type copier interface {
	CopyTo(ctx context.Context, path, key string) error
	ExtensionDirectory() string
	Info() store.Info
}

func (s *Server) copier() (copier, error) {
	c, ok := s.raw.(copier)
	if !ok || !s.raw.Info().PersistsToDisk {
		return nil, errors.New("this instance keeps its data in memory, so there is nothing to back up")
	}
	return c, nil
}

// RunBackup makes one backup now.
func (s *Server) RunBackup(ctx context.Context) (backupInfo, error) {
	var info backupInfo
	if s.Cfg.BackupDir == "" {
		return info, errors.New("backups are off: set TAISCLANN_BACKUP_DIR and TAISCLANN_BACKUP_KEY")
	}
	c, err := s.copier()
	if err != nil {
		return info, err
	}
	s.backups.mu.Lock()
	if s.backups.running {
		s.backups.mu.Unlock()
		return info, errors.New("a backup is already running")
	}
	s.backups.running = true
	s.backups.mu.Unlock()
	defer func() {
		s.backups.mu.Lock()
		s.backups.running = false
		s.backups.lastAt = time.Now()
		if err != nil {
			s.backups.lastErr = err.Error()
		} else {
			s.backups.lastErr = ""
		}
		s.backups.mu.Unlock()
	}()

	start := time.Now()
	if err = os.MkdirAll(s.Cfg.BackupDir, 0o700); err != nil {
		return info, err
	}
	name := "taisclann-" + start.UTC().Format("20060102-150405") + ".duckdb"
	final := filepath.Join(s.Cfg.BackupDir, name)
	partial := final + ".partial"
	if err = c.CopyTo(ctx, partial, s.Cfg.BackupKey); err != nil {
		_ = os.Remove(partial)
		return info, err
	}
	counts, verr := store.VerifyDuckDB(ctx, partial, s.Cfg.BackupKey, c.ExtensionDirectory())
	if verr != nil {
		_ = os.Remove(partial)
		err = fmt.Errorf("the backup was written but does not open with the backup key, so it was removed: %w", verr)
		return info, err
	}
	if err = os.Rename(partial, final); err != nil {
		return info, err
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	sum, size, herr := fileSHA256(final)
	if herr != nil {
		err = herr
		return info, err
	}
	info = backupInfo{File: name, At: start.UTC(), Bytes: size, SHA256: sum, Engine: c.Info().EngineVersion,
		Documents: total, Collections: counts, Verified: true, TookSeconds: time.Since(start).Seconds(),
		FieldKeyApart: s.Cfg.FieldKeyOwn}
	b, _ := json.MarshalIndent(info, "", "  ")
	if err = os.WriteFile(final+".json", b, 0o600); err != nil {
		return info, err
	}
	s.pruneBackups()
	slog.Info("backup written and checked", "file", name, "documents", total, "bytes", size)
	return info, nil
}

func fileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), n, err
}

// listBackups reads the manifests in the backup folder, newest first.
func (s *Server) listBackups() []backupInfo {
	var out []backupInfo
	if s.Cfg.BackupDir == "" {
		return out
	}
	ents, _ := os.ReadDir(s.Cfg.BackupDir)
	for _, e := range ents {
		if !strings.HasPrefix(e.Name(), "taisclann-") || !strings.HasSuffix(e.Name(), ".duckdb.json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(s.Cfg.BackupDir, e.Name()))
		if err != nil {
			continue
		}
		var bi backupInfo
		if json.Unmarshal(b, &bi) == nil {
			if _, err := os.Stat(filepath.Join(s.Cfg.BackupDir, bi.File)); err == nil {
				out = append(out, bi)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	return out
}

// pruneBackups removes backups older than the keep period, always keeping
// the newest.
func (s *Server) pruneBackups() {
	all := s.listBackups()
	cutoff := time.Now().AddDate(0, 0, -s.Cfg.BackupKeepDays)
	for i, b := range all {
		if i == 0 || b.At.After(cutoff) {
			continue
		}
		p := filepath.Join(s.Cfg.BackupDir, b.File)
		_ = os.Remove(p)
		_ = os.Remove(p + ".json")
		slog.Info("old backup removed", "file", b.File)
	}
}

// RunBackups makes backups on schedule until ctx ends.
func (s *Server) RunBackups(ctx context.Context) {
	if s.Cfg.BackupDir == "" {
		return
	}
	if _, err := s.copier(); err != nil {
		slog.Warn("backups are set but cannot run", "err", err)
		return
	}
	// Go from the newest backup, so a restart does not make one at once.
	next := time.Now().Add(5 * time.Minute)
	if all := s.listBackups(); len(all) > 0 {
		if n := all[0].At.Add(s.Cfg.BackupEvery); n.After(next) {
			next = n
		}
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(next)):
		}
		if _, err := s.RunBackup(ctx); err != nil {
			slog.Error("scheduled backup failed", "err", err)
			s.emit(ctx, "security.backup_failed", "high", func() map[string]any {
				return map[string]any{"error": err.Error(), "folder": s.Cfg.BackupDir}
			})
			next = time.Now().Add(time.Hour) // try again sooner
			continue
		}
		next = time.Now().Add(s.Cfg.BackupEvery)
	}
}

// GET /api/backups
func (s *Server) getBackups(w http.ResponseWriter, r *http.Request) {
	s.backups.mu.Lock()
	running, lastErr, lastAt := s.backups.running, s.backups.lastErr, s.backups.lastAt
	s.backups.mu.Unlock()
	out := map[string]any{"configured": s.Cfg.BackupDir != "", "folder": s.Cfg.BackupDir,
		"everyHours": int(s.Cfg.BackupEvery.Hours()), "keepDays": s.Cfg.BackupKeepDays,
		"running": running, "backups": append([]backupInfo{}, s.listBackups()...)}
	if lastErr != "" {
		out["lastError"], out["lastErrorAt"] = lastErr, lastAt
	}
	if _, err := s.copier(); err != nil {
		out["unavailable"] = err.Error()
	}
	writeJSON(w, http.StatusOK, out)
}

// POST /api/backups: back up now.
func (s *Server) postBackup(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Minute)
	defer cancel()
	info, err := s.RunBackup(ctx)
	if err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	s.audit(r, "backup", "", "", info.File, nil, map[string]any{"documents": info.Documents, "bytes": info.Bytes})
	writeJSON(w, http.StatusCreated, info)
}

func (s *Server) backupRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/backups", need(auth.PermSettings, s.getBackups))
	mux.HandleFunc("POST /api/backups", need(auth.PermSettings, s.postBackup))
}
