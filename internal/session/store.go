package session

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// ErrNotFound is returned for unknown session ids.
var ErrNotFound = errors.New("session not found")

// Store keeps sessions in memory and persists each one as
// <dir>/<id>.json. JSON files (rather than SQLite) keep the binary cgo-free
// and make a session trivially inspectable and diffable.
type Store struct {
	dir string
	mu  sync.RWMutex
	m   map[string]*Session
	log *slog.Logger
}

// OpenStore loads every session file under dir. Corrupt files are skipped
// with a warning rather than blocking startup.
func OpenStore(dir string, lg *slog.Logger) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	st := &Store{dir: dir, m: map[string]*Session{}, log: lg}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") || !ValidID(strings.TrimSuffix(name, ".json")) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			lg.Warn("skipping unreadable session file", "file", name)
			continue
		}
		s, err := decode(b)
		if err != nil || s.ID+".json" != name {
			lg.Warn("skipping corrupt session file", "file", name)
			continue
		}
		// A session that was mid-turn when the process died is not running now.
		if s.Status == StatusRunning {
			s.Status = StatusIdle
			s.LastError = "logforge restarted during the last turn"
		}
		st.m[s.ID] = s
	}
	return st, nil
}

// decode uses UseNumber so integer columns (ProcessId, LogonType…) survive a
// save/load round trip exactly instead of becoming float64.
func decode(b []byte) (*Session, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var s Session
	if err := dec.Decode(&s); err != nil {
		return nil, err
	}
	if !ValidID(s.ID) {
		return nil, errors.New("invalid id")
	}
	if s.Tables == nil {
		s.Tables = map[string]*TableData{}
	}
	return &s, nil
}

func (st *Store) Put(s *Session) error {
	st.mu.Lock()
	st.m[s.ID] = s
	st.mu.Unlock()
	return st.Save(s)
}

func (st *Store) Get(id string) (*Session, error) {
	if !ValidID(id) {
		return nil, ErrNotFound
	}
	st.mu.RLock()
	defer st.mu.RUnlock()
	s, ok := st.m[id]
	if !ok {
		return nil, ErrNotFound
	}
	return s, nil
}

// List returns summaries, most recently updated first.
func (st *Store) List() []Summary {
	st.mu.RLock()
	list := make([]*Session, 0, len(st.m))
	for _, s := range st.m {
		list = append(list, s)
	}
	st.mu.RUnlock()
	out := make([]Summary, 0, len(list))
	for _, s := range list {
		out = append(out, s.Summarize())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].UpdatedAt.After(out[j].UpdatedAt) })
	return out
}

func (st *Store) Delete(id string) error {
	if !ValidID(id) {
		return ErrNotFound
	}
	st.mu.Lock()
	_, ok := st.m[id]
	delete(st.m, id)
	st.mu.Unlock()
	if !ok {
		return ErrNotFound
	}
	err := os.Remove(filepath.Join(st.dir, id+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Save persists s atomically. It takes the session lock itself.
func (st *Store) Save(s *Session) error {
	s.mu.Lock()
	b, err := json.Marshal(s)
	id := s.ID
	s.mu.Unlock()
	if err != nil {
		return fmt.Errorf("encode session: %w", err)
	}
	return st.write(id, b)
}

// SaveLocked persists s when the caller already holds its lock.
func (st *Store) SaveLocked(s *Session) error {
	b, err := json.Marshal(s)
	if err != nil {
		return fmt.Errorf("encode session: %w", err)
	}
	return st.write(s.ID, b)
}

func (st *Store) write(id string, b []byte) error {
	if !ValidID(id) {
		return errors.New("invalid session id")
	}
	tmp, err := os.CreateTemp(st.dir, id+".*.tmp")
	if err != nil {
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmp.Name())
		return err
	}
	return os.Rename(tmp.Name(), filepath.Join(st.dir, id+".json"))
}
