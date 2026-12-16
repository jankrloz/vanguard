package history

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	shareddomain "github.com/jankrloz/vanguard/src/shared/domain"
)

type Entry = shareddomain.HistoryEntry

func LogPath() string {
	if dir := os.Getenv("VANGUARD_STATE_DIR"); dir != "" {
		return filepath.Join(dir, "history.jsonl")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".local", "state", "vanguard", "history.jsonl")
}

func Append(entry Entry) error {
	path := LogPath()
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}

	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()

	if entry.Timestamp.IsZero() {
		entry.Timestamp = time.Now()
	}

	data, err := json.Marshal(entry)
	if err != nil {
		return err
	}

	_, err = f.Write(append(data, '\n'))
	return err
}

func ReadRecent(limit int) ([]Entry, error) {
	path := LogPath()
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return []Entry{}, nil
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var entries []Entry
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err == nil {
			entries = append(entries, e)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}

	// Reverse to show newest first
	for i, j := 0, len(entries)-1; i < j; i, j = i+1, j-1 {
		entries[i], entries[j] = entries[j], entries[i]
	}

	if limit > 0 && len(entries) > limit {
		entries = entries[:limit]
	}

	return entries, nil
}

// JSONLStore implements shareddomain.HistoryRepository backed by history.jsonl.
type JSONLStore struct{}

func NewJSONLStore() *JSONLStore {
	return &JSONLStore{}
}

func (s *JSONLStore) Append(entry shareddomain.HistoryEntry) error {
	return Append(entry)
}

func (s *JSONLStore) ReadRecent(limit int) ([]shareddomain.HistoryEntry, error) {
	return ReadRecent(limit)
}
