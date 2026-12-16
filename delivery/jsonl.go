package delivery

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	hostmonitor "github.com/Ceburu-Systems-Inc/ceburu-host-monitor"
)

type JSONL struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	maxFiles int
	file     interface {
		Write([]byte) (int, error)
		Sync() error
		Close() error
	}
	size   int64
	closed bool
	// After an I/O error the file is closed and reopened after a backoff (1 s doubling to 1 min),
	// so a full disk or a locked file pauses output instead of ending it.
	retryAt time.Time
	backoff time.Duration
	torn    bool // the failed write left a partial line; the next write starts a fresh one
	stats   JSONLStats
}

// JSONLStats are cumulative; the agent reports them as self-health.
type JSONLStats struct {
	Written     uint64 `json:"written"`
	WriteErrors uint64 `json:"write_errors"`
	LastError   string `json:"last_error,omitempty"`
}

func (j *JSONL) Stats() JSONLStats {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.stats
}

// maxFiles includes the current file; numbered backups are oldest at the highest number.
func NewJSONL(path string, maxBytes int64, maxFiles int) (*JSONL, error) {
	if path == "" || maxBytes < 256 || maxBytes > 1<<40 || maxFiles < 1 || maxFiles > 10000 {
		return nil, errors.New("JSONL requires a path, 256B..1TiB rotation size, and 1..10000 files")
	}
	if err := rejectSymlinks(path); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	j := &JSONL{path: path, maxBytes: maxBytes, maxFiles: maxFiles}
	if err := j.open(); err != nil {
		return nil, err
	}
	return j, nil
}

func (j *JSONL) open() error {
	if err := rejectSymlinks(j.path); err != nil {
		return err
	}
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		f.Close()
		return err
	}
	named, err := os.Lstat(j.path)
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(info, named) || named.Mode()&os.ModeSymlink != 0 {
		f.Close()
		return errors.New("JSONL output must be a regular file")
	}
	j.file = f
	j.size = info.Size()
	return nil
}

func (j *JSONL) Write(ctx context.Context, b hostmonitor.Batch) (err error) {
	if err := ctx.Err(); err != nil {
		return err
	}
	limit := j.maxBytes - 1
	if limit > largestBatchBytes {
		limit = largestBatchBytes
	}
	data, err := encodeBatch(b, int(limit))
	if err != nil {
		return err
	}
	data = append(data, '\n')
	j.mu.Lock()
	defer j.mu.Unlock()
	if err = ctx.Err(); err != nil {
		return err
	}
	if j.closed {
		return errors.New("JSONL writer closed")
	}
	if j.file == nil {
		if time.Now().Before(j.retryAt) {
			return errors.New("JSONL output paused after an I/O error; retrying shortly")
		}
		if err = j.open(); err != nil {
			j.failed(err)
			return err
		}
	}
	if j.torn {
		data = append([]byte{'\n'}, data...)
	}
	defer func() {
		if err != nil {
			j.failed(err)
		}
	}()
	if j.size+int64(len(data)) > j.maxBytes {
		if err = j.rotate(); err != nil {
			return err
		}
		data = bytes.TrimPrefix(data, []byte{'\n'}) // a fresh file needs no separator
	}
	n, err := j.file.Write(data)
	j.size += int64(n)
	if err == nil && n != len(data) {
		err = errors.New("short JSONL write")
	}
	if err != nil {
		j.torn = n > 0
		return err
	}
	if err = j.file.Sync(); err != nil {
		return err
	}
	j.torn, j.backoff = false, 0
	j.stats.Written++
	return nil
}

// failed closes the file and schedules the reopen. Called with j.mu held.
func (j *JSONL) failed(err error) {
	if j.file != nil {
		_ = j.file.Close()
		j.file = nil
	}
	j.backoff = min(max(2*j.backoff, time.Second), time.Minute)
	j.retryAt = time.Now().Add(j.backoff)
	j.stats.WriteErrors++
	j.stats.LastError = err.Error()
}

func (j *JSONL) rotate() error {
	if err := j.file.Close(); err != nil {
		return err
	}
	j.file = nil
	for i := 0; i < j.maxFiles; i++ {
		p := j.path
		if i > 0 {
			p += "." + strconv.Itoa(i)
		}
		if err := rejectSymlinks(p); err != nil {
			return err
		}
	}
	oldest := j.path
	if j.maxFiles > 1 {
		oldest += "." + strconv.Itoa(j.maxFiles-1)
	}
	if err := os.Remove(oldest); err != nil && !os.IsNotExist(err) {
		return err
	}
	for i := j.maxFiles - 2; i >= 0; i-- {
		src := j.path
		if i > 0 {
			src += "." + strconv.Itoa(i)
		}
		if err := os.Rename(src, j.path+"."+strconv.Itoa(i+1)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("rotate JSONL: %w", err)
		}
	}
	return j.open()
}

func (j *JSONL) Close() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.closed {
		return nil
	}
	j.closed = true
	if j.file == nil {
		return nil
	}
	return j.file.Close()
}
