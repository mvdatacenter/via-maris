package main

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// A module path or version holds no tab or newline, so a snapshot line
// splits on its first tab.
const goSnapshotHeader = "via-maris go index snapshot v1"

const snapshotEvery = 10 * time.Minute

// The snapshot is written to a temporary file and renamed into place, so a
// reader finds the previous snapshot or this one whole, never part of one.
func (ix *goIndex) writeSnapshot() error {
	dir, name := filepath.Split(ix.snapshot)
	tmp, err := os.CreateTemp(dir, name+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	zw := gzip.NewWriter(tmp)
	w := bufio.NewWriter(zw)
	ix.mu.RLock()
	fmt.Fprintf(w, "%s %s %s\n", goSnapshotHeader, ix.since.UTC().Format(time.RFC3339Nano), ix.last.UTC().Format(time.RFC3339Nano))
	for k, t := range ix.seen {
		w.WriteString(strconv.FormatInt(t.UnixNano(), 10))
		w.WriteByte('\t')
		w.WriteString(k)
		w.WriteByte('\n')
	}
	ix.mu.RUnlock()
	for _, err := range []error{w.Flush(), zw.Close(), tmp.Sync(), tmp.Close()} {
		if err != nil {
			tmp.Close()
			return err
		}
	}
	return os.Rename(tmp.Name(), ix.snapshot)
}

func (ix *goIndex) restore() (bool, error) {
	f, err := os.Open(ix.snapshot)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return false, err
	}
	sc := bufio.NewScanner(zr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	if !sc.Scan() {
		return false, fmt.Errorf("%s: no header: %v", ix.snapshot, sc.Err())
	}
	head, ok := strings.CutPrefix(sc.Text(), goSnapshotHeader+" ")
	sinceText, lastText, ok2 := strings.Cut(head, " ")
	if !ok || !ok2 {
		return false, fmt.Errorf("%s: not a Go index snapshot", ix.snapshot)
	}
	since, err := time.Parse(time.RFC3339Nano, sinceText)
	if err != nil {
		return false, fmt.Errorf("%s: %w", ix.snapshot, err)
	}
	last, err := time.Parse(time.RFC3339Nano, lastText)
	if err != nil {
		return false, fmt.Errorf("%s: %w", ix.snapshot, err)
	}
	ix.mu.RLock()
	start := ix.since
	ix.mu.RUnlock()
	if since.After(start) || !last.After(start) || last.After(time.Now().Add(time.Minute)) {
		return false, nil
	}
	seen := map[string]time.Time{}
	for sc.Scan() {
		ns, k, ok := strings.Cut(sc.Text(), "\t")
		n, err := strconv.ParseInt(ns, 10, 64)
		if !ok || err != nil || k == "" {
			return false, fmt.Errorf("%s: malformed line %q", ix.snapshot, sc.Text())
		}
		if t := time.Unix(0, n); !t.Before(start) {
			seen[k] = t
		}
	}
	// The gzip reader checks the trailer at the end, so a file cut short
	// fails here.
	if err := sc.Err(); err != nil {
		return false, fmt.Errorf("%s: %w", ix.snapshot, err)
	}
	ix.mu.Lock()
	ix.seen, ix.last = seen, last
	ix.mu.Unlock()
	return true, nil
}
