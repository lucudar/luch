// Package usage keeps bounded, concurrency-safe traffic totals by local calendar date.
package usage

import (
	"encoding/json"
	"luch/internal/model"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type Book struct {
	mu    sync.Mutex
	flush sync.Mutex
	path  string
	days  map[string]model.UsageDay
}

// Open never blocks app startup on a missing, unreadable or corrupt history.
// Corrupt content is renamed to path+".bad" when permissions allow it.
func Open(path string) (*Book, error) {
	b := &Book{path: path, days: make(map[string]model.UsageDay)}
	data, e := os.ReadFile(path)
	if e != nil {
		return b, nil
	}
	var days []model.UsageDay
	valid := json.Unmarshal(data, &days) == nil
	for _, d := range days {
		_, e := time.Parse("2006-01-02", d.Day)
		if e != nil || d.Up < 0 || d.Down < 0 {
			valid = false
		}
	}
	if !valid {
		_ = os.Rename(path, path+".bad")
		return b, nil
	}
	for _, d := range days {
		b.days[d.Day] = d
	}
	b.prune()
	return b, nil
}
func sat(a, b int64) int64 {
	if b <= 0 {
		return a
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

// Add ignores negative increments. at's location defines the local calendar date.
func (b *Book) Add(up, down int64, at time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	key := at.Format("2006-01-02")
	d, exists := b.days[key]
	d.Day = key
	d.Up = sat(d.Up, up)
	d.Down = sat(d.Down, down)
	b.days[key] = d
	if !exists {
		b.prune()
	}
}
func (b *Book) prune() {
	if len(b.days) <= 400 {
		return
	}
	keys := make([]string, 0, len(b.days))
	for k := range b.days {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys[:len(keys)-400] {
		delete(b.days, k)
	}
}

// Days returns exactly n dates, oldest first, including zeros; n<=0 returns an empty slice.
func (b *Book) Days(n int, now time.Time) []model.UsageDay {
	if n < 0 {
		n = 0
	}
	out := make([]model.UsageDay, n)
	b.mu.Lock()
	defer b.mu.Unlock()
	// Calendar arithmetic (not 24-hour subtraction) handles DST.
	for i := range out {
		key := now.AddDate(0, 0, i-n+1).Format("2006-01-02")
		out[i] = b.days[key]
		out[i].Day = key
	}
	return out
}

// Flush serializes writers and atomically replaces history with a private JSON snapshot.
// Add is not blocked by filesystem I/O.
func (b *Book) Flush() error {
	b.flush.Lock()
	defer b.flush.Unlock()
	b.mu.Lock()
	days := make([]model.UsageDay, 0, len(b.days))
	for _, d := range b.days {
		days = append(days, d)
	}
	b.mu.Unlock()
	sort.Slice(days, func(i, j int) bool { return days[i].Day < days[j].Day })
	data, e := json.Marshal(days)
	if e != nil {
		return e
	}
	dir := filepath.Dir(b.path)
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".usage-*")
	if e != nil {
		return e
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, e = f.Write(data); e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(tmp, b.path)
}
