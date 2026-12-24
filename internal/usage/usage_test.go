package usage

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestCalendar(t *testing.T) {
	ny, e := time.LoadLocation("America/New_York")
	if e != nil {
		t.Fatal(e)
	}
	for _, date := range []string{"2026-03-08", "2026-11-01"} {
		t.Run(date, func(t *testing.T) {
			b, _ := Open(filepath.Join(t.TempDir(), "u.json"))
			at, _ := time.ParseInLocation("2006-01-02 15:04", date+" 00:01", ny)
			b.Add(1, 2, at.Add(-2*time.Minute))
			b.Add(3, 4, at)
			got := b.Days(3, at.AddDate(0, 0, 1))
			if len(got) != 3 || got[0].Up != 1 || got[1].Up != 3 || got[2].Up != 0 {
				t.Fatal(got)
			}
			if got[0].Day != at.AddDate(0, 0, -1).Format("2006-01-02") {
				t.Fatal(got)
			}
			if e := b.Flush(); e != nil {
				t.Fatal(e)
			}
			b2, e := Open(b.path)
			if e != nil {
				t.Fatal(e)
			}
			if b2.Days(1, at)[0].Down != 4 {
				t.Fatal("not persisted")
			}
			b.Add(1, 1, at.AddDate(0, 0, 1).Add(2*time.Hour))
			if b.Days(1, at.AddDate(0, 0, 1))[0].Up != 1 {
				t.Fatal("DST")
			}
		})
	}
}
func TestCorrupt(t *testing.T) {
	for _, data := range []string{`bad`, `[{"day":"bad","up":1}]`, `[{"day":"2026-01-01","down":-1}]`} {
		p := filepath.Join(t.TempDir(), "u.json")
		_ = os.WriteFile(p, []byte(data), 0600)
		b, e := Open(p)
		if e != nil || len(b.days) != 0 {
			t.Fatal(e, b)
		}
		if _, e = os.Stat(p + ".bad"); e != nil {
			t.Fatal(e)
		}
	}
}
func TestConcurrentRetention(t *testing.T) {
	b, _ := Open(filepath.Join(t.TempDir(), "nested", "u.json"))
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.Local)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				b.Add(1, 2, at)
				_ = b.Days(2, at)
				if j%20 == 0 {
					if e := b.Flush(); e != nil {
						t.Error(e)
					}
				}
			}
		}()
	}
	wg.Wait()
	if b.Days(1, at)[0].Up != 800 {
		t.Fatal(b.Days(1, at))
	}
	b.Add(-1, -1, at)
	if b.Days(1, at)[0].Up != 800 {
		t.Fatal("negative")
	}
	for i := 1; i < 500; i++ {
		b.Add(1, 2, at.AddDate(0, 0, i))
	}
	if len(b.days) != 400 {
		t.Fatal(len(b.days))
	}
	if b.Days(500, at.AddDate(0, 0, 499))[99].Up != 0 {
		t.Fatal("retention")
	}
	if len(b.Days(-1, at)) != 0 {
		t.Fatal("negative days")
	}
	if e := b.Flush(); e != nil {
		t.Fatal(e)
	}
	if e := b.Flush(); e != nil {
		t.Fatal("replace", e)
	}
	if matches, _ := filepath.Glob(filepath.Join(filepath.Dir(b.path), ".usage-*")); len(matches) != 0 {
		t.Fatal(matches)
	}
}
