package core

import (
	"os"
	"sync"
	"time"
)

// Asking a core for its version starts a process (about 7 ms for Xray, measured). The
// answer is kept until the binary file changes (size or time), e.g. after UpdateCore.
type versionKey struct {
	path string
	size int64
	mod  time.Time
}

var (
	vcacheMu sync.Mutex
	vcache   = map[versionKey]string{}
)

func cachedVersion(path string, fi os.FileInfo) (string, bool) {
	vcacheMu.Lock()
	defer vcacheMu.Unlock()
	v, ok := vcache[versionKey{path, fi.Size(), fi.ModTime()}]
	return v, ok
}

func storeVersion(path string, fi os.FileInfo, v string) {
	vcacheMu.Lock()
	defer vcacheMu.Unlock()
	vcache[versionKey{path, fi.Size(), fi.ModTime()}] = v
}
