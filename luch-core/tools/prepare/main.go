// Command prepare sets up the patched Xray-core that luch-core builds against: it copies
// the pinned module (go.mod) to .xray/, adds Luch's files from _xray/ on top (MPL-2.0, see
// xray/README.md) and writes go.work, which points the build at .xray. Both are generated
// (git-ignored). Run from luch-core before building or testing:
//
//	go run ./tools/prepare && go build -o luch-core.exe .
//
// It prints the SHA-256 of every Luch file it added, so a build log shows exactly what
// differs from upstream Xray.
package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

func main() {
	_ = os.Remove("go.work")
	_ = os.Remove("go.work.sum")
	if out, err := exec.Command("go", "mod", "download", "github.com/xtls/xray-core").CombinedOutput(); err != nil {
		fail("go mod download: %v\n%s", err, out)
	}
	b, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}|{{.Version}}", "github.com/xtls/xray-core").Output()
	if err != nil {
		fail("go list xray-core: %v", err)
	}
	modDir, ver, _ := strings.Cut(strings.TrimSpace(string(b)), "|")
	if modDir == "" {
		fail("xray-core module not found")
	}
	dst, _ := filepath.Abs(".xray")
	if err := os.RemoveAll(dst); err != nil {
		fail("%v", err)
	}
	n := 0
	err = filepath.WalkDir(modDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(modDir, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		n++
		return copyFile(p, filepath.Join(dst, rel))
	})
	if err != nil {
		fail("copy: %v", err)
	}
	src, _ := filepath.Abs("_xray")
	added := 0
	err = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if err := copyFile(p, filepath.Join(dst, rel)); err != nil {
			return err
		}
		data, _ := os.ReadFile(p)
		fmt.Printf("luch file %s sha256 %x\n", filepath.ToSlash(rel), sha256.Sum256(data))
		added++
		return nil
	})
	if err != nil {
		fail("patch: %v", err)
	}
	work := "go 1.27\n\nuse .\n\nreplace github.com/xtls/xray-core => ./.xray\n"
	if err := os.WriteFile("go.work", []byte(work), 0o644); err != nil {
		fail("%v", err)
	}
	fmt.Printf("prepare: Xray-core %s (%d files) + %d Luch file(s) in .xray, go.work written\n", ver, n, added)
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, "prepare: "+f+"\n", a...)
	os.Exit(1)
}
