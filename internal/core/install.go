package core

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Release locations. Variables so tests can point them at a local server.
var (
	XrayReleaseBase = "https://github.com/XTLS/Xray-core/releases/download"
	XrayLatestAPI   = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
	GeoSiteLatest   = "https://github.com/hydraponique/roscomvpn-geosite/releases/latest/download/geosite.dat"
	GeoIPLatest     = "https://github.com/hydraponique/roscomvpn-geoip/releases/latest/download/geoip.dat"
)

// XrayAssetName is the release zip for an OS/arch.
func XrayAssetName(goos, goarch string) (string, error) {
	switch goos + "/" + goarch {
	case "windows/amd64":
		return "Xray-windows-64.zip", nil
	case "windows/arm64":
		return "Xray-windows-arm64-v8a.zip", nil
	case "windows/386":
		return "Xray-windows-32.zip", nil
	case "linux/amd64":
		return "Xray-linux-64.zip", nil
	case "linux/arm64":
		return "Xray-linux-arm64-v8a.zip", nil
	case "darwin/amd64":
		return "Xray-macos-64.zip", nil
	case "darwin/arm64":
		return "Xray-macos-arm64-v8a.zip", nil
	}
	return "", fmt.Errorf("нет сборки Xray для %s/%s", goos, goarch)
}

// LatestXrayTag asks GitHub for the newest release tag, e.g. "v26.12.22".
func LatestXrayTag(ctx context.Context, hc *http.Client) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, XrayLatestAPI, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", errors.New("GitHub недоступен")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub ответил %s", resp.Status)
	}
	var v struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&v); err != nil {
		return "", err
	}
	if !strings.HasPrefix(v.TagName, "v") {
		return "", fmt.Errorf("странный тег релиза %q", v.TagName)
	}
	return v.TagName, nil
}

// InstallXray downloads the release zip for this OS, checks it against the SHA2-256 in the
// .dgst file published next to it, and replaces the files in dir. The old binary is kept as
// xray.old until the new one answers `version`.
func InstallXray(ctx context.Context, hc *http.Client, tag, dir string) (string, error) {
	asset, err := XrayAssetName(runtime.GOOS, runtime.GOARCH)
	if err != nil {
		return "", err
	}
	base := XrayReleaseBase + "/" + tag + "/" + asset
	dgst, err := fetch(ctx, hc, base+".dgst", 64<<10)
	if err != nil {
		return "", fmt.Errorf("контрольная сумма: %w", err)
	}
	want, err := ParseDgst(dgst)
	if err != nil {
		return "", err
	}
	data, err := fetch(ctx, hc, base, 200<<20)
	if err != nil {
		return "", fmt.Errorf("архив ядра: %w", err)
	}
	if got := sha256.Sum256(data); hex.EncodeToString(got[:]) != want {
		return "", errors.New("архив ядра не совпал с контрольной суммой, установка отменена")
	}
	if err := extractXray(data, dir); err != nil {
		return "", err
	}
	x := &Xray{Dir: dir}
	v, err := x.Version(ctx)
	if err != nil {
		restoreOld(dir)
		return "", fmt.Errorf("новое ядро не запускается, вернул старое: %w", err)
	}
	removeOld(dir)
	return v, nil
}

// ParseDgst reads the "SHA2-256= <hex>" line of an Xray .dgst file.
func ParseDgst(b []byte) (string, error) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && strings.TrimSpace(k) == "SHA2-256" {
			v = strings.ToLower(strings.TrimSpace(v))
			if len(v) == 64 {
				return v, nil
			}
		}
	}
	return "", errors.New("в .dgst нет SHA2-256")
}

// files we take from the release zip
var keep = map[string]bool{"xray": true, "xray.exe": true, "wintun.dll": true, "LICENSE": true, "LICENSE-Wintun": true}

func extractXray(data []byte, dir string) error {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return fmt.Errorf("архив ядра повреждён: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	found := false
	for _, f := range zr.File {
		name := filepath.Base(f.Name)
		if f.FileInfo().IsDir() || !keep[name] {
			continue
		}
		if name == "xray" || name == "xray.exe" {
			found = true
		}
		dst := filepath.Join(dir, name)
		if _, err := os.Stat(dst); err == nil {
			_ = os.Remove(dst + ".old")
			if err := os.Rename(dst, dst+".old"); err != nil {
				return fmt.Errorf("не удалось заменить %s (ядро запущено?): %w", name, err)
			}
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		mode := os.FileMode(0o644)
		if name == "xray" {
			mode = 0o755
		}
		err = writeFile(dst, rc, mode)
		rc.Close()
		if err != nil {
			return err
		}
	}
	if !found {
		return errors.New("в архиве нет xray")
	}
	return nil
}

func restoreOld(dir string) {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if n := e.Name(); strings.HasSuffix(n, ".old") {
			_ = os.Rename(filepath.Join(dir, n), filepath.Join(dir, strings.TrimSuffix(n, ".old")))
		}
	}
}

func removeOld(dir string) {
	ents, _ := os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".old") {
			_ = os.Remove(filepath.Join(dir, e.Name()))
		}
	}
}

// DownloadGeo downloads geoip.dat and geosite.dat for one routing profile into dir.
// Each file is checked against the .sha256 published next to it; when there is none, the
// pair is accepted only if test (e.g. `xray run -test` with this folder) passes on the new
// files. dir is changed only after the checks.
func DownloadGeo(ctx context.Context, hc *http.Client, dir, geoipURL, geositeURL string, test func(stagingDir string) error) error {
	staging := dir + ".new"
	_ = os.RemoveAll(staging)
	if err := os.MkdirAll(staging, 0o755); err != nil {
		return err
	}
	defer os.RemoveAll(staging)
	unchecked := false
	for name, src := range map[string]string{"geosite.dat": geositeURL, "geoip.dat": geoipURL} {
		data, err := fetch(ctx, hc, src, 100<<20)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		sum, err := fetch(ctx, hc, src+".sha256", 4<<10)
		if err == nil {
			want := strings.ToLower(strings.Fields(string(sum) + " x")[0])
			if got := sha256.Sum256(data); len(want) != 64 || hex.EncodeToString(got[:]) != want {
				return fmt.Errorf("%s: не совпал с контрольной суммой", name)
			}
		} else {
			unchecked = true
		}
		if err := writeFile(filepath.Join(staging, name), bytes.NewReader(data), 0o644); err != nil {
			return err
		}
	}
	if test != nil {
		if err := test(staging); err != nil {
			return fmt.Errorf("Xray не принял новые базы: %w", err)
		}
	} else if unchecked {
		return errors.New("у баз нет контрольной суммы и проверить их нечем")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	for _, name := range []string{"geoip.dat", "geosite.dat"} {
		if err := os.Rename(filepath.Join(staging, name), filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	return nil
}

func fetch(ctx context.Context, hc *http.Client, rawURL string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, errors.New("неверный адрес загрузки")
	}
	resp, err := hc.Do(req)
	if err != nil {
		// url.Error repeats the whole URL; a profile's database URL may carry a key.
		var ue *url.Error
		if errors.As(err, &ue) {
			if ue.Timeout() {
				return nil, errors.New("сервер не ответил вовремя")
			}
			return nil, errors.New("нет соединения или ошибка TLS")
		}
		return nil, errors.New("ошибка сети")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ответ %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("файл больше ожидаемого")
	}
	return b, nil
}

// writeFile writes atomically: temp file in the same folder, then rename.
func writeFile(dst string, r io.Reader, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, r); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil && runtime.GOOS != "windows" {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}
