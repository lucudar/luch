# Luch changes to Xray-core

Files here are added to (or replace files of) Xray-core at build time by
`go run ./tools/prepare` (copies the module pinned in `../go.mod` to `.xray/`, puts these
files on top, writes `go.work`). Paths mirror the Xray-core source tree.

They are covered by the Mozilla Public License 2.0, as Xray-core itself
(https://mozilla.org/MPL/2.0/, upstream: https://github.com/XTLS/Xray-core). The rest of
luch-core links Xray-core as a library and is Luch's own code. No GPL code is linked into
luch-core (sing-box stays a separate process).

| File | What and why |
|------|--------------|
| app/proxyman/outbound/luch_replace.go | New. `Manager.ReplaceHandlers`: replace outbound handlers under their tags in one locked step, so a server switch never leaves a moment where a tag is missing (a missing tag falls back to the default handler). |
