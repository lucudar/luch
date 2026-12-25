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
| proxy/tun/udp_fullcone.go | Changed copy of upstream (header says what changed). Upstream keys a UDP flow by the source alone: a packet from a reused source port to a new destination joined the first destination's flow and its route (direct/DNS/block), a possible way around the VPN. Now a new destination joins a flow of the same source only when routing sends it the same way (same outbound, same routing generation): full-cone NAT within one route, a separate flow for another route. |
| proxy/tun/luch_udp_route.go | New. `SetUDPRoute`, `NextUDPGeneration`: the route function luch-core gives the TUN (one instance per process). Without it: upstream behaviour. |
| proxy/tun/luch_udp_route_test.go | New. Same route shares one flow; direct->proxy and proxy->DNS from one port get their own flows; reply from a third address; generations; upstream behaviour without a route function. |
| common/net/luch_local.go | New. `ResetLocalIPCache`: IsLocal keeps this computer's addresses for a minute; read before the TUN got its address, per-app rules miss TUN connections. luch-core resets it after start and every change. |
| common/net/luch_local_test.go | New. Test (Linux, root: adds a dummy interface). |
