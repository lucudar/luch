// Command wincheck proves on a real Windows machine (GitHub Actions windows-latest, which
// runs elevated) what Linux and Wine cannot: scheduled tasks via schtasks, TUN through
// Wintun with routes, DNS, IPv6 and WFP, the kill switch, the system proxy and the WebView2
// window. It drives the real engine (internal/app with the real cores) against its own test
// servers on this machine; nothing foreign is contacted except public test targets reached
// through those servers.
//
//	wincheck -step schtasks|proxy|tun-xray|tun-singbox|window|cleanup -core DIR -out DIR [-exe Luch.exe]
//
// Each step writes <out>/<step>.log and <out>/results.jsonl (one line per check: pass, fail
// or skip with the reason) and exits 1 if a check failed. A hard deadline per step always
// disconnects and removes what it set up.
package main
