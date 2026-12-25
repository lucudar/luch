// Package model holds the types shared by every part of the client.
// Fields may be added; existing ones keep their names and meaning (see CONTRACT.md).
package model

import "encoding/json"

type Subscription struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	URL         string   `json:"url"`
	UserAgent   string   `json:"userAgent"`
	UpdateHours int      `json:"updateHours"`
	UpdatedAt   int64    `json:"updatedAt"` // unix seconds
	Used        int64    `json:"used"`      // bytes
	Total       int64    `json:"total"`     // bytes, 0 = unlimited
	ExpiresAt   int64    `json:"expiresAt"` // unix seconds, 0 = never
	SupportURL  string   `json:"supportURL"`
	WebURL      string   `json:"webURL"`
	Announce    string   `json:"announce"`
	LastError   string   `json:"lastError"`
	ServerIDs   []string `json:"serverIDs"`
}

type Server struct {
	ID          string          `json:"id"`
	SubID       string          `json:"subID"`
	Name        string          `json:"name"`
	Country     string          `json:"country"`
	Protocol    string          `json:"protocol"`
	Transport   string          `json:"transport"`
	Security    string          `json:"security"`
	Address     string          `json:"address"`
	Port        int             `json:"port"`
	Outbound    json.RawMessage `json:"outbound,omitempty"`   // Xray outbound
	FullConfig  json.RawMessage `json:"fullConfig,omitempty"` // full Xray config from the subscription
	Unsupported string          `json:"unsupported"`          // reason, empty when supported
	// Core is the engine that runs this server: "xray" (default when empty) or "singbox".
	Core string `json:"core,omitempty"`
	// SingBox is the sing-box outbound for servers with Core == "singbox".
	SingBox json.RawMessage `json:"singbox,omitempty"`
	// Notes are short plain remarks about the server from the parser (e.g. ignored options).
	Notes []string `json:"notes,omitempty"`
}

const (
	CoreXray    = "xray"
	CoreSingbox = "singbox"
)

const (
	ProbeOK      = "ok"
	ProbeSlow    = "slow"
	ProbeFrozen  = "frozen"
	ProbeBlocked = "blocked"
	ProbeDown    = "down"
	ProbeUnknown = "unknown"
)

type Probe struct {
	ServerID    string `json:"serverID"`
	State       string `json:"state"`
	ConnectMs   int    `json:"connectMs"`
	FirstByteMs int    `json:"firstByteMs"`
	Bytes       int64  `json:"bytes"`
	Kbps        int    `json:"kbps"`
	At          int64  `json:"at"` // unix seconds
	Reason      string `json:"reason"`
	// Fragment is true when the server only works with TLS ClientHello fragmentation on
	// this network (plain was frozen or blocked). Settings.Fragment "auto" then uses it.
	Fragment bool `json:"fragment"`
}

type RoutingProfile struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	SourceURL string          `json:"sourceURL"`
	Raw       json.RawMessage `json:"raw"` // Happ/INCY profile format
	BuiltIn   bool            `json:"builtIn"`
}

type AppRule struct {
	Process string `json:"process"`
	Action  string `json:"action"` // proxy|direct|block
}

// SiteRule sends one domain, IP or CIDR through the VPN, directly, or blocks it.
type SiteRule struct {
	Value  string `json:"value"`
	Action string `json:"action"` // proxy|direct|block
}

type Settings struct {
	Mode        string    `json:"mode"` // tun|proxy
	ProfileID   string    `json:"profileID"`
	ServerID    string    `json:"serverID"` // "" = auto
	AppRules    []AppRule `json:"appRules"`
	KillSwitch  bool      `json:"killSwitch"`
	AutoStart   bool      `json:"autoStart"`
	AutoConnect bool      `json:"autoConnect"`
	SendHWID    bool      `json:"sendHWID"`
	Fingerprint string    `json:"fingerprint"`
	Fragment    string    `json:"fragment"` // off|auto|on
	Theme       string    `json:"theme"`
	// 0.3.0
	SiteRules   []SiteRule `json:"siteRules"`
	Favorites   []string   `json:"favorites"`   // server IDs
	HyUpMbps    int        `json:"hyUpMbps"`    // Hysteria bandwidth hint, 0 = auto (no Brutal)
	HyDownMbps  int        `json:"hyDownMbps"`  // 0 = auto
	RunAsAdmin  bool       `json:"runAsAdmin"`  // always start elevated (scheduled task)
	HandleLinks bool       `json:"handleLinks"` // register happ:// incy:// luch:// links from the browser
	Notify      bool       `json:"notify"`      // desktop notification on server switch
	// Engine is the core that carries the connection: "" or "xray" = xray.exe, a new
	// process for every start and switch (up to 0.3.4); "luch" = luch-core.exe, our own
	// core on the Xray library that keeps the TUN adapter, DNS and process for the whole
	// session and applies server and route changes in place.
	Engine string `json:"engine"`
}

const (
	StateOff        = "off"
	StateConnecting = "connecting"
	StateOn         = "on"
	StateSwitching  = "switching"
	StateError      = "error"
)

type Status struct {
	State     string `json:"state"`
	ServerID  string `json:"serverID"`
	Since     int64  `json:"since"` // unix seconds
	Up        int64  `json:"up"`    // bytes per second
	Down      int64  `json:"down"`  // bytes per second
	UpTotal   int64  `json:"upTotal"`
	DownTotal int64  `json:"downTotal"`
	Error     string `json:"error"`
	Step      string `json:"step"`
	// NetBlocked is true while the kill switch holds the network closed after a failure.
	NetBlocked bool `json:"netBlocked"`
	// Notice is a plain, non-error note for the person, e.g. routing databases are not loaded yet.
	Notice string `json:"notice"`
	// NeedAdmin is true when TUN is chosen but the process is not elevated: a question to
	// the person (restart as administrator), not an error.
	NeedAdmin bool `json:"needAdmin"`
}

// SiteCheck is the result of opening one well-known site through the current server.
type SiteCheck struct {
	Name   string `json:"name"`
	Host   string `json:"host"`
	State  string `json:"state"` // ok|slow|blocked|down
	Ms     int    `json:"ms"`
	Reason string `json:"reason"`
}

// UsageDay is traffic through the VPN for one local calendar day.
type UsageDay struct {
	Day  string `json:"day"` // "2026-12-24"
	Up   int64  `json:"up"`
	Down int64  `json:"down"`
}

// ImportRequest is a link that arrived from outside (browser, second instance) and waits
// for the person's consent; nothing is added before ConfirmImport(id, true).
type ImportRequest struct {
	ID   string `json:"id"`
	Kind string `json:"kind"` // subscription|server|profile
	Host string `json:"host"` // host part only, never the full URL
}

// CoreInfo describes one installed proxy core for the settings screen.
type CoreInfo struct {
	Name      string `json:"name"`      // xray|singbox
	Version   string `json:"version"`   // "" = not found
	License   string `json:"license"`   // MPL-2.0|GPL-3.0
	SourceURL string `json:"sourceURL"` // source of exactly this version
}
