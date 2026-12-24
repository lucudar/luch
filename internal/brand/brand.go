// Package brand holds the product name in one place (CONTRACT.md: the name is temporary).
package brand

const (
	// Name is shown to people.
	Name = "Luch"
	// ID is used for folders, pipes, scheduled tasks and adapter names.
	ID = "luch"
	// CoreVersion is the Xray-core release the client is built and tested against.
	CoreVersion = "v26.12.22"
)

// Version of the client; set at build time with -ldflags "-X luch/internal/brand.Version=...".
var Version = "0.3.2-dev"

// UserAgent is sent when fetching subscriptions. Panels key some behaviour off it.
func UserAgent() string { return Name + "/" + Version }
