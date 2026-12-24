package subs

import (
	"errors"
	"strings"

	"luch/internal/brand"
)

// ClientForUserAgent identifies the explicit subscription-format choice.
// Unrecognized custom values must not be rewritten during a normal refresh.
func ClientForUserAgent(ua string) string {
	switch {
	case ua == "", strings.HasPrefix(ua, brand.Name+"/"):
		return "luch"
	case strings.HasPrefix(ua, "Happ/"):
		return "happ"
	default:
		return "custom"
	}
}

// UserAgentForClient returns the UA for an explicit human format choice.
// It does not fetch, persist or silently migrate an existing custom User-Agent.
func UserAgentForClient(client string) (string, error) {
	switch client {
	case "luch":
		return brand.UserAgent(), nil
	case "happ":
		// This is a compatibility threshold, not a claim about the installed
		// Happ release: Marzban's subscription handler selects JSON at >=1.63.1.
		// Remnawave also requires the anchored, case-sensitive /^Happ\// prefix.
		// https://github.com/Gozargah/Marzban/blob/7f396db3e703d71a28060bc9ce4a532ec64cb1f4/app/routers/subscription.py#L101-L126
		return "Happ/1.63.1 (compatible; " + brand.UserAgent() + ")", nil
	default:
		return "", errors.New("Неизвестный формат получения подписки")
	}
}
