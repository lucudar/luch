package app

import (
	"strings"
	"unicode/utf8"

	"luch/internal/model"
)

// withCountry fills Server.Country from the emoji flag that subscriptions put in server
// names ("🇳🇱 Амстердам") and takes the flag out of the name: Windows has no emoji flags
// and shows them as two letters, while the interface draws its own round flag from
// Country. A name without a flag keeps Country empty (the interface shows a globe).
func withCountry(servers []model.Server) {
	for i := range servers {
		if servers[i].Country != "" {
			continue
		}
		cc, name := flagCountry(servers[i].Name)
		if cc == "" {
			continue
		}
		servers[i].Country = cc
		if name != "" {
			servers[i].Name = name
		}
	}
}

const riA = 0x1F1E6 // REGIONAL INDICATOR SYMBOL LETTER A

// flagCountry finds the first flag (two regional indicators) and returns its ISO code
// and the name without it.
func flagCountry(name string) (string, string) {
	for i, r := range name {
		if r < riA || r > riA+25 {
			continue
		}
		r2, n := utf8.DecodeRuneInString(name[i+utf8.RuneLen(r):])
		if r2 < riA || r2 > riA+25 {
			return "", name
		}
		cc := string(rune('A'+r-riA)) + string(rune('A'+r2-riA))
		rest := name[:i] + name[i+utf8.RuneLen(r)+n:]
		rest = strings.Join(strings.Fields(rest), " ")
		rest = strings.Trim(rest, " |·-–—:,")
		rest = strings.TrimSpace(rest)
		return cc, rest
	}
	return "", name
}
