package app

import (
	"context"

	"luch/internal/model"
)

// BuildInput mirrors xrayconf.Input (CONTRACT.md) so the real builder plugs in field by field.
type BuildInput struct {
	Server    model.Server
	Settings  model.Settings
	Profile   model.RoutingProfile
	SocksPort int
	HTTPPort  int
	User      string
	Pass      string
	APIPort   int
	GeoDir    string // "" = no geo databases yet
	TunName   string // "" = proxy mode
	LogPath   string
	ServerIP  string // sing-box server resolved before TUN (bypass rule)
}

// GeoURLs is where a profile's databases come from.
type GeoURLs struct{ GeoIP, GeoSite string }

// Deps are the parts owned by the "Подписки и конфиг" stream. wire.go fills them with the
// real packages; tests may replace them.
type Deps struct {
	Fetch          func(ctx context.Context, sub model.Subscription, hwid string) (model.Subscription, []model.Server, []model.RoutingProfile, error)
	Parse          func(text string) ([]model.Server, error)
	Build          func(in BuildInput) ([]byte, error)
	BuiltInProfile func() model.RoutingProfile
	ParseProfile   func(text string) (model.RoutingProfile, error)
	GeoURLs        func(p model.RoutingProfile) (GeoURLs, error)
}
