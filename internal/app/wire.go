package app

import (
	"luch/internal/links"
	"luch/internal/model"
	"luch/internal/routing"
	"luch/internal/subs"
	"luch/internal/xrayconf"
)

// RealDeps wires the packages of the "Подписки и конфиг" stream.
func RealDeps() Deps {
	return Deps{
		Fetch: subs.Fetch,
		Parse: links.Parse,
		Build: func(in BuildInput) ([]byte, error) {
			return xrayconf.Build(xrayconf.Input{
				Server: in.Server, Settings: in.Settings, Profile: in.Profile,
				SocksPort: in.SocksPort, HTTPPort: in.HTTPPort, User: in.User, Pass: in.Pass,
				APIPort: in.APIPort, GeoDir: in.GeoDir, TunName: in.TunName, LogPath: in.LogPath, ServerIP: in.ServerIP, ServerIPs: in.ServerIPs,
			})
		},
		BuiltInProfile: routing.BuiltIn,
		ParseProfile:   routing.Parse,
		GeoURLs: func(p model.RoutingProfile) (GeoURLs, error) {
			r, err := routing.Compile(p)
			if err != nil {
				return GeoURLs{}, err
			}
			return GeoURLs{GeoIP: r.GeoIPURL, GeoSite: r.GeoSiteURL}, nil
		},
	}
}
