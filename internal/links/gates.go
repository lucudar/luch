package links

import "luch/internal/model"

// Release gates are NOT format/parser limitations. Keep the parsed outbound
// and endpoint so imported profiles remain visible.
// Naive needs the companion Cronet library, which this build does not ship.
func applyProtocolGate(s model.Server) model.Server {
	if s.Core == "singbox" && s.Protocol == "naive" && s.Unsupported == "" {
		s.Unsupported = "Naive в этой сборке не поддерживается"
	}
	return s
}
