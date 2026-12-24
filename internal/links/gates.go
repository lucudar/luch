package links

import "luch/internal/model"

// Temporary release-acceptance gate, NOT a format/parser limitation.
// Remove only after official HY1 interoperability proves >=557056 TCP bytes
// in both directions and a 1232-byte UDP echo. Keep the parsed outbound so a
// future verified engine can enable it without losing imported profiles.
func applyProtocolGate(s model.Server) model.Server {
	if s.Core == "singbox" && s.Protocol == "hysteria" && s.Unsupported == "" {
		s.Unsupported = "Hysteria 1: поддержка временно отключена до проверки передачи больших пакетов"
	}
	return s
}
