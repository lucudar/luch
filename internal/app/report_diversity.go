package app

import (
	"fmt"
	"net/netip"
	"strings"
	"time"

	"luch/internal/model"
	"luch/internal/prober"
)

type reportDiversityCounts struct {
	servers, tcp, udp, passing, unresolved, unresolvedPassing, cached, stale int
	ips, v4, v6                                                              map[netip.Addr]struct{}
	v4p24, v4p16, v6p48, v6p32, passing16, passing48, passing32              map[netip.Prefix]struct{}
}

// reportDiversity reads snapshots only. It never warms or refreshes the resolver.
func (a *App) reportDiversity(netID string) string {
	a.mu.Lock()
	servers := append([]model.Server(nil), a.st.Servers...)
	probes := make(map[string]model.Probe, len(a.st.Probes[netID]))
	for id, p := range a.st.Probes[netID] {
		probes[id] = p
	}
	a.mu.Unlock()
	cached := map[string]resolved{}
	a.resolve.mu.Lock()
	// An old/unknown network's cache must not masquerade as current-network data.
	if knownNet(netID) && a.resolve.netID == netID {
		for host, ip := range a.resolve.cache {
			host = normHost(host)
			old, exists := cached[host]
			if !exists || ip.at.After(old.at) || (ip.at.Equal(old.at) && ip.ip < old.ip) {
				cached[host] = ip
			}
		}
	}
	a.resolve.mu.Unlock()
	return countReportDiversity(servers, probes, cached, time.Now()).text()
}

func countReportDiversity(servers []model.Server, probes map[string]model.Probe, cached map[string]resolved, now time.Time) reportDiversityCounts {
	d := reportDiversityCounts{
		ips: map[netip.Addr]struct{}{}, v4: map[netip.Addr]struct{}{}, v6: map[netip.Addr]struct{}{},
		v4p24: map[netip.Prefix]struct{}{}, v4p16: map[netip.Prefix]struct{}{},
		v6p48: map[netip.Prefix]struct{}{}, v6p32: map[netip.Prefix]struct{}{},
		passing16: map[netip.Prefix]struct{}{}, passing48: map[netip.Prefix]struct{}{}, passing32: map[netip.Prefix]struct{}{},
	}
	for _, s := range servers {
		if s.SubID == "" || s.SubID == ManualSubID {
			continue
		}
		d.servers++
		if reportUDPTransport(s) {
			d.udp++
		} else {
			d.tcp++
		}
		passing := prober.Usable(probes[s.ID].State)
		if passing {
			d.passing++
		}
		host := normHost(s.Address)
		ip, err := netip.ParseAddr(host)
		fromCache := err != nil
		var v resolved
		if fromCache {
			v = cached[host]
			ip, err = netip.ParseAddr(v.ip)
		}
		if err != nil || !ip.IsValid() || ip.IsUnspecified() {
			d.unresolved++
			if passing {
				d.unresolvedPassing++
			}
			continue
		}
		ip = ip.Unmap().WithZone("")
		if fromCache {
			d.cached++
			if v.stale || now.Sub(v.at) > resolveTTL {
				d.stale++
			}
		}
		d.ips[ip] = struct{}{}
		if ip.Is4() {
			d.v4[ip] = struct{}{}
			d.v4p24[netip.PrefixFrom(ip, 24).Masked()] = struct{}{}
			p16 := netip.PrefixFrom(ip, 16).Masked()
			d.v4p16[p16] = struct{}{}
			if passing {
				d.passing16[p16] = struct{}{}
			}
		} else {
			d.v6[ip] = struct{}{}
			p48, p32 := netip.PrefixFrom(ip, 48).Masked(), netip.PrefixFrom(ip, 32).Masked()
			d.v6p48[p48], d.v6p32[p32] = struct{}{}, struct{}{}
			if passing {
				d.passing48[p48], d.passing32[p32] = struct{}{}, struct{}{}
			}
		}
	}
	return d
}

func reportUDPTransport(s model.Server) bool {
	for _, v := range []string{s.Protocol, s.Transport} {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "hysteria", "hysteria1", "hysteria2", "hy1", "hy2", "tuic", "quic", "wireguard":
			return true
		}
	}
	return false
}

func (d reportDiversityCounts) text() string {
	var b strings.Builder
	b.WriteString("\nРазнообразие серверов (только числа; из подписок, без добавленных вручную):\n")
	fmt.Fprintf(&b, "Серверов: %d; TCP-транспорт: %d; UDP-транспорт: %d\n", d.servers, d.tcp, d.udp)
	fmt.Fprintf(&b, "Различных известных IP: %d; IPv4: %d; IPv6: %d\n", len(d.ips), len(d.v4), len(d.v6))
	fmt.Fprintf(&b, "Различных IPv4 /24: %d; IPv4 /16: %d\n", len(d.v4p24), len(d.v4p16))
	if len(d.v6) > 0 {
		fmt.Fprintf(&b, "Различных IPv6 /48: %d; IPv6 /32: %d\n", len(d.v6p48), len(d.v6p32))
	}
	fmt.Fprintf(&b, "Проходят реальную пробу в текущей сети (ok/slow): %d; различных IPv4 /16 среди них: %d\n", d.passing, len(d.passing16))
	if len(d.v6) > 0 {
		fmt.Fprintf(&b, "Среди проходящих: различных IPv6 /48: %d; IPv6 /32: %d\n", len(d.passing48), len(d.passing32))
	}
	fmt.Fprintf(&b, "Серверов с IP из сохранённого кэша этой сети: %d; из них с устаревшим IP: %d\n", d.cached, d.stale)
	fmt.Fprintf(&b, "Не удалось учесть IP серверов: %d; из них проходящих пробу: %d\n", d.unresolved, d.unresolvedPassing)
	b.WriteString("Для домена учтён только уже сохранённый IP, не весь набор DNS. Новых DNS/geo/ASN-запросов для сводки нет.\n")
	b.WriteString("TCP/UDP определены по протоколу и транспорту конфигурации; это не измерение маршрута пакетов.\n")
	b.WriteString("/16 — приближение: разные /16 могут принадлежать одному хостеру, одинаковые — разным\n")
	return b.String()
}
