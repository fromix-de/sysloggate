package syslogconf

import (
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/fromix-de/libgate/gatectl"
	"github.com/fromix-de/sysloggate/internal/store"
)

// Outgoing returns the destinations syslog-ng connects to, for the packet
// filter. A target with a name opens its port for every address: syslog-ng
// resolves the name itself, and the address can change. Without a target the
// port is open to nobody.
func Outgoing(policy store.Policy) gatectl.Target {
	var out gatectl.Target
	var ports []int
	for _, target := range policy.Targets {
		address, err := netip.ParseAddr(target.Host)
		switch {
		case err != nil:
			out.Any = true
		case address.IsLoopback(): // not filtered
			continue
		default:
			out.Hosts = append(out.Hosts, address.String())
		}
		ports = append(ports, target.Port)
	}
	if out.Ports = portList(ports); out.Ports == "" {
		out.Ports = "514"
	}
	if out.Any {
		out.Hosts = nil
	}
	slices.Sort(out.Hosts)
	out.Hosts = slices.Compact(out.Hosts)
	return out
}

// Listening returns the ports the senders use.
func Listening(policy store.Policy) gatectl.Listen {
	var tcp, udp []int
	for _, listener := range policy.Listeners {
		if address, err := netip.ParseAddr(listener.Address); err == nil && address.IsLoopback() {
			continue
		}
		if listener.Transport == store.TransportUDP {
			udp = append(udp, listener.Port)
		} else {
			tcp = append(tcp, listener.Port)
		}
	}
	return gatectl.Listen{TCP: portList(tcp), UDP: portList(udp)}
}

func portList(ports []int) string {
	slices.Sort(ports)
	var out []string
	for _, port := range slices.Compact(ports) {
		out = append(out, strconv.Itoa(port))
	}
	return strings.Join(out, ", ")
}
