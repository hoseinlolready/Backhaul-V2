package icmp

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"

	"github.com/hoseinlolready/Backhaul-V2/config"
)

type Settings struct {
	local, remote netip.Addr
	inner, peer   netip.Addr
	key           [32]byte
	mtu           int
	server        bool
}

func Parse(cfg *config.ICMPConfig, endpoint string, server bool) (Settings, error) {
	var settings Settings
	if cfg == nil {
		return settings, errors.New("transport icmp requires an [icmp] section")
	}
	local, localErr := netip.ParseAddr(cfg.Local)
	remote, remoteErr := netip.ParseAddr(cfg.Remote)
	if localErr != nil || remoteErr != nil || !local.Is4() || !remote.Is4() ||
		!local.IsGlobalUnicast() || !remote.IsGlobalUnicast() || local == remote {
		return settings, errors.New("icmp.local and icmp.remote must be different unicast IPv4 addresses")
	}
	link, err := netip.ParsePrefix(cfg.Address)
	if err != nil || !link.Addr().Is4() || !link.Addr().IsPrivate() ||
		(link.Bits() != 30 && link.Bits() != 31) || link.Contains(local) || link.Contains(remote) {
		return settings, errors.New("icmp.address must be a separate private IPv4 /30 or /31")
	}
	inner := link.Addr().As4()
	peer := inner
	if link.Bits() == 31 {
		peer[3] ^= 1
	} else {
		switch inner[3] & 3 {
		case 1:
			peer[3]++
		case 2:
			peer[3]--
		default:
			return settings, errors.New("icmp.address must be a host address")
		}
	}
	settings.inner, settings.peer = netip.AddrFrom4(inner), netip.AddrFrom4(peer)
	addr, err := netip.ParseAddrPort(endpoint)
	expected := settings.peer
	field := "client.remote_addr"
	if server {
		expected = settings.inner
		field = "server.bind_addr"
	}
	if err != nil || addr.Addr() != expected || addr.Port() == 0 {
		return settings, fmt.Errorf("%s must use %s with a TCP port", field, expected)
	}
	key, err := hex.DecodeString(cfg.Key)
	if err != nil || len(key) != len(settings.key) {
		return settings, errors.New("icmp.key must be a 32-byte key encoded as 64 hex characters")
	}
	mtu := cfg.MTU
	if mtu == 0 {
		mtu = 1280
	}
	if mtu < 576 || mtu > 1400 {
		return settings, errors.New("icmp.mtu must be between 576 and 1400")
	}
	settings.local, settings.remote = local, remote
	copy(settings.key[:], key)
	settings.mtu, settings.server = mtu, server
	return settings, nil
}
