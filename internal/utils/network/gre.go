package network

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/hoseinlolready/Backhaul-V2/config"
)

var bindDevice func(int, string) error
var isGRE func(int) bool

func CheckGRE(name string) error {
	if name == "" {
		return errors.New("gre_interface is required for gre")
	}
	if bindDevice == nil {
		return errors.New("gre requires Linux")
	}
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return fmt.Errorf("gre_interface %q: %w", name, err)
	}
	data, err := os.ReadFile(filepath.Join("/sys/class/net", iface.Name, "type"))
	if err != nil {
		return err
	}
	kind, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || !isGRE(kind) {
		return fmt.Errorf("%s is not a GRE interface", name)
	}
	if iface.Flags&net.FlagUp == 0 {
		return fmt.Errorf("%s is down", name)
	}
	return nil
}

func DeviceControl(name string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, conn syscall.RawConn) error {
		if name == "" {
			return nil
		}
		if bindDevice == nil {
			return errors.New("gre requires Linux")
		}
		var bindErr error
		if err := conn.Control(func(fd uintptr) { bindErr = bindDevice(int(fd), name) }); err != nil {
			return err
		}
		return bindErr
	}
}

var createLink func(string, netip.Addr, netip.Addr, netip.Prefix) (func() error, error)

func CreateGRE(name string, cfg config.GREConfig) (func() error, error) {
	if createLink == nil {
		return nil, errors.New("gre requires Linux")
	}
	local, err := netip.ParseAddr(cfg.Local)
	if err != nil || !local.Is4() || !local.IsGlobalUnicast() {
		return nil, errors.New("gre.local requires a unicast IPv4 address")
	}
	remote, err := netip.ParseAddr(cfg.Remote)
	if err != nil || !remote.Is4() || !remote.IsGlobalUnicast() || remote == local {
		return nil, errors.New("gre.remote requires a different unicast IPv4 address")
	}
	addr, err := netip.ParsePrefix(cfg.Address)
	if err != nil || !addr.Addr().Is4() || !addr.Addr().IsPrivate() || (addr.Bits() != 30 && addr.Bits() != 31) || addr.Contains(remote) || addr.Contains(local) {
		return nil, errors.New("gre.address requires a separate private IPv4 /30 or /31")
	}
	if addr.Bits() == 30 && (addr.Addr() == addr.Masked().Addr() || !addr.Contains(addr.Addr().Next())) {
		return nil, errors.New("gre.address requires a host address")
	}
	if name == "" || name == "gre0" || len(name) > 15 || strings.ContainsAny(name, "/:% \t\r\n\x00") {
		return nil, errors.New("invalid GRE interface name")
	}
	return createLink(name, local, remote, addr)
}
