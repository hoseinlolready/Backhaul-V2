package network

import (
	"fmt"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func init() {
	createLink = addGRE
	bindDevice = unix.BindToDevice
	isGRE = func(kind int) bool { return kind == unix.ARPHRD_IPGRE || kind == unix.ARPHRD_IP6GRE }
}

func addGRE(name string, local, remote netip.Addr, inner netip.Prefix) (func() error, error) {
	addr, err := netlink.ParseAddr(inner.String())
	if err != nil {
		return nil, err
	}
	link := &netlink.Gretun{
		LinkAttrs: netlink.LinkAttrs{Name: name},
		Local:     local.AsSlice(),
		Remote:    remote.AsSlice(),
		Ttl:       64,
		PMtuDisc:  1,
	}
	if err := netlink.LinkAdd(link); err != nil {
		return nil, fmt.Errorf("create %s: %w", name, err)
	}
	cleanup := func() error { return netlink.LinkDel(link) }
	if err := netlink.AddrAdd(link, addr); err != nil {
		cleanup()
		return nil, fmt.Errorf("address %s: %w", name, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		cleanup()
		return nil, fmt.Errorf("enable %s: %w", name, err)
	}
	return cleanup, nil
}
