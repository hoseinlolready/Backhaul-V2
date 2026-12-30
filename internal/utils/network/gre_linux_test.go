package network

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/hoseinlolready/Backhaul-V2/config"
	"golang.org/x/sys/unix"
)

func TestGRE(t *testing.T) {
	for _, name := range []string{"", "no-such-gre", "lo"} {
		if CheckGRE(name) == nil {
			t.Errorf("accepted %q", name)
		}
	}
	if !isGRE(unix.ARPHRD_IPGRE) || !isGRE(unix.ARPHRD_IP6GRE) || isGRE(unix.ARPHRD_ETHER) {
		t.Error("wrong interface type")
	}
}

func TestDeviceControl(t *testing.T) {
	lc := net.ListenConfig{Control: DeviceControl("lo")}
	l, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	raw, err := l.(*net.TCPListener).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var bound string
	var getErr error
	if err := raw.Control(func(fd uintptr) {
		bound, getErr = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	}); err != nil {
		t.Fatal(err)
	}
	if getErr != nil || bound != "lo" {
		t.Fatalf("device %q: %v", bound, getErr)
	}
	bad := net.ListenConfig{Control: DeviceControl("no-such-gre")}
	if l, err := bad.Listen(context.Background(), "tcp", "127.0.0.1:0"); err == nil {
		l.Close()
		t.Fatal("silently used another interface")
	}
}

func TestManagedGRE(t *testing.T) {
	original := createLink
	defer func() { createLink = original }()
	called := false
	createLink = func(name string, local, remote netip.Addr, address netip.Prefix) (func() error, error) {
		called = true
		return func() error { return nil }, nil
	}
	cfg := config.GREConfig{Local: "192.0.2.1", Remote: "192.0.2.2", Address: "10.10.0.1/30"}
	for _, bad := range []string{"", "10.10.0.0/30", "10.10.0.3/30", "10.0.0.1/8", "192.0.2.1/30", "::1/128"} {
		invalid := cfg
		invalid.Address = bad
		if _, err := CreateGRE("testgre", invalid); err == nil || called {
			t.Fatalf("accepted %q", bad)
		}
	}
	if _, err := CreateGRE("testgre", cfg); err != nil || !called {
		t.Fatalf("could not create device: %v", err)
	}
}
