package icmp

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestTUNReadDeadline(t *testing.T) {
	if os.Getenv("BACKHAUL_TEST_TUN") != "1" {
		t.Skip("set BACKHAUL_TEST_TUN=1 in a Linux network namespace to test the TUN device")
	}
	settings := Settings{
		inner: netip.MustParseAddr("10.231.79.1"),
		peer:  netip.MustParseAddr("10.231.79.2"),
		mtu:   1280,
	}
	device, _, err := openTUN(context.Background(), settings)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	file := device.(*os.File)
	if err := file.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, settings.mtu)
	for {
		if _, err := file.Read(buffer); err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("TUN read returned %v", err)
			}
			break
		}
	}
}
