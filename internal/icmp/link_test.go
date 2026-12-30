package icmp

import (
	"bytes"
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/hoseinlolready/Backhaul-V2/config"
)

func TestICMPSettings(t *testing.T) {
	cfg := config.ICMPConfig{
		Local:   "192.0.2.10",
		Remote:  "192.0.2.20",
		Address: "10.80.0.2/30",
		Key:     strings.Repeat("12", 32),
	}
	settings, err := Parse(&cfg, "10.80.0.1:8443", false)
	if err != nil {
		t.Fatal(err)
	}
	if settings.inner.String() != "10.80.0.2" || settings.peer.String() != "10.80.0.1" || settings.mtu != 1280 {
		t.Fatalf("unexpected link addresses or MTU")
	}
	if _, err := Parse(&cfg, "10.80.0.2:8443", false); err == nil {
		t.Fatal("accepted the client address as the peer address")
	}
	cfg.Key = "password"
	if _, err := Parse(&cfg, "10.80.0.1:8443", false); err == nil {
		t.Fatal("accepted an invalid key")
	}
}

func TestEchoPacketAuthentication(t *testing.T) {
	key := [32]byte{42}
	send, err := newSender(key, echoRequest)
	if err != nil {
		t.Fatal(err)
	}
	first, err := send.packet([]byte("arbitrary TCP data"), 0)
	if err != nil {
		t.Fatal(err)
	}
	second, err := send.packet([]byte{0, 0xff}, 0)
	if err != nil {
		t.Fatal(err)
	}
	receive := receiver{key: key, kind: echoRequest, mtu: 1280}
	wrongKey := receiver{kind: echoRequest, mtu: 1280}
	if _, _, ok := wrongKey.open(first); ok {
		t.Fatal("accepted a packet encrypted with another key")
	}
	tampered := bytes.Clone(first)
	tampered[len(tampered)-1] ^= 1
	updateChecksum(tampered)
	if _, _, ok := receive.open(tampered); ok {
		t.Fatal("accepted a modified packet")
	}
	if got, _, ok := receive.open(second); !ok || !bytes.Equal(got, []byte{0, 0xff}) {
		t.Fatalf("second packet: %x %t", got, ok)
	}
	if got, _, ok := receive.open(first); !ok || string(got) != "arbitrary TCP data" {
		t.Fatalf("reordered packet: %x %t", got, ok)
	}
	if _, _, ok := receive.open(first); ok {
		t.Fatal("accepted a duplicate packet")
	}
	reflected := bytes.Clone(first)
	reflected[0] = echoReply
	updateChecksum(reflected)
	replies := receiver{key: key, kind: echoReply, mtu: 1280}
	if _, _, ok := replies.open(reflected); ok {
		t.Fatal("accepted a standard echo reply as tunnel traffic")
	}
}

func updateChecksum(packet []byte) {
	binary.BigEndian.PutUint16(packet[2:4], 0)
	binary.BigEndian.PutUint16(packet[2:4], checksum(packet))
}

func TestICMPTrafficBothDirections(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client := Settings{
		local:  netip.MustParseAddr("192.0.2.2"),
		remote: netip.MustParseAddr("192.0.2.1"),
		inner:  netip.MustParseAddr("10.80.0.2"),
		peer:   netip.MustParseAddr("10.80.0.1"),
		key:    [32]byte{42},
		mtu:    1280,
	}
	server := Settings{
		local:  client.remote,
		remote: client.local,
		inner:  client.peer,
		peer:   client.inner,
		key:    client.key,
		mtu:    client.mtu,
		server: true,
	}
	clientToServer, serverToClient := make(chan []byte, 8), make(chan []byte, 8)
	start := func(settings Settings, from, to chan []byte) *testPackets {
		t.Helper()
		device := newTestPackets(make(chan []byte, 8), make(chan []byte, 8))
		socket := &testSocket{newTestPackets(from, to), &net.IPAddr{IP: settings.remote.AsSlice()}}
		link, err := startLink(ctx, settings, device, socket, "test-icmp")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			link.Close()
			if err := link.Wait(); err != nil {
				t.Error(err)
			}
		})
		return device
	}
	clientDevice := start(client, serverToClient, clientToServer)
	serverDevice := start(server, clientToServer, serverToClient)
	check := func(from, to *testPackets, settings Settings, payload string) {
		t.Helper()
		packet := make([]byte, 40+len(payload))
		packet[0], packet[9] = 0x45, 6
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)))
		copy(packet[12:16], settings.inner.AsSlice())
		copy(packet[16:20], settings.peer.AsSlice())
		packet[32] = 0x50
		copy(packet[40:], payload)
		from.in <- packet
		select {
		case got := <-to.out:
			if !bytes.Equal(got, packet) {
				t.Fatalf("got %x, want %x", got, packet)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("timed out receiving %q", payload)
		}
	}
	check(serverDevice, clientDevice, server, "server sent first")
	check(clientDevice, serverDevice, client, "client reply\x00\xff")
}

type testPackets struct {
	in, out chan []byte
	done    chan struct{}
}

func newTestPackets(in, out chan []byte) *testPackets {
	return &testPackets{in: in, out: out, done: make(chan struct{})}
}

func (p *testPackets) Read(buf []byte) (int, error) {
	select {
	case data := <-p.in:
		return copy(buf, data), nil
	case <-p.done:
		return 0, net.ErrClosed
	}
}

func (p *testPackets) Write(buf []byte) (int, error) {
	select {
	case p.out <- bytes.Clone(buf):
		return len(buf), nil
	case <-p.done:
		return 0, net.ErrClosed
	}
}

func (p *testPackets) Close() error {
	close(p.done)
	return nil
}

type testSocket struct {
	*testPackets
	peer *net.IPAddr
}

func (s *testSocket) ReadFromIP(buf []byte) (int, *net.IPAddr, error) {
	n, err := s.Read(buf)
	return n, s.peer, err
}

func (s *testSocket) WriteToIP(buf []byte, _ *net.IPAddr) (int, error) {
	return s.Write(buf)
}
