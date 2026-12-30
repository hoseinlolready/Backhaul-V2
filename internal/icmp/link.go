package icmp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

const (
	idlePollInterval = 150 * time.Millisecond
	pollInterval     = 20 * time.Millisecond
)

type Link struct {
	Name   string
	done   chan struct{}
	cancel context.CancelFunc
	err    error
}

func (l *Link) Close() {
	l.cancel()
	<-l.done
}

func (l *Link) Wait() error {
	<-l.done
	return l.err
}

type echoSocket interface {
	ReadFromIP([]byte) (int, *net.IPAddr, error)
	WriteToIP([]byte, *net.IPAddr) (int, error)
	Close() error
}

var openDevice = func(context.Context, Settings) (io.ReadWriteCloser, string, error) {
	return nil, "", errors.New("icmp transport requires Linux")
}

func Start(ctx context.Context, settings Settings) (*Link, error) {
	device, name, err := openDevice(ctx, settings)
	if err != nil {
		return nil, err
	}
	socket, err := net.ListenIP("ip4:icmp", &net.IPAddr{IP: settings.local.AsSlice()})
	if err != nil {
		device.Close()
		return nil, fmt.Errorf("open ICMP socket: %w", err)
	}
	link, err := startLink(ctx, settings, device, socket, name)
	if err != nil {
		device.Close()
		socket.Close()
	}
	return link, err
}

func startLink(parent context.Context, settings Settings, device io.ReadWriteCloser, socket echoSocket, name string) (*Link, error) {
	sendKind, receiveKind := byte(echoRequest), byte(echoReply)
	if settings.server {
		sendKind, receiveKind = receiveKind, sendKind
	}
	send, err := newSender(settings.key, sendKind)
	if err != nil {
		return nil, err
	}
	receive := receiver{key: settings.key, kind: receiveKind, mtu: settings.mtu}
	ctx, cancel := context.WithCancel(parent)
	link := &Link{Name: name, cancel: cancel, done: make(chan struct{})}
	outbound := make(chan []byte, 128)
	request := make(chan struct{}, 1)
	peer := &net.IPAddr{IP: settings.remote.AsSlice()}

	writePacket := func(payload []byte, echoID uint32) error {
		frame, err := send.packet(payload, echoID)
		if err != nil {
			return err
		}
		n, err := socket.WriteToIP(frame, peer)
		if errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENETUNREACH) ||
			errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETDOWN) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("write ICMP packet: %w", err)
		}
		if n != len(frame) {
			return io.ErrShortWrite
		}
		return nil
	}

	go func() {
		defer close(link.done)
		var workers sync.WaitGroup
		failures := make(chan error, 3)
		run := func(fn func() error) {
			workers.Add(1)
			go func() {
				defer workers.Done()
				failures <- fn()
			}()
		}
		run(func() error { return readDevice(ctx, settings, device, outbound) })
		run(func() error {
			buffer := make([]byte, settings.mtu+echoHeader+headerSize+tagSize+61)
			for {
				n, addr, err := socket.ReadFromIP(buffer)
				if err != nil {
					return fmt.Errorf("read ICMP socket: %w", err)
				}
				if addr == nil || !addr.IP.Equal(peer.IP) {
					continue
				}
				payload, echoID, ok := receive.open(buffer[:n])
				if !ok {
					continue
				}
				if len(payload) != 0 {
					if !validIP(payload, settings.peer, settings.inner) {
						continue
					}
					n, err := device.Write(payload)
					if err != nil {
						return fmt.Errorf("write ICMP interface: %w", err)
					}
					if n != len(payload) {
						return io.ErrShortWrite
					}
				}
				if settings.server {
					select {
					case packet := <-outbound:
						if err := writePacket(packet, echoID); err != nil {
							return err
						}
					default:
					}
				} else if len(payload) != 0 {
					select {
					case request <- struct{}{}:
					default:
					}
				}
			}
		})
		if !settings.server {
			run(func() error {
				ticker := time.NewTicker(idlePollInterval)
				defer ticker.Stop()
				var lastTraffic time.Time
				for {
					var packet []byte
					traffic := false
					select {
					case <-ctx.Done():
						return nil
					case packet = <-outbound:
						traffic = true
					case <-ticker.C:
					case <-request:
						traffic = true
					}
					if traffic {
						if lastTraffic.IsZero() {
							ticker.Reset(pollInterval)
						}
						lastTraffic = time.Now()
					} else if !lastTraffic.IsZero() && time.Since(lastTraffic) > time.Second {
						lastTraffic = time.Time{}
						ticker.Reset(idlePollInterval)
					}
					if err := writePacket(packet, 0); err != nil {
						return err
					}
				}
			})
		}
		select {
		case <-ctx.Done():
		case err := <-failures:
			if ctx.Err() == nil {
				link.err = err
			}
		}
		cancel()
		socket.Close()
		device.Close()
		workers.Wait()
	}()
	return link, nil
}

func readDevice(ctx context.Context, settings Settings, device io.Reader, outbound chan<- []byte) error {
	buffer := make([]byte, settings.mtu+1)
	for {
		size, err := device.Read(buffer)
		if err != nil {
			return fmt.Errorf("read ICMP interface: %w", err)
		}
		packet := buffer[:size]
		if size > settings.mtu || !validIP(packet, settings.inner, settings.peer) {
			continue
		}
		select {
		case <-ctx.Done():
			return nil
		case outbound <- append([]byte(nil), packet...):
		}
	}
}
