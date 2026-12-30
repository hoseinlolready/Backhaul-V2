package direct

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hoseinlolready/Backhaul-V2/config"
	"github.com/hoseinlolready/Backhaul-V2/internal/utils"
	"github.com/hoseinlolready/Backhaul-V2/internal/utils/network"
	"github.com/sirupsen/logrus"
)

const handshakeTimeout = 10 * time.Second

type endpoint struct {
	server                     bool
	listen, destination, token string
	tls                        *tls.Config
	dialer                     net.Dialer
	logger                     *logrus.Logger
}

func Run(ctx context.Context, cfg *config.Config) error {
	ep, err := configure(cfg)
	if err != nil {
		return err
	}
	lc := net.ListenConfig{Control: network.DeviceControl(cfg.Server.TunnelInterface)}
	listener, err := lc.Listen(ctx, "tcp", ep.listen)
	if err != nil {
		return err
	}
	ep.logger.Infof("direct listener on %s", listener.Addr())
	return ep.serve(ctx, listener)
}

func configure(cfg *config.Config) (*endpoint, error) {
	ep := &endpoint{tls: &tls.Config{MinVersion: tls.VersionTLS13}}
	var transport config.TransportType
	s, c := cfg.Server, cfg.Client
	if s.Mode == "direct" {
		ep.server = true
		ep.listen, ep.destination, ep.token = s.BindAddr, s.TargetAddr, s.Token
		ep.logger = utils.NewLogger(s.LogLevel)
		ep.dialer.Timeout = handshakeTimeout
		transport = s.Transport
		if len(s.Ports) != 0 {
			return nil, errors.New("use target_addr instead of ports in direct mode")
		}
	} else {
		ep.listen, ep.destination, ep.token = c.LocalAddr, c.RemoteAddr, c.Token
		ep.logger = utils.NewLogger(c.LogLevel)
		ep.dialer.Timeout = time.Duration(c.DialTimeout) * time.Second
		transport = c.Transport
		ep.dialer.Control = network.DeviceControl(c.TunnelInterface)
	}
	if transport != config.TCP && transport != config.GRE && transport != config.ICMP {
		return nil, errors.New("direct mode requires tcp, gre or icmp")
	}
	if len(strings.TrimSpace(ep.token)) < 16 || len(ep.token) > 1024 {
		return nil, errors.New("direct token must be 16 to 1024 bytes")
	}
	for _, addr := range []string{ep.listen, ep.destination} {
		host, port, err := net.SplitHostPort(addr)
		n, numErr := strconv.ParseUint(port, 10, 16)
		if err != nil || host == "" || numErr != nil || n == 0 {
			return nil, fmt.Errorf("expected host:port, got %q", addr)
		}
	}
	if ep.server {
		cert, err := tls.LoadX509KeyPair(s.TLSCertFile, s.TLSKeyFile)
		if err != nil {
			return nil, fmt.Errorf("load server certificate: %w", err)
		}
		ep.tls.Certificates = []tls.Certificate{cert}
	} else {
		if c.TLSCA != "" {
			pem, err := os.ReadFile(c.TLSCA)
			if err != nil {
				return nil, err
			}
			ep.tls.RootCAs = x509.NewCertPool()
			if !ep.tls.RootCAs.AppendCertsFromPEM(pem) {
				return nil, errors.New("no certificates in tls_ca")
			}
		}
	}
	return ep, nil
}

func (ep *endpoint) serve(parent context.Context, listener net.Listener) error {
	ctx, cancel := context.WithCancel(parent)
	var workers sync.WaitGroup
	defer workers.Wait()
	defer cancel()
	context.AfterFunc(ctx, func() { listener.Close() })
	slots := make(chan struct{}, 256)
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case slots <- struct{}{}:
		default:
			conn.Close()
			continue
		}
		workers.Add(1)
		go func() {
			defer workers.Done()
			defer func() { <-slots }()
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { conn.Close() })
			defer stop()
			if err := ep.handle(ctx, conn); err != nil && ctx.Err() == nil {
				ep.logger.Warnf("direct connection: %v", err)
			}
		}()
	}
}

func (ep *endpoint) handle(ctx context.Context, incoming net.Conn) error {
	var tunnel *tls.Conn
	local := incoming
	if ep.server {
		tunnel = tls.Server(incoming, ep.tls)
		tunnel.SetDeadline(time.Now().Add(handshakeTimeout))
		token, err := utils.ReceiveBinaryString(tunnel)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(ep.token)) != 1 {
			return errors.New("invalid direct token")
		}
		local, err = ep.dialer.DialContext(ctx, "tcp", ep.destination)
		if err != nil {
			return err
		}
		defer local.Close()
		if err := utils.SendBinaryByte(tunnel, 1); err != nil {
			return err
		}
	} else {
		d := tls.Dialer{NetDialer: &ep.dialer, Config: ep.tls}
		remote, err := d.DialContext(ctx, "tcp", ep.destination)
		if err != nil {
			return err
		}
		defer remote.Close()
		tunnel = remote.(*tls.Conn)
		tunnel.SetDeadline(time.Now().Add(handshakeTimeout))
		if err := utils.SendBinaryString(tunnel, ep.token); err != nil {
			return err
		}
		ack, err := utils.ReceiveBinaryByte(tunnel)
		if err != nil {
			return err
		}
		if ack != 1 {
			return errors.New("direct connection rejected")
		}
	}
	if err := tunnel.SetDeadline(time.Time{}); err != nil {
		return err
	}
	closeBoth := func() { tunnel.NetConn().Close(); local.Close() }
	stop := context.AfterFunc(ctx, closeBoth)
	defer stop()
	copyStream := func(dst, src stream) {
		if _, err := io.Copy(dst, src); err != nil || dst.CloseWrite() != nil {
			closeBoth()
		}
	}
	tcp := local.(*net.TCPConn)
	done := make(chan struct{})
	go func() { defer close(done); copyStream(tunnel, tcp) }()
	copyStream(tcp, tunnel)
	<-done
	return nil
}

type stream interface {
	net.Conn
	CloseWrite() error
}
