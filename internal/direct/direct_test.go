package direct

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/hoseinlolready/Backhaul-V2/config"
)

func listen(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func start(t *testing.T, cfg config.Config, l net.Listener) {
	t.Helper()
	ep, err := configure(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ep.serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(3 * time.Second):
			t.Error("shutdown timed out")
		}
	})
}

func TestDirect(t *testing.T) {
	ts := httptest.NewTLSServer(nil)
	cert := ts.TLS.Certificates[0]
	ts.Close()
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	write := func(name, kind string, data []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	crt := write("cert.pem", "CERTIFICATE", cert.Certificate[0])
	priv := write("key.pem", "PRIVATE KEY", key)
	const token = "test-token-1234567890"
	target, server := listen(t), listen(t)
	start(t, config.Config{Server: config.ServerConfig{Mode: "direct", BindAddr: server.Addr().String(), TargetAddr: target.Addr().String(), Transport: config.TCP, Token: token, TLSCertFile: crt, TLSKeyFile: priv}}, server)
	client := func(t *testing.T, secret, ca string) *net.TCPConn {
		t.Helper()
		l := listen(t)
		start(t, config.Config{Client: config.ClientConfig{Mode: "direct", LocalAddr: l.Addr().String(), RemoteAddr: server.Addr().String(), Transport: config.TCP, Token: secret, TLSCA: ca, DialTimeout: 2}}, l)
		conn, err := net.DialTimeout("tcp", l.Addr().String(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetDeadline(time.Now().Add(4 * time.Second))
		return conn.(*net.TCPConn)
	}
	for _, test := range []struct{ name, secret, ca string }{
		{"wrong token", token + "x", crt},
		{"unknown certificate", token, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			conn := client(t, test.secret, test.ca)
			if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
				t.Fatalf("expected rejection, got %v", err)
			}
			target.(*net.TCPListener).SetDeadline(time.Now().Add(50 * time.Millisecond))
			if c, err := target.Accept(); err == nil {
				c.Close()
				t.Fatal("target contacted before authentication")
			}
		})
	}
	t.Run("reply after half close", func(t *testing.T) {
		target.(*net.TCPListener).SetDeadline(time.Now().Add(4 * time.Second))
		conn := client(t, token, crt)
		dst, err := target.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer dst.Close()
		dst.SetDeadline(time.Now().Add(4 * time.Second))
		payload := bytes.Repeat([]byte("hello\x00"), 16384)
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		if err := conn.CloseWrite(); err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(dst); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("received %d bytes: %v", len(got), err)
		}
		if _, err := dst.Write([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		dst.Close()
		if got, err := io.ReadAll(conn); err != nil || string(got) != "ok" {
			t.Fatalf("reply %q: %v", got, err)
		}
	})
	var idle net.Conn
	t.Run("cancel idle stream", func(t *testing.T) {
		target.(*net.TCPListener).SetDeadline(time.Now().Add(4 * time.Second))
		client(t, token, crt)
		var err error
		idle, err = target.Accept()
		if err != nil {
			t.Fatal(err)
		}
	})
	if idle != nil {
		idle.Close()
	}
}
