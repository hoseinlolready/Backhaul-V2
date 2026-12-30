package cmd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.toml")
	for _, tc := range []struct {
		name, body string
		valid      bool
	}{
		{"reverse default", "transport='tcp'", true},
		{"explicit reverse", "mode='reverse'\ntransport='wsmux'", true},
		{"direct", "mode='direct'\ntransport='tcp'\ntarget_addr='localhost:80'", true},
		{"old transport", "transport='udp'", false},
		{"udp forwarding", "transport='tcp'\naccept_udp=true", false},
		{"heartbeat", "transport='tcp'\nheartbeat=15", false},
		{"gre missing device", "transport='gre'", false},
		{"wrong device transport", "transport='tcp'\ngre_interface='testgre'", false},
		{"direct mux", "mode='direct'\ntransport='tcpmux'", false},
		{"unknown mode", "mode='driect'\ntransport='tcp'", false},
		{"missing mode", "transport='tcp'\ntarget_addr='localhost:80'", false},
		{"two roles", "transport='tcp'\n[client]\ntransport='tcp'", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte("[server]\nbind_addr='127.0.0.1:8080'\n"+tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := loadConfig(path)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, got %v", tc.valid, err)
			}
		})
	}
}

func TestICMPConfigs(t *testing.T) {
	for _, name := range []string{"direct-client", "direct-server", "reverse-client", "reverse-server"} {
		t.Run(name, func(t *testing.T) {
			source, err := os.ReadFile(filepath.Join("..", "examples", "icmp-"+name+".toml"))
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.toml")
			cfg := strings.Replace(string(source), "key = \"\"", "key = \""+strings.Repeat("12", 32)+"\"", 1)
			if err := os.WriteFile(path, []byte(cfg), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := loadConfig(path); err != nil {
				t.Fatal(err)
			}
		})
	}
}
