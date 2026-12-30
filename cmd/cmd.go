package cmd

import (
	"context"
	"fmt"

	"github.com/hoseinlolready/Backhaul-V2/config"
	"github.com/hoseinlolready/Backhaul-V2/internal/client"
	"github.com/hoseinlolready/Backhaul-V2/internal/direct"
	"github.com/hoseinlolready/Backhaul-V2/internal/icmp"
	"github.com/hoseinlolready/Backhaul-V2/internal/server"
	"github.com/hoseinlolready/Backhaul-V2/internal/utils"
	"github.com/hoseinlolready/Backhaul-V2/internal/utils/network"

	"github.com/BurntSushi/toml"
)

var (
	logger = utils.NewLogger("info")
)

func Run(configPath string, ctx context.Context) {
	// Load and parse the configuration file
	cfg, err := loadConfig(configPath)
	if err != nil {
		logger.Fatalf("failed to load configuration: %v", err)
	}

	// Apply default values to the configuration
	applyDefaults(cfg)

	cleanup, err := prepareLink(cfg)
	if err != nil {
		logger.Fatalf("gre: %v", err)
	}
	defer cleanup()

	if cfg.ICMP != nil {
		link, err := startICMP(ctx, cfg)
		if err != nil {
			logger.Fatalf("icmp: %v", err)
		}
		defer link.Close()
		go func() {
			if err := link.Wait(); err != nil {
				logger.Fatalf("icmp: %v", err)
			}
		}()
	}

	if cfg.Server.Mode == "direct" || cfg.Client.Mode == "direct" {
		if err := direct.Run(ctx, cfg); err != nil {
			cleanup()
			logger.Fatalf("direct: %v", err)
		}
		return
	}

	configType := ""
	if cfg.Server.BindAddr != "" {
		configType = "server"
	} else if cfg.Client.RemoteAddr != "" {
		configType = "client"
	} else {
		logger.Fatalf("neither server nor client configuration is properly set.")
	}

	// Determine whether to run as a server or client
	switch configType {
	case "server":
		// Apply temporary TCP optimizations at startup
		if !cfg.Server.SkipOptz {
			ApplyTCPTuning()
		}

		srv := server.NewServer(&cfg.Server, ctx) // server
		go srv.Start()

		// Wait for shutdown signal
		<-ctx.Done()
		srv.Stop()
		logger.Println("shutting down server...")
	case "client":
		// Apply temporary TCP optimizations at startup
		if !cfg.Client.SkipOptz {
			ApplyTCPTuning()
		}

		clnt := client.NewClient(&cfg.Client, ctx) // client
		go clnt.Start()

		// Wait for shutdown signal
		<-ctx.Done()
		clnt.Stop()
		logger.Println("shutting down client...")

	default:
		logger.Fatalf("neither server nor client configuration is properly set.")

	}
}

// loadConfig loads and parses the TOML configuration file.
func loadConfig(configPath string) (*config.Config, error) {
	var cfg config.Config
	meta, err := toml.DecodeFile(configPath, &cfg)
	if err != nil {
		return nil, err
	}
	if meta.IsDefined("server") == meta.IsDefined("client") {
		return nil, fmt.Errorf("configure one server or client per file")
	}
	for _, key := range meta.Undecoded() {
		switch key.String() {
		case "server.heartbeat", "server.accept_udp", "client.heartbeat", "client.accept_udp":
			return nil, fmt.Errorf("%s has been removed", key)
		}
	}
	if meta.IsDefined("server") && cfg.Server.BindAddr == "" {
		return nil, fmt.Errorf("server.bind_addr is required")
	}
	if meta.IsDefined("client") && cfg.Client.RemoteAddr == "" {
		return nil, fmt.Errorf("client.remote_addr is required")
	}
	mode, transport, device := cfg.Server.Mode, cfg.Server.Transport, cfg.Server.TunnelInterface
	if meta.IsDefined("client") {
		mode, transport, device = cfg.Client.Mode, cfg.Client.Transport, cfg.Client.TunnelInterface
	}
	switch mode {
	case "", "reverse":
		if cfg.Server.TargetAddr != "" || cfg.Client.LocalAddr != "" || cfg.Client.TLSCA != "" {
			return nil, fmt.Errorf("local_addr, target_addr and tls_ca require direct mode")
		}
	case "direct":
	default:
		return nil, fmt.Errorf("unknown mode %q", mode)
	}
	if mode == "direct" && transport != config.GRE && transport != config.TCP && transport != config.ICMP {
		return nil, fmt.Errorf("direct mode requires tcp, gre or icmp")
	}
	if transport == config.GRE {
		if device == "" {
			return nil, fmt.Errorf("gre_interface is required for gre")
		}
	} else if device != "" || cfg.GRE != nil {
		return nil, fmt.Errorf("gre_interface requires transport gre")
	}
	if transport == config.ICMP {
		if _, err := icmpSettings(&cfg); err != nil {
			return nil, err
		}
	} else if cfg.ICMP != nil {
		return nil, fmt.Errorf("[icmp] requires transport icmp")
	}
	switch transport {
	case config.GRE, config.ICMP, config.TCP, config.TCPMUX, config.WS, config.WSS, config.WSMUX, config.WSSMUX:
	default:
		return nil, fmt.Errorf("unsupported transport %q", transport)
	}
	return &cfg, nil
}

func prepareLink(cfg *config.Config) (func(), error) {
	device := cfg.Client.TunnelInterface
	if device == "" {
		device = cfg.Server.TunnelInterface
	}
	if device == "" {
		return func() {}, nil
	}
	if cfg.GRE == nil {
		return func() {}, network.CheckGRE(device)
	}
	cleanup, err := network.CreateGRE(device, *cfg.GRE)
	if err != nil {
		return nil, err
	}
	return func() {
		if err := cleanup(); err != nil {
			logger.Warnf("remove %s: %v", device, err)
		}
	}, nil
}

func icmpSettings(cfg *config.Config) (icmp.Settings, error) {
	if cfg.Server.Transport == config.ICMP {
		return icmp.Parse(cfg.ICMP, cfg.Server.BindAddr, true)
	}
	return icmp.Parse(cfg.ICMP, cfg.Client.RemoteAddr, false)
}

func startICMP(ctx context.Context, cfg *config.Config) (*icmp.Link, error) {
	settings, err := icmpSettings(cfg)
	if err != nil {
		return nil, err
	}
	link, err := icmp.Start(ctx, settings)
	if err != nil {
		return nil, err
	}
	if cfg.Server.Transport == config.ICMP {
		cfg.Server.TunnelInterface = link.Name
	} else {
		cfg.Client.TunnelInterface = link.Name
	}
	logger.Infof("icmp interface %s is up", link.Name)
	return link, nil
}
