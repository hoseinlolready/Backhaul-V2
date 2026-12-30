package config

// TransportType defines the type of transport.
type TransportType string

const (
	ICMP   TransportType = "icmp"
	GRE    TransportType = "gre"
	TCP    TransportType = "tcp"
	TCPMUX TransportType = "tcpmux"
	WS     TransportType = "ws"
	WSS    TransportType = "wss"
	WSMUX  TransportType = "wsmux"
	WSSMUX TransportType = "wssmux"
)

// ServerConfig represents the configuration for the server.
type ServerConfig struct {
	TunnelInterface  string        `toml:"gre_interface"`
	Mode             string        `toml:"mode"`
	TargetAddr       string        `toml:"target_addr"`
	BindAddr         string        `toml:"bind_addr"`
	Transport        TransportType `toml:"transport"`
	Token            string        `toml:"token"`
	Nodelay          bool          `toml:"nodelay"`
	Keepalive        int           `toml:"keepalive_period"`
	ChannelSize      int           `toml:"channel_size"`
	LogLevel         string        `toml:"log_level"`
	Ports            []string      `toml:"ports"`
	PPROF            bool          `toml:"pprof"`
	MuxSession       int           `toml:"mux_session"`
	MuxVersion       int           `toml:"mux_version"`
	MaxFrameSize     int           `toml:"mux_framesize"`
	MaxReceiveBuffer int           `toml:"mux_recievebuffer"`
	MaxStreamBuffer  int           `toml:"mux_streambuffer"`
	TLSCertFile      string        `toml:"tls_cert"`
	TLSKeyFile       string        `toml:"tls_key"`
	MuxCon           int           `toml:"mux_con"`
	SkipOptz         bool          `toml:"skip_optz"`
	MSS              int           `toml:"mss"`
	SO_RCVBUF        int           `toml:"so_rcvbuf"`
	SO_SNDBUF        int           `toml:"so_sndbuf"`
	ProxyProtocol    bool          `toml:"proxy_protocol"`
}

// ClientConfig represents the configuration for the client.
type ClientConfig struct {
	TunnelInterface  string        `toml:"gre_interface"`
	Mode             string        `toml:"mode"`
	LocalAddr        string        `toml:"local_addr"`
	TLSCA            string        `toml:"tls_ca"`
	RemoteAddr       string        `toml:"remote_addr"`
	Transport        TransportType `toml:"transport"`
	Token            string        `toml:"token"`
	ConnectionPool   int           `toml:"connection_pool"`
	RetryInterval    int           `toml:"retry_interval"`
	Nodelay          bool          `toml:"nodelay"`
	Keepalive        int           `toml:"keepalive_period"`
	LogLevel         string        `toml:"log_level"`
	PPROF            bool          `toml:"pprof"`
	MuxSession       int           `toml:"mux_session"`
	MuxVersion       int           `toml:"mux_version"`
	MaxFrameSize     int           `toml:"mux_framesize"`
	MaxReceiveBuffer int           `toml:"mux_recievebuffer"`
	MaxStreamBuffer  int           `toml:"mux_streambuffer"`
	DialTimeout      int           `toml:"dial_timeout"`
	AggressivePool   bool          `toml:"aggressive_pool"`
	EdgeIP           string        `toml:"edge_ip"`
	SkipOptz         bool          `toml:"skip_optz"`
	MSS              int           `toml:"mss"`
	SO_RCVBUF        int           `toml:"so_rcvbuf"`
	SO_SNDBUF        int           `toml:"so_sndbuf"`
}

type GREConfig struct {
	Local   string `toml:"local"`
	Remote  string `toml:"remote"`
	Address string `toml:"address"`
}

type ICMPConfig struct {
	Local   string `toml:"local"`
	Remote  string `toml:"remote"`
	Address string `toml:"address"`
	Key     string `toml:"key"`
	MTU     int    `toml:"mtu"`
}

// Config represents the complete configuration, including both server and client settings.
type Config struct {
	GRE    *GREConfig   `toml:"gre"`
	ICMP   *ICMPConfig  `toml:"icmp"`
	Server ServerConfig `toml:"server"`
	Client ClientConfig `toml:"client"`
}
