package transport

import "net"

type LocalTCPConn struct {
	conn        net.Conn
	remoteAddr  string
	timeCreated int64
}
