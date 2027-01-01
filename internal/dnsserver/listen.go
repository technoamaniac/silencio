package dnsserver

import (
	"log/slog"
	"net"
	"net/netip"

	"github.com/technoamaniac/silencio/internal/iprange"
	"github.com/technoamaniac/silencio/internal/limiter"
)

// tcpListener closes a new connection from a client not served, or past the most held at once, in all or from that client, so connections left open can't take the DNS server's every place, as BIND's tcp-clients caps them.
type tcpListener struct {
	net.Listener
	conns   *limiter.Conns[struct{}]
	allowed iprange.Set
	log     *slog.Logger
}

func (l *tcpListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}

		client, _ := netip.ParseAddrPort(conn.RemoteAddr().String())
		if len(l.allowed) > 0 && !l.allowed.HasAddr(client.Addr()) {
			conn.Close()

			continue
		}

		held, ok := l.conns.Hold(conn)
		if ok && held.Claim(client.Addr()) {
			return held, nil
		}

		l.log.Debug("closing a DNS connection over the most held at once", "client", client.Addr())
		if ok {
			held.Close()
		} else {
			conn.Close()
		}
	}
}

// Listen opens the UDP sockets, sharing one port, and the TCP listener to serve DNS on at address, closing what it opened if one fails.
func Listen(address string) ([]net.PacketConn, net.Listener, error) {
	packetConns, err := listenUDP(address)
	if err != nil {
		return nil, nil, err
	}

	// TCP takes the port UDP got, for an address that asks for any.
	listener, err := net.Listen("tcp", packetConns[0].LocalAddr().String())
	if err != nil {
		for _, conn := range packetConns {
			conn.Close()
		}

		return nil, nil, err
	}

	return packetConns, listener, nil
}
