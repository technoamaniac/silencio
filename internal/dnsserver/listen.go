package dnsserver

import "net"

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
