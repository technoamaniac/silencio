//go:build !linux

package apiserver

import "net"

// listenUDP opens one UDP socket on address, as other systems lack SO_REUSEPORT or don't spread datagrams over the sockets that share a port.
func listenUDP(address string) ([]net.PacketConn, error) {
	conn, err := net.ListenPacket("udp", address)
	if err != nil {
		return nil, err
	}

	return []net.PacketConn{conn}, nil
}
