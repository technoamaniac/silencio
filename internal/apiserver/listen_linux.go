//go:build linux

package apiserver

import (
	"context"
	"net"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// listenUDP opens a UDP socket on address for every two cores Go uses, sharing its port with SO_REUSEPORT so no one reader limits silencio, as CoreDNS's multisocket does; load tests found that count answers most for the least CPU.
func listenUDP(address string) ([]net.PacketConn, error) {
	shared := net.ListenConfig{Control: func(_, _ string, conn syscall.RawConn) error {
		var err error
		if controlErr := conn.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1) }); controlErr != nil {
			return controlErr
		}

		return err
	}}

	var conns []net.PacketConn
	for range max(1, runtime.GOMAXPROCS(0)/2) {
		conn, err := shared.ListenPacket(context.Background(), "udp", address)
		if err != nil {
			for _, opened := range conns {
				opened.Close()
			}

			return nil, err
		}

		conns = append(conns, conn)
		address = conn.LocalAddr().String() // So the rest take the first's port when address asks for any.
	}

	return conns, nil
}
