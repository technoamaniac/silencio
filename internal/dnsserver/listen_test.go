package dnsserver

import (
	"net"
	"runtime"
	"testing"
)

func TestListen(t *testing.T) {
	packetConns, listener, err := Listen("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		listener.Close()
		for _, conn := range packetConns {
			conn.Close()
		}
	})

	want := 1
	if runtime.GOOS == "linux" {
		want = max(1, runtime.GOMAXPROCS(0)/2)
	}

	if len(packetConns) != want {
		t.Errorf("Listen opened %d UDP sockets, want %d", len(packetConns), want)
	}

	port := packetConns[0].LocalAddr().(*net.UDPAddr).Port
	for _, conn := range packetConns {
		if got := conn.LocalAddr().(*net.UDPAddr).Port; got != port {
			t.Errorf("UDP socket on port %d, want all on %d", got, port)
		}
	}

	if got := listener.Addr().(*net.TCPAddr).Port; got != port {
		t.Errorf("TCP listener on port %d, want the UDP sockets' %d", got, port)
	}
}
