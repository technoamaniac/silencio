package proxy

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"testing"
)

// v2Header builds a version 2 header with command and family bytes and the given address block.
func v2Header(command, family byte, addresses []byte) []byte {
	header := append([]byte{}, v2Signature...)
	header = append(header, 0x20|command, family)
	header = binary.BigEndian.AppendUint16(header, uint16(len(addresses)))

	return append(header, addresses...)
}

func TestReadProxyHeader(t *testing.T) {
	v4 := append(netip.MustParseAddr("192.0.2.7").AsSlice(), netip.MustParseAddr("192.0.2.1").AsSlice()...)
	v4 = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(v4, 5555), 443)
	v6 := append(netip.MustParseAddr("2001:db8::7").AsSlice(), netip.MustParseAddr("2001:db8::1").AsSlice()...)
	v6 = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(v6, 6666), 443)
	tests := []struct {
		name    string
		header  []byte
		want    string // The client address reported, or "" for the proxy's own.
		wantErr bool
	}{
		{name: "v1 TCP4", header: []byte("PROXY TCP4 192.0.2.7 192.0.2.1 5555 443\r\n"), want: "192.0.2.7:5555"},
		{name: "v1 TCP6", header: []byte("PROXY TCP6 2001:db8::7 2001:db8::1 6666 443\r\n"), want: "[2001:db8::7]:6666"},
		{name: "v1 UNKNOWN keeps the proxy", header: []byte("PROXY UNKNOWN\r\n")},
		{name: "v2 TCP over IPv4", header: v2Header(1, 0x11, v4), want: "192.0.2.7:5555"},
		{name: "v2 TCP over IPv6", header: v2Header(1, 0x21, v6), want: "[2001:db8::7]:6666"},
		{name: "v2 TLVs after addresses are skipped", header: v2Header(1, 0x11, append(v4, 0x04, 0x00, 0x01, 0xff)), want: "192.0.2.7:5555"},
		{name: "v2 LOCAL keeps the proxy", header: v2Header(0, 0x00, nil)},
		{name: "v1 bad address", header: []byte("PROXY TCP4 example 192.0.2.1 5555 443\r\n"), wantErr: true},
		{name: "v1 without CRLF", header: []byte("PROXY TCP4 192.0.2.7 192.0.2.1 5555 443\n"), wantErr: true},
		{name: "v2 unknown command", header: v2Header(2, 0x11, v4), wantErr: true},
		{name: "v2 truncated", header: v2Header(1, 0x11, v4)[:20], wantErr: true},
		{name: "TLS without a header", header: []byte("\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\x00"), wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()

			go func() {
				_, _ = client.Write(append(tt.header, "hello"...))
				client.Close()
			}()

			conn, err := readProxyHeader(server)
			if (err != nil) != tt.wantErr {
				t.Fatalf("readProxyHeader(%q) error = %v, want error %v", tt.header, err, tt.wantErr)
			}

			if err != nil {
				return
			}

			want := tt.want
			if want == "" {
				want = server.RemoteAddr().String()
			}

			if got := conn.RemoteAddr().String(); got != want {
				t.Errorf("readProxyHeader(%q) client = %s, want %s", tt.header, got, want)
			}

			if rest, _ := io.ReadAll(conn); string(rest) != "hello" {
				t.Errorf("bytes after the header = %q, want hello", rest)
			}
		})
	}
}
