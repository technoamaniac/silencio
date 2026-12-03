package proxy

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// v2Signature starts every PROXY protocol version 2 header.
var v2Signature = []byte("\r\n\r\n\x00\r\nQUIT\n")

// errProxyHeader marks a connection from a trusted proxy that didn't start with a valid PROXY protocol header.
var errProxyHeader = errors.New("invalid PROXY protocol header")

// proxiedConn is a connection whose first bytes were a PROXY protocol header, reporting the client the header named as its remote address.
type proxiedConn struct {
	net.Conn
	reader *bufio.Reader // Holds whatever arrived after the header.
	client net.Addr
}

func (c *proxiedConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
func (c *proxiedConn) RemoteAddr() net.Addr       { return c.client }

// readProxyHeader reads a PROXY protocol header, version 1 or 2, from conn, as HAProxy's specification describes, and returns conn reporting the client it names.
// A header for a local connection, such as a proxy's health check, or for an unknown address family keeps the proxy's own address.
func readProxyHeader(conn net.Conn) (net.Conn, error) {
	reader := bufio.NewReaderSize(conn, 256)
	start, err := reader.Peek(len(v2Signature))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errProxyHeader, err)
	}

	client := conn.RemoteAddr()
	switch {
	case bytes.Equal(start, v2Signature):
		var header [16]byte
		if _, err := io.ReadFull(reader, header[:]); err != nil {
			return nil, fmt.Errorf("%w: %w", errProxyHeader, err)
		}

		body := make([]byte, binary.BigEndian.Uint16(header[14:]))
		if _, err := io.ReadFull(reader, body); err != nil {
			return nil, fmt.Errorf("%w: %w", errProxyHeader, err)
		}

		// The high nibble of byte 12 is the version, the low one the command: 1 relays a client, 0 is the proxy itself.
		if header[12]>>4 != 2 || header[12]&0xf > 1 {
			return nil, errProxyHeader
		}

		// Byte 13 is the address family and transport; addresses follow as source, destination, source port, destination port.
		if header[12]&0xf == 1 {
			switch {
			case header[13] == 0x11 && len(body) >= 12:
				client = net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom4([4]byte(body[:4])), binary.BigEndian.Uint16(body[8:])))
			case header[13] == 0x21 && len(body) >= 36:
				client = net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.AddrFrom16([16]byte(body[:16])).Unmap(), binary.BigEndian.Uint16(body[32:])))
			}
		}
	case bytes.HasPrefix(start, []byte("PROXY ")):
		// Version 1 is one text line of at most 107 bytes: "PROXY TCP4 <src> <dst> <srcport> <dstport>\r\n", or "PROXY UNKNOWN ...".
		line, err := reader.ReadSlice('\n')
		if err != nil || len(line) > 107 || !bytes.HasSuffix(line, []byte("\r\n")) {
			return nil, errProxyHeader
		}

		switch fields := strings.Fields(string(line)); {
		case len(fields) >= 2 && fields[1] == "UNKNOWN":
		case len(fields) == 6 && (fields[1] == "TCP4" || fields[1] == "TCP6"):
			addr, addrErr := netip.ParseAddr(fields[2])
			port, portErr := strconv.ParseUint(fields[4], 10, 16)
			if addrErr != nil || portErr != nil {
				return nil, errProxyHeader
			}

			client = net.TCPAddrFromAddrPort(netip.AddrPortFrom(addr.Unmap(), uint16(port)))
		default:
			return nil, errProxyHeader
		}
	default:
		return nil, errProxyHeader
	}

	return &proxiedConn{Conn: conn, reader: reader, client: client}, nil
}
