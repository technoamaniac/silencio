package proxy

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

// errServerNameRead stops the handshake once the ClientHello has been read.
var errServerNameRead = errors.New("server name read")

// connListener is a net.Listener fed with connections the proxy has already decrypted, so http.Server can serve them.
type connListener struct {
	conns     chan net.Conn
	done      chan struct{}
	addr      net.Addr
	closeOnce sync.Once
}

// hand passes conn to the HTTP server, or closes it if the server has stopped.
func (l *connListener) hand(conn net.Conn) {
	select {
	case l.conns <- conn:
	case <-l.done:
		conn.Close()
	}
}

// Accept returns the next decrypted connection.
func (l *connListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close stops Accept from returning more connections.
func (l *connListener) Close() error {
	l.closeOnce.Do(func() { close(l.done) })

	return nil
}

// Addr returns the address of the listener the connections came from.
func (l *connListener) Addr() net.Addr {
	return l.addr
}

// countedConn calls release when first closed, taking itself off a count of open connections, as netutil.LimitListener releases a connection's slot.
type countedConn struct {
	net.Conn
	release func()
	closed  atomic.Bool
}

func (c *countedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.release()
	}

	return c.Conn.Close()
}

// bufferPool reuses the buffers ReverseProxy copies bodies through, as httputil.BufferPool is meant for; its zero value is ready to use.
type bufferPool struct{ pool sync.Pool }

func (b *bufferPool) Get() []byte {
	if buf, ok := b.pool.Get().(*[]byte); ok {
		return *buf
	}

	return make([]byte, 32<<10)
}

func (b *bufferPool) Put(buf []byte) { b.pool.Put(&buf) }

// readServerName reads the ClientHello from conn and returns its server name and a connection that replays the bytes read.
func readServerName(conn net.Conn) (string, net.Conn, error) {
	var recorded bytes.Buffer
	var serverName string
	var sawHello bool
	err := tls.Server(readOnlyConn{Conn: conn, reader: io.TeeReader(conn, &recorded)}, &tls.Config{
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			serverName, sawHello = hello.ServerName, true

			return nil, errServerNameRead
		},
	}).Handshake()
	if !sawHello {
		return "", nil, err
	}

	return serverName, replayConn{Conn: conn, reader: io.MultiReader(&recorded, conn)}, nil
}

// readOnlyConn lets crypto/tls parse a ClientHello without anything being written back to the client.
type readOnlyConn struct {
	net.Conn
	reader io.Reader
}

func (c readOnlyConn) Read(p []byte) (int, error)  { return c.reader.Read(p) }
func (c readOnlyConn) Write(p []byte) (int, error) { return 0, io.ErrClosedPipe }

// replayConn returns the bytes already read before continuing with the underlying connection.
type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c replayConn) Read(p []byte) (int, error) { return c.reader.Read(p) }
