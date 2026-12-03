package accounthttp

import (
	"net"
	"sync"
)

type limitedListener struct {
	net.Listener
	slots chan struct{}
}
type limitedConnection struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConnection) Close() error { err := c.Conn.Close(); c.once.Do(c.release); return err }

// Listen caps accepted connections as well as concurrent handlers. Excess
// connections are closed immediately rather than creating unbounded waiters.
func Listen(address string, max int) (net.Listener, error) {
	l, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	return &limitedListener{Listener: l, slots: make(chan struct{}, max)}, nil
}
func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConnection{Conn: c, release: func() { <-l.slots }}, nil
		default:
			c.Close()
		}
	}
}
