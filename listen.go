package proxy

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"unsafe"
)

// soOriginalDst is SOL_IP/SO_ORIGINAL_DST on Linux, which is where the
// redirect keeps the destination it rewrote: on the accepted socket, as an
// option that answers with the address the guest dialed before the rewrite.
// The typed getters in the syscall package do not reach it, so the read goes
// through the raw call, and the shape of the answer is the shape the kernel
// sends: a sockaddr_in, family, port, address, and padding the kernel zeros.
const soOriginalDst = 80

// tcpListener makes the listener both modes share, from the raw socket the
// kernel knows them by. The net package's listener would do, except that it
// does not hand its accepted sockets' file descriptors back, and the
// redirect's original destination is read off the descriptor — so the accept
// is the library's in both modes, and the difference between the modes is
// one socket option set before the bind.
func tcpListener(listen string, transparent bool) (net.Listener, error) {
	host, portText, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, fmt.Errorf("the listener's address %s has no port to bind: %w", listen, err)
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return nil, fmt.Errorf("the listener's port %s is not a port: %w", portText, err)
	}
	ip := net.ParseIP(host).To4()
	if ip == nil {
		return nil, fmt.Errorf("the listener's address %s is not an address this listener can bind", host)
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, syscall.IPPROTO_TCP)
	if err != nil {
		return nil, fmt.Errorf("opening the listener socket: %w", err)
	}
	fail := func(err error) (net.Listener, error) {
		_ = syscall.Close(fd)
		return nil, err
	}
	if err := syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		return fail(fmt.Errorf("the listener socket could not take SO_REUSEADDR: %w", err))
	}
	if transparent {
		// SO_IP_TRANSPARENT before the bind, because a socket that does not
		// carry it cannot receive what the TPROXY rule delivers, and a
		// socket bound to loopback cannot talk to a guest that is not on
		// loopback.
		if err := syscall.SetsockoptInt(fd, syscall.SOL_IP, syscall.IP_TRANSPARENT, 1); err != nil {
			return fail(fmt.Errorf("the listener socket could not take SO_IP_TRANSPARENT: %w", err))
		}
	}
	if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{ip[0], ip[1], ip[2], ip[3]}, Port: port}); err != nil {
		return fail(fmt.Errorf("binding the listener to %s: %w", listen, err))
	}
	if err := syscall.Listen(fd, 128); err != nil {
		return fail(fmt.Errorf("the listener would not listen: %w", err))
	}
	// The address the kernel actually bound, which is what a port-0 bind is
	// for: the consumer's redirect points where the listener stood, and a
	// bind to nothing is not a place to point it.
	l := &rawListener{fd: fd, transparent: transparent, closed: make(chan struct{})}
	if sa, err := syscall.Getsockname(fd); err == nil {
		if sa4, ok := sa.(*syscall.SockaddrInet4); ok {
			l.addr = &net.TCPAddr{IP: net.IPv4(sa4.Addr[0], sa4.Addr[1], sa4.Addr[2], sa4.Addr[3]), Port: sa4.Port}
		}
	}
	return l, nil
}

// rawListener accepts on the raw socket and, in the mode that has a
// destination to recover, recovers it where it can be recovered: off the
// descriptor, before the connection is wrapped and the descriptor is gone.
type rawListener struct {
	fd          int
	transparent bool
	addr        net.Addr
	closeOnce   sync.Once
	closed      chan struct{}
}

func (l *rawListener) Accept() (net.Conn, error) {
	nfd, _, err := syscall.Accept(l.fd)
	if err != nil {
		select {
		case <-l.closed:
			return nil, net.ErrClosed
		default:
			return nil, err
		}
	}
	var ip net.IP
	var port int
	if !l.transparent {
		ip, port, _ = originalDstFd(nfd)
	}
	f := os.NewFile(uintptr(nfd), "sb-proxy")
	conn, err := net.FileConn(f)
	// FileConn dups the descriptor into the conn, so the wrapper's own
	// handle goes now; the socket itself lives on in the conn.
	_ = f.Close()
	if err != nil {
		return nil, err
	}
	if ip != nil {
		return &dstConn{Conn: conn, dst: ip, port: port}, nil
	}
	return conn, nil
}

func (l *rawListener) Close() error {
	var err error
	l.closeOnce.Do(func() {
		close(l.closed)
		err = syscall.Close(l.fd)
	})
	return err
}

func (l *rawListener) Addr() net.Addr {
	return l.addr
}

// dstConn is an accepted connection that the kernel told the destination of,
// carrying the telling with the connection.
type dstConn struct {
	net.Conn
	dst  net.IP
	port int
}

// OrigDst is the destination the kernel kept for this connection, when the
// kernel kept one.
func (c *dstConn) OrigDst() (net.IP, int, bool) {
	return c.dst, c.port, true
}

// originalDstFd is the read itself, on a descriptor the library still owns.
func originalDstFd(fd int) (net.IP, int, bool) {
	var addr [16]byte
	var length uintptr = uintptr(len(addr))
	_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT,
		uintptr(fd), syscall.IPPROTO_IP, soOriginalDst,
		uintptr(unsafe.Pointer(&addr[0])), uintptr(unsafe.Pointer(&length)), 0)
	if errno != 0 || int(length) < 8 {
		return nil, 0, false
	}
	// sockaddr_in: family, then the port big-endian, then the address.
	port := int(uint16(addr[2]))<<8 | int(uint16(addr[3]))
	ip := net.IPv4(addr[4], addr[5], addr[6], addr[7]).To4()
	if port == 0 || ip == nil || ip.IsUnspecified() {
		return nil, 0, false
	}
	return ip, port, true
}
