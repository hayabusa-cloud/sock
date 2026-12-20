// ©Hayabusa Cloud Co., Ltd. 2025. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

// SCTP (Stream Control Transmission Protocol) socket implementation.
//
// Platform: Linux-only. This file is constrained by //go:build linux.
// SCTP requires the Linux kernel SCTP module to be loaded (modprobe sctp).
// Darwin and FreeBSD do not have native kernel SCTP support.
//
// SCTP provides reliable, message-oriented transport with features including:
//   - Multi-streaming: Multiple independent streams within a single association
//   - Multi-homing: Multiple IP addresses per endpoint for redundancy
//   - Message boundaries: Preserves application message boundaries (unlike TCP)
//   - Ordered and unordered delivery modes
//
// Two socket modes are supported:
//   - SOCK_SEQPACKET (one-to-many): Single socket handles multiple associations
//   - SOCK_STREAM (one-to-one): TCP-like semantics with single association

package sock

import (
	"io"
	"net"
	"runtime"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"code.hybscloud.com/iofd"
	"code.hybscloud.com/zcall"
)

// SCTPSocket represents an SCTP socket.
// SCTP provides reliable, message-oriented transport with multi-streaming.
// Use NewSCTPSocket4/6 for SOCK_SEQPACKET (one-to-many) or
// NewSCTPStreamSocket4/6 for SOCK_STREAM (one-to-one) semantics.
type SCTPSocket struct {
	*NetSocket
}

// NewSCTPSocket4 creates a new IPv4 SCTP socket with SOCK_SEQPACKET (one-to-many).
func NewSCTPSocket4() (*SCTPSocket, error) {
	sock, err := NewNetSocket(zcall.AF_INET, zcall.SOCK_SEQPACKET, IPPROTO_SCTP)
	if err != nil {
		return nil, err
	}
	if err := applySCTPDefaults(sock.fd); err != nil {
		sock.Close()
		return nil, err
	}
	return &SCTPSocket{NetSocket: sock}, nil
}

// NewSCTPSocket6 creates a new IPv6 SCTP socket with SOCK_SEQPACKET (one-to-many).
func NewSCTPSocket6() (*SCTPSocket, error) {
	sock, err := NewNetSocket(zcall.AF_INET6, zcall.SOCK_SEQPACKET, IPPROTO_SCTP)
	if err != nil {
		return nil, err
	}
	if err := applySCTPDefaults(sock.fd); err != nil {
		sock.Close()
		return nil, err
	}
	return &SCTPSocket{NetSocket: sock}, nil
}

// NewSCTPStreamSocket4 creates a new IPv4 SCTP socket with SOCK_STREAM (one-to-one).
func NewSCTPStreamSocket4() (*SCTPSocket, error) {
	sock, err := NewNetSocket(zcall.AF_INET, zcall.SOCK_STREAM, IPPROTO_SCTP)
	if err != nil {
		return nil, err
	}
	if err := applySCTPDefaults(sock.fd); err != nil {
		sock.Close()
		return nil, err
	}
	return &SCTPSocket{NetSocket: sock}, nil
}

// NewSCTPStreamSocket6 creates a new IPv6 SCTP socket with SOCK_STREAM (one-to-one).
func NewSCTPStreamSocket6() (*SCTPSocket, error) {
	sock, err := NewNetSocket(zcall.AF_INET6, zcall.SOCK_STREAM, IPPROTO_SCTP)
	if err != nil {
		return nil, err
	}
	if err := applySCTPDefaults(sock.fd); err != nil {
		sock.Close()
		return nil, err
	}
	return &SCTPSocket{NetSocket: sock}, nil
}

// applySCTPDefaults sets socket options for SCTP.
func applySCTPDefaults(fd *iofd.FD) error {
	if err := SetReuseAddr(fd, true); err != nil {
		return err
	}
	if err := SetReusePort(fd, true); err != nil {
		return err
	}
	return nil
}

// Protocol returns the socket type (SOCK_STREAM or SOCK_SEQPACKET).
func (s *SCTPSocket) Protocol() UnderlyingProtocol {
	switch s.typ & 0xF { // Mask off flags
	case SOCK_STREAM:
		return UnderlyingProtocolStream
	case SOCK_SEQPACKET:
		return UnderlyingProtocolSeqPacket
	default:
		return UnderlyingProtocolSeqPacket
	}
}

// SCTPConn represents an SCTP connection with adaptive I/O support.
// Dialers and listeners use one-to-one (SOCK_STREAM) sockets.
// For one-to-many sockets, use [NewSCTPSocket4] or [NewSCTPSocket6].
//
// By default, Read/Write are non-blocking and return iox.ErrWouldBlock immediately.
// When a deadline is set via SetDeadline/SetReadDeadline/SetWriteDeadline,
// operations will retry with backoff until success or deadline exceeded.
type SCTPConn struct {
	*SCTPSocket
	laddr    *SCTPAddr
	raddr    *SCTPAddr
	deadline deadlineState
}

// LocalAddr returns the local address.
//
//go:nosplit
func (c *SCTPConn) LocalAddr() Addr { return c.laddr }

// RemoteAddr returns the remote address.
//
//go:nosplit
func (c *SCTPConn) RemoteAddr() Addr { return c.raddr }

// SetDeadline sets both read and write deadlines.
// A zero value disables the deadline (pure non-blocking mode).
// When a deadline is set, Read/Write will retry with backoff until
// success or deadline exceeded (returns ErrTimedOut).
func (c *SCTPConn) SetDeadline(t time.Time) error {
	c.deadline.setDeadline(t)
	return nil
}

// SetReadDeadline sets the read deadline.
// A zero value disables the deadline (pure non-blocking mode).
func (c *SCTPConn) SetReadDeadline(t time.Time) error {
	c.deadline.setReadDeadline(t)
	return nil
}

// SetWriteDeadline sets the write deadline.
// A zero value disables the deadline (pure non-blocking mode).
func (c *SCTPConn) SetWriteDeadline(t time.Time) error {
	c.deadline.setWriteDeadline(t)
	return nil
}

// Read reads data from the connection with adaptive I/O.
// If no deadline is set, returns immediately with iox.ErrWouldBlock if not ready.
// If a deadline is set, retries with backoff until success or deadline exceeded.
// On a stream, an empty p returns (0, nil). A nonempty p lets Read
// report io.EOF after the peer finishes sending and its data is drained.
// For seqpacket-mode sockets, (0, nil) indicates an empty message.
func (c *SCTPConn) Read(p []byte) (int, error) {
	n, err := adaptiveRead(func() (int, error) {
		return c.fd.Read(p)
	}, &c.deadline)
	if n == 0 && err == nil && len(p) != 0 && c.Protocol() == UnderlyingProtocolStream {
		return 0, io.EOF
	}
	return n, err
}

// Write writes data to the connection with adaptive I/O.
// If no deadline is set, returns immediately with iox.ErrWouldBlock if not ready.
// If a deadline is set, retries with backoff until success or deadline exceeded.
func (c *SCTPConn) Write(p []byte) (int, error) {
	return adaptiveWrite(func() (int, error) {
		return c.fd.Write(p)
	}, &c.deadline)
}

// SyscallConn returns a raw handle that borrows c's descriptor.
// Keep c open through each Control, Read, or Write call. Use the descriptor
// number passed to a callback only within that callback.
func (c *SCTPConn) SyscallConn() (syscall.RawConn, error) {
	if c.fd.Raw() < 0 {
		return nil, ErrClosed
	}
	return newRawConn(c.fd), nil
}

// SCTPListener represents an SCTP listener socket with adaptive Accept support.
// By default, Accept is non-blocking and returns iox.ErrWouldBlock immediately.
// When a deadline is set via SetDeadline, Accept will retry with backoff
// until an association arrives or the deadline is exceeded.
type SCTPListener struct {
	*SCTPSocket
	laddr    *SCTPAddr
	deadline atomic.Int64 // Unix nano timestamp, 0 = no deadline
}

// SetDeadline sets the deadline for Accept operations.
// A zero value disables the deadline (pure non-blocking mode).
func (l *SCTPListener) SetDeadline(t time.Time) error {
	l.deadline.Store(deadlineNanos(t))
	return nil
}

// Accept accepts an incoming SCTP association with adaptive I/O.
// If no deadline is set, returns immediately with iox.ErrWouldBlock if no association pending.
// If a deadline is set, retries with backoff until success or deadline exceeded.
func (l *SCTPListener) Accept() (*SCTPConn, error) {
	return adaptiveAccept(func() (*SCTPConn, error) {
		sock, rawAddr, _, err := l.NetSocket.Accept()
		if err != nil {
			return nil, err
		}
		raddr := decodeSCTPAddr(rawAddr)
		conn := &SCTPConn{
			SCTPSocket: &SCTPSocket{NetSocket: sock},
			laddr:      l.laddr,
			raddr:      raddr,
		}
		return conn, nil
	}, l.deadline.Load())
}

// AcceptSocket accepts and returns the underlying Socket interface.
func (l *SCTPListener) AcceptSocket() (Socket, error) {
	conn, err := l.Accept()
	if err != nil {
		return nil, err
	}
	return conn, nil
}

// Addr returns the listener's local address.
//
//go:nosplit
func (l *SCTPListener) Addr() Addr { return l.laddr }

func (s *SCTPSocket) dial(sa Sockaddr, timeout time.Duration) error {
	return waitConnect(s.Connect(sa), timeout, s.connectStatus)
}

// Repeating connect after a refusal can start a new SCTP association.
// Sample readiness without waiting. A refusal can signal POLLERR alone.
func (s *SCTPSocket) connectStatus() error {
	pfd := struct {
		fd      int32
		events  int16
		revents int16
	}{fd: s.fd.Raw(), events: POLLOUT}
	var zero zcall.Timespec
	err := retryInterrupted(func() error {
		n, errno := zcall.Syscall6(syscall.SYS_PPOLL, uintptr(unsafe.Pointer(&pfd)), 1,
			uintptr(unsafe.Pointer(&zero)), 0, 0, 0)
		runtime.KeepAlive(&pfd)
		runtime.KeepAlive(&zero)
		return sctpPollResult(n == 1, errno, pfd.revents)
	})
	if err != nil {
		return err
	}
	if err := GetSocketError(s.fd); err != nil {
		return err
	}
	if pfd.revents&POLLOUT == 0 {
		return ErrNotConnected
	}
	return nil
}

// Only a valid event permits reading SO_ERROR, which consumes the pending error.
func sctpPollResult(ready bool, errno uintptr, revents int16) error {
	if errno != 0 {
		return errFromErrno(errno)
	}
	if !ready {
		return ErrInProgress
	}
	if revents&POLLNVAL != 0 {
		return ErrClosed
	}
	return nil
}

// SCTPDialer provides SCTP connection with configurable timeout.
// By default (zero Timeout), Dial is non-blocking and returns immediately.
// When Timeout is set, Dial retries with backoff until connected or timeout exceeded.
type SCTPDialer struct {
	Timeout time.Duration
}

// SetDialTimeout sets the connection timeout.
// Zero disables the timeout (pure non-blocking mode).
func (d *SCTPDialer) SetDialTimeout(timeout time.Duration) {
	d.Timeout = timeout
}

// Dial4 connects to an IPv4 SCTP address.
// If Timeout is zero, returns immediately (non-blocking, may return ErrInProgress).
// If Timeout is set, retries with backoff until connected or ErrTimedOut.
func (d *SCTPDialer) Dial4(laddr, raddr *SCTPAddr) (*SCTPConn, error) {
	if raddr == nil {
		return nil, ErrInvalidParam
	}
	sock, err := NewSCTPStreamSocket4()
	if err != nil {
		return nil, err
	}
	if laddr != nil {
		sa := sctpAddrToSockaddr4(laddr)
		if err := sock.Bind(sa); err != nil {
			sock.Close()
			return nil, err
		}
	}
	sa := sctpAddrToSockaddr4(raddr)
	err = sock.dial(sa, d.Timeout)
	if err != nil {
		sock.Close()
		return nil, err
	}
	actualLaddr := laddr
	if actualLaddr == nil {
		if sa, err := GetSockname(sock.fd); err == nil {
			if addr := sockaddrToSCTPAddr(sa); addr != nil {
				actualLaddr = addr
			}
		}
	}
	return &SCTPConn{SCTPSocket: sock, laddr: actualLaddr, raddr: raddr}, nil
}

// Dial6 connects to an IPv6 SCTP address.
// If Timeout is zero, returns immediately (non-blocking, may return ErrInProgress).
// If Timeout is set, retries with backoff until connected or ErrTimedOut.
func (d *SCTPDialer) Dial6(laddr, raddr *SCTPAddr) (*SCTPConn, error) {
	if raddr == nil {
		return nil, ErrInvalidParam
	}
	sock, err := NewSCTPStreamSocket6()
	if err != nil {
		return nil, err
	}
	if laddr != nil {
		sa := sctpAddrToSockaddr6(laddr)
		if err := sock.Bind(sa); err != nil {
			sock.Close()
			return nil, err
		}
	}
	sa := sctpAddrToSockaddr6(raddr)
	err = sock.dial(sa, d.Timeout)
	if err != nil {
		sock.Close()
		return nil, err
	}
	actualLaddr := laddr
	if actualLaddr == nil {
		if sa, err := GetSockname(sock.fd); err == nil {
			if addr := sockaddrToSCTPAddr(sa); addr != nil {
				actualLaddr = addr
			}
		}
	}
	return &SCTPConn{SCTPSocket: sock, laddr: actualLaddr, raddr: raddr}, nil
}

// Dial connects to an SCTP address, auto-detecting IPv4/IPv6.
// If Timeout is zero, returns immediately (non-blocking, may return ErrInProgress).
// If Timeout is set, retries with backoff until connected or ErrTimedOut.
func (d *SCTPDialer) Dial(network string, laddr, raddr *SCTPAddr) (*SCTPConn, error) {
	if raddr == nil {
		return nil, ErrInvalidParam
	}
	family := networkIPFamily(network, raddr.IP)
	if family == NetworkIPv4 {
		return d.Dial4(laddr, raddr)
	}
	return d.Dial6(laddr, raddr)
}

// ListenSCTP4 creates an SCTP listener on an IPv4 address.
// Uses SOCK_STREAM (one-to-one) for proper Accept() semantics.
func ListenSCTP4(laddr *SCTPAddr) (*SCTPListener, error) {
	if laddr == nil {
		return nil, ErrInvalidParam
	}
	sock, err := NewSCTPStreamSocket4()
	if err != nil {
		return nil, err
	}
	sa := sctpAddrToSockaddr4(laddr)
	if err := sock.Bind(sa); err != nil {
		sock.Close()
		return nil, err
	}
	if err := sock.Listen(DefaultBacklog); err != nil {
		sock.Close()
		return nil, err
	}
	// Query actual bound address (handles port 0 → ephemeral port)
	actualLaddr := laddr
	if sa, err := GetSockname(sock.fd); err == nil {
		if addr := sockaddrToSCTPAddr(sa); addr != nil {
			actualLaddr = addr
		}
	}
	return &SCTPListener{SCTPSocket: sock, laddr: actualLaddr}, nil
}

// ListenSCTP6 creates an SCTP listener on an IPv6 address.
// Uses SOCK_STREAM (one-to-one) for proper Accept() semantics.
func ListenSCTP6(laddr *SCTPAddr) (*SCTPListener, error) {
	if laddr == nil {
		return nil, ErrInvalidParam
	}
	sock, err := NewSCTPStreamSocket6()
	if err != nil {
		return nil, err
	}
	sa := sctpAddrToSockaddr6(laddr)
	if err := sock.Bind(sa); err != nil {
		sock.Close()
		return nil, err
	}
	if err := sock.Listen(DefaultBacklog); err != nil {
		sock.Close()
		return nil, err
	}
	// Query actual bound address (handles port 0 → ephemeral port)
	actualLaddr := laddr
	if sa, err := GetSockname(sock.fd); err == nil {
		if addr := sockaddrToSCTPAddr(sa); addr != nil {
			actualLaddr = addr
		}
	}
	return &SCTPListener{SCTPSocket: sock, laddr: actualLaddr}, nil
}

// ListenSCTP creates an SCTP listener, auto-detecting IPv4/IPv6.
func ListenSCTP(network string, laddr *SCTPAddr) (*SCTPListener, error) {
	if laddr == nil {
		return nil, ErrInvalidParam
	}
	family := networkIPFamily(network, laddr.IP)
	if family == NetworkIPv4 {
		return ListenSCTP4(laddr)
	}
	return ListenSCTP6(laddr)
}

// DialSCTP4 initiates a non-blocking SCTP connection to an IPv4 address.
//
// Unlike blocking dialers, this function returns immediately once the connection
// attempt starts. The SCTP handshake may still be in progress when this
// function returns (ErrInProgress is silently ignored).
//
// To wait for connection completion, use SCTPDialer with a timeout set.
func DialSCTP4(laddr, raddr *SCTPAddr) (*SCTPConn, error) {
	if raddr == nil {
		return nil, ErrInvalidParam
	}
	sock, err := NewSCTPStreamSocket4()
	if err != nil {
		return nil, err
	}
	if laddr != nil {
		sa := sctpAddrToSockaddr4(laddr)
		if err := sock.Bind(sa); err != nil {
			sock.Close()
			return nil, err
		}
	}
	sa := sctpAddrToSockaddr4(raddr)
	if err := sock.Connect(sa); err != nil && err != ErrInProgress {
		sock.Close()
		return nil, err
	}
	actualLaddr := laddr
	if actualLaddr == nil {
		if sa, err := GetSockname(sock.fd); err == nil {
			if addr := sockaddrToSCTPAddr(sa); addr != nil {
				actualLaddr = addr
			}
		}
	}
	return &SCTPConn{SCTPSocket: sock, laddr: actualLaddr, raddr: raddr}, nil
}

// DialSCTP6 initiates a non-blocking SCTP connection to an IPv6 address.
//
// Unlike blocking dialers, this function returns immediately once the connection
// attempt starts. The SCTP handshake may still be in progress when this
// function returns (ErrInProgress is silently ignored).
//
// To wait for connection completion, use SCTPDialer with a timeout set.
func DialSCTP6(laddr, raddr *SCTPAddr) (*SCTPConn, error) {
	if raddr == nil {
		return nil, ErrInvalidParam
	}
	sock, err := NewSCTPStreamSocket6()
	if err != nil {
		return nil, err
	}
	if laddr != nil {
		sa := sctpAddrToSockaddr6(laddr)
		if err := sock.Bind(sa); err != nil {
			sock.Close()
			return nil, err
		}
	}
	sa := sctpAddrToSockaddr6(raddr)
	if err := sock.Connect(sa); err != nil && err != ErrInProgress {
		sock.Close()
		return nil, err
	}
	actualLaddr := laddr
	if actualLaddr == nil {
		if sa, err := GetSockname(sock.fd); err == nil {
			if addr := sockaddrToSCTPAddr(sa); addr != nil {
				actualLaddr = addr
			}
		}
	}
	return &SCTPConn{SCTPSocket: sock, laddr: actualLaddr, raddr: raddr}, nil
}

// DialSCTP initiates a non-blocking SCTP connection, auto-detecting IPv4/IPv6.
//
// Unlike blocking dialers, this function returns immediately once the connection
// attempt starts. The SCTP handshake may still be in progress when this
// function returns (ErrInProgress is silently ignored).
//
// To wait for connection completion, use SCTPDialer with a timeout set.
func DialSCTP(network string, laddr, raddr *SCTPAddr) (*SCTPConn, error) {
	if raddr == nil {
		return nil, ErrInvalidParam
	}
	family := networkIPFamily(network, raddr.IP)
	if family == NetworkIPv4 {
		return DialSCTP4(laddr, raddr)
	}
	return DialSCTP6(laddr, raddr)
}

// Helper functions

func sctpAddrToSockaddr4(addr *SCTPAddr) *SockaddrInet4 {
	var ip [4]byte
	if addr.IP != nil {
		if ip4 := addr.IP.To4(); ip4 != nil {
			copy(ip[:], ip4)
		}
	}
	return NewSockaddrInet4(ip, uint16(addr.Port))
}

func sctpAddrToSockaddr6(addr *SCTPAddr) *SockaddrInet6 {
	var ip [16]byte
	if addr.IP != nil {
		if ip6 := addr.IP.To16(); ip6 != nil {
			copy(ip[:], ip6)
		}
	}
	return NewSockaddrInet6(ip, uint16(addr.Port), zoneToScopeID(addr.Zone))
}

func sockaddrToSCTPAddr(sa Sockaddr) *SCTPAddr {
	if sa == nil {
		return nil
	}
	switch s := sa.(type) {
	case *SockaddrInet4:
		return &SCTPAddr{IP: net.IP(s.raw.Addr[:]), Port: int(ntohs(s.raw.Port))}
	case *SockaddrInet6:
		return &SCTPAddr{IP: net.IP(s.raw.Addr[:]), Port: int(ntohs(s.raw.Port)), Zone: scopeIDToZone(s.raw.ScopeID)}
	}
	return nil
}

func decodeSCTPAddr(raw *RawSockaddrAny) *SCTPAddr {
	if raw == nil {
		return nil
	}
	switch raw.Addr.Family {
	case AF_INET:
		sa := (*RawSockaddrInet4)(unsafe.Pointer(raw))
		return &SCTPAddr{
			IP:   net.IP(sa.Addr[:]),
			Port: int(ntohs(sa.Port)),
		}
	case AF_INET6:
		sa := (*RawSockaddrInet6)(unsafe.Pointer(raw))
		return &SCTPAddr{
			IP:   net.IP(sa.Addr[:]),
			Port: int(ntohs(sa.Port)),
			Zone: scopeIDToZone(sa.ScopeID),
		}
	}
	return nil
}

// Compile-time interface assertions
var (
	_ Socket = (*SCTPSocket)(nil)
	_ Socket = (*SCTPConn)(nil)
	_ Conn   = (*SCTPConn)(nil)
)
