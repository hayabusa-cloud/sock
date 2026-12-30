// ©Hayabusa Cloud Co., Ltd. 2025. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock

import (
	"unsafe"

	"code.hybscloud.com/zcall"
)

// ReadMsgUDP reads a message from the connection, copying the payload into b
// and the associated out-of-band data into oob. It returns the number of bytes
// copied into b, the number of bytes copied into oob, the flags set on the
// message, and the source address of the message.
//
// Even when err is nil, check flags for [MSG_TRUNC] (payload) and
// [MSG_CTRUNC] (control data). Any bytes that did not fit are lost.
// The next read starts a new message.
//
// If a UDP_GRO control message is present in oob[:oobn], its segment size
// tells you how to split b[:n] into datagrams. See [SetUDPGRO].
//
// Other control messages can carry packet information and timestamps.
// The packages golang.org/x/net/ipv4 and golang.org/x/net/ipv6 can be used
// to manipulate IP-level socket options in oob.
//
// By default, this operation is non-blocking and returns iox.ErrWouldBlock
// if no data is available. When a read deadline is set via SetReadDeadline,
// the operation retries with backoff until success or deadline exceeded.
func (c *UDPConn) ReadMsgUDP(b, oob []byte) (n, oobn, flags int, addr *UDPAddr, err error) {
	return adaptiveReadMsg(func() (int, int, int, *UDPAddr, error) {
		return c.readMsgUDP(b, oob)
	}, &c.deadline)
}

func (c *UDPConn) readMsgUDP(b, oob []byte) (n, oobn, flags int, addr *UDPAddr, err error) {
	raw := c.fd.Raw()
	if raw < 0 {
		return 0, 0, 0, nil, ErrClosed
	}

	var rsa RawSockaddrInet6
	var iov zcall.Iovec
	if len(b) > 0 {
		iov.Base = &b[0]
		iov.Len = uint64(len(b))
	}

	msg := zcall.Msghdr{
		Name:    (*byte)(unsafe.Pointer(&rsa)),
		Namelen: SizeofSockaddrInet6,
		Iov:     &iov,
		Iovlen:  1,
	}
	if len(oob) > 0 {
		msg.Control = &oob[0]
		msg.Controllen = uint64(len(oob))
	}

	rn, errno := zcall.Recvmsg(uintptr(raw), unsafe.Pointer(&msg), 0)
	if errno != 0 {
		return 0, 0, 0, nil, errFromErrno(errno)
	}

	return int(rn), int(msg.Controllen), int(msg.Flags), decodeUDPAddr(&rsa), nil
}

// WriteMsgUDP writes a message to addr via c if c isn't connected, or to c's
// remote address if c is connected (in which case addr must be nil). The payload
// is copied from b and the associated out-of-band data is copied from oob.
// It returns the number of payload and out-of-band bytes written.
//
// This method supports ancillary data (control messages) for advanced use cases
// such as setting packet info, timestamps, or other socket options.
// The packages golang.org/x/net/ipv4 and golang.org/x/net/ipv6 can be used
// to manipulate IP-level socket options in oob.
//
// By default, this operation is non-blocking and returns iox.ErrWouldBlock
// if the socket buffer is full. When a write deadline is set via SetWriteDeadline,
// the operation retries with backoff until success or deadline exceeded.
func (c *UDPConn) WriteMsgUDP(b, oob []byte, addr *UDPAddr) (n, oobn int, err error) {
	return adaptiveWriteMsg(func() (int, int, error) {
		return c.writeMsgUDP(b, oob, addr)
	}, &c.deadline)
}

func (c *UDPConn) writeMsgUDP(b, oob []byte, addr *UDPAddr) (n, oobn int, err error) {
	raw := c.fd.Raw()
	if raw < 0 {
		return 0, 0, ErrClosed
	}

	var iov zcall.Iovec
	if len(b) > 0 {
		iov.Base = &b[0]
		iov.Len = uint64(len(b))
	}

	msg := zcall.Msghdr{
		Iov:    &iov,
		Iovlen: 1,
	}

	// Set destination address if provided
	if addr != nil {
		var sa Sockaddr
		if addr.IP.To4() != nil {
			sa = udpAddrToSockaddr4(addr)
		} else {
			sa = udpAddrToSockaddr6(addr)
		}
		ptr, length := sa.Raw()
		msg.Name = (*byte)(ptr)
		msg.Namelen = length
	}

	if len(oob) > 0 {
		msg.Control = &oob[0]
		msg.Controllen = uint64(len(oob))
	}

	wn, errno := zcall.Sendmsg(uintptr(raw), unsafe.Pointer(&msg), 0)
	if errno != 0 {
		return 0, 0, errFromErrno(errno)
	}

	return int(wn), len(oob), nil
}
