// ©Hayabusa Cloud Co., Ltd. 2026. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock

import (
	"unsafe"

	"code.hybscloud.com/zcall"
)

// UDPMessage describes one entry in a UDP send or receive batch.
type UDPMessage struct {
	// Addr is the destination on send and the source on receive.
	// A nil destination uses the connected peer. An explicit destination
	// applies only to this entry and leaves the connected peer unchanged.
	Addr *UDPAddr

	// Buffers holds successive parts of one payload. With no buffers, a
	// send transmits an empty payload and a receive discards the payload.
	Buffers [][]byte

	// OOB holds control data. A send uses all of OOB. A receive fills
	// OOB[:NN] without changing the slice length.
	OOB []byte

	// Flags reports receive flags, including [MSG_TRUNC] for a truncated
	// payload and [MSG_CTRUNC] for truncated control data.
	Flags int

	// N counts payload bytes sent or copied across Buffers. On receive,
	// N == 0 indicates an empty payload only when [MSG_TRUNC] is clear.
	N int

	// NN counts control bytes submitted on send or copied into OOB on receive.
	NN int
}

// SendMessages sends a batch in one nonblocking system call, ignoring the
// write deadline. It returns the number of messages sent and any error.
// If the first send would block, it returns (0, iox.ErrWouldBlock).
//
// A short send can return a nil error. If the call sends k messages,
// only msgs[:k] have updated N and NN counts. To continue, pass msgs[k:].
func (c *UDPConn) SendMessages(msgs []UDPMessage) (int, error) {
	if len(msgs) == 0 {
		return 0, nil
	}

	raw := c.fd.Raw()
	if raw < 0 {
		return 0, ErrClosed
	}

	// Allocate mmsghdr array and iovec arrays
	mmsghdrs := make([]zcall.Mmsghdr, len(msgs))
	iovecs := make([][]zcall.Iovec, len(msgs))
	sockaddrs := make([]RawSockaddrAny, len(msgs))

	for i := range msgs {
		msg := &msgs[i]

		// Build iovec array for this message
		if len(msg.Buffers) > 0 {
			iovecs[i] = make([]zcall.Iovec, len(msg.Buffers))
			for j, buf := range msg.Buffers {
				if len(buf) > 0 {
					iovecs[i][j].Base = &buf[0]
					iovecs[i][j].Len = uint64(len(buf))
				}
			}
			mmsghdrs[i].Hdr.Iov = &iovecs[i][0]
			mmsghdrs[i].Hdr.Iovlen = uint64(len(msg.Buffers))
		}

		// Set destination address
		if msg.Addr != nil {
			encodeSockaddr(msg.Addr, &sockaddrs[i])
			mmsghdrs[i].Hdr.Name = (*byte)(unsafe.Pointer(&sockaddrs[i]))
			mmsghdrs[i].Hdr.Namelen = SizeofSockaddrAny
		}

		// Set OOB data
		if len(msg.OOB) > 0 {
			mmsghdrs[i].Hdr.Control = &msg.OOB[0]
			mmsghdrs[i].Hdr.Controllen = uint64(len(msg.OOB))
		}
	}

	n, errno := zcall.Sendmmsg(uintptr(raw), unsafe.Pointer(&mmsghdrs[0]), uintptr(len(msgs)), 0)
	if errno != 0 {
		return 0, errFromErrno(errno)
	}

	for i := range n {
		msgs[i].N = int(mmsghdrs[i].Len)
		msgs[i].NN = len(msgs[i].OOB)
	}

	return int(n), nil
}

// RecvMessages receives a batch in one nonblocking system call, ignoring the
// read deadline. It returns the number of messages received and any error.
// With a nonempty batch and no data available, it returns (0, iox.ErrWouldBlock).
//
// Supply payload and control buffers in each entry. If the call receives
// k messages, inspect only msgs[:k]. Empty and truncated messages each
// count as one entry. Check Flags for truncation before using the data.
func (c *UDPConn) RecvMessages(msgs []UDPMessage) (int, error) {
	if len(msgs) == 0 {
		return 0, nil
	}

	raw := c.fd.Raw()
	if raw < 0 {
		return 0, ErrClosed
	}

	// Allocate mmsghdr array and iovec arrays
	mmsghdrs := make([]zcall.Mmsghdr, len(msgs))
	iovecs := make([][]zcall.Iovec, len(msgs))
	sockaddrs := make([]RawSockaddrInet6, len(msgs))

	for i := range msgs {
		msg := &msgs[i]

		// Set up sockaddr for receiving source address
		mmsghdrs[i].Hdr.Name = (*byte)(unsafe.Pointer(&sockaddrs[i]))
		mmsghdrs[i].Hdr.Namelen = SizeofSockaddrInet6

		// Build iovec array for this message
		if len(msg.Buffers) > 0 {
			iovecs[i] = make([]zcall.Iovec, len(msg.Buffers))
			for j, buf := range msg.Buffers {
				if len(buf) > 0 {
					iovecs[i][j].Base = &buf[0]
					iovecs[i][j].Len = uint64(len(buf))
				}
			}
			mmsghdrs[i].Hdr.Iov = &iovecs[i][0]
			mmsghdrs[i].Hdr.Iovlen = uint64(len(msg.Buffers))
		}

		// Set OOB buffer
		if len(msg.OOB) > 0 {
			mmsghdrs[i].Hdr.Control = &msg.OOB[0]
			mmsghdrs[i].Hdr.Controllen = uint64(len(msg.OOB))
		}
	}

	n, errno := zcall.Recvmmsg(uintptr(raw), unsafe.Pointer(&mmsghdrs[0]), uintptr(len(msgs)), zcall.MSG_DONTWAIT, nil)
	if errno != 0 {
		return 0, errFromErrno(errno)
	}

	// Update fields for each received message
	for i := range n {
		msgs[i].Addr = decodeUDPAddr(&sockaddrs[i])
		msgs[i].Flags = int(mmsghdrs[i].Hdr.Flags)
		msgs[i].N = int(mmsghdrs[i].Len)
		msgs[i].NN = int(mmsghdrs[i].Hdr.Controllen)
	}

	return int(n), nil
}

// encodeSockaddr encodes a UDPAddr into a RawSockaddrAny.
func encodeSockaddr(addr *UDPAddr, raw *RawSockaddrAny) {
	if addr == nil {
		return
	}

	if ip4 := addr.IP.To4(); ip4 != nil {
		sa := (*RawSockaddrInet4)(unsafe.Pointer(raw))
		sa.Family = AF_INET
		sa.Port = htons(uint16(addr.Port))
		copy(sa.Addr[:], ip4)
	} else {
		sa := (*RawSockaddrInet6)(unsafe.Pointer(raw))
		sa.Family = AF_INET6
		sa.Port = htons(uint16(addr.Port))
		if ip6 := addr.IP.To16(); ip6 != nil {
			copy(sa.Addr[:], ip6)
		}
		sa.ScopeID = zoneToScopeID(addr.Zone)
	}
}

// SendMessagesAdaptive retries [UDPConn.SendMessages] on iox.ErrWouldBlock
// while the write deadline is in the future. It returns after the first
// successful call, even if some messages remain unsent.
func (c *UDPConn) SendMessagesAdaptive(msgs []UDPMessage) (int, error) {
	return adaptiveWrite(func() (int, error) {
		return c.SendMessages(msgs)
	}, &c.deadline)
}

// RecvMessagesAdaptive retries [UDPConn.RecvMessages] on iox.ErrWouldBlock
// while the read deadline is in the future. It returns after the first
// successful call, even if the batch has room for more.
func (c *UDPConn) RecvMessagesAdaptive(msgs []UDPMessage) (int, error) {
	return adaptiveRead(func() (int, error) {
		return c.RecvMessages(msgs)
	}, &c.deadline)
}
