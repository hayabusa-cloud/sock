// ©Hayabusa Cloud Co., Ltd. 2025. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

// Package sock provides nonblocking TCP, UDP, and Unix domain sockets
// with direct access to their file descriptors. Linux also supports SCTP
// and, with the rawsock build tag and CAP_NET_RAW, raw IP sockets.
//
// # Readiness and deadlines
//
// By default, Read, Write, and Accept return [iox.ErrWouldBlock]
// when the socket is not ready. Retry when it becomes readable or writable.
// A connection deadline lets the call retry with backoff. If it still
// would block when the deadline is checked, it returns [ErrTimedOut].
// A listener uses the deadline in effect when Accept starts.
//
// [DialTCP] and [DialSCTP] can return a connection and a nil error while
// the handshake is pending. In that case, [TCPDialer] and [SCTPDialer]
// with zero Timeout close the socket and return nil and [ErrInProgress].
// Set a positive Timeout on the dialer to wait for the handshake.
//
// # Streams and datagrams
//
// Account for the count before handling the error. A short stream write
// leaves only the unwritten suffix to send. With a nonempty buffer,
// [TCPConn.Read] returns [io.EOF] after the last byte from a peer that has
// finished sending. At that point [NetSocket.Read] returns zero and nil.
//
// [UDPConn.Read] consumes one datagram on success, even with an empty buffer.
// Bytes that do not fit are discarded. With a nonempty buffer, zero and nil
// means an empty datagram arrived. Use [UDPConn.ReadFrom] for the sender's
// address and [UDPConn.WriteTo] to reply.
//
// # Addresses and descriptors
//
// [TCPAddr], [UDPAddr], and [UnixAddr] are aliases for the corresponding
// net types. [Sockaddr] exposes the underlying kernel address directly.
// Listener Accept methods return concrete connections.
//
// [NetSocket.FD] returns a borrowed [iofd.FD]. Keep the socket open until
// all operations using it have finished, including calls on a handle from
// [TCPConn.SyscallConn]. Use [iofd.FD.Dup] for a descriptor you can close
// independently.
package sock
