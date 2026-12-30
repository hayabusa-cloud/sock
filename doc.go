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
// A read or write that would block checks the current connection deadline.
// A future deadline enables retries with backoff. An expired deadline yields
// [ErrTimedOut]. If you clear the deadline with time.Time{}, a pending call
// returns [iox.ErrWouldBlock] the next time it would block.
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
// leaves only the unwritten suffix to send. On a stream, Read with an empty
// buffer returns (0, nil) without consuming data. With a nonempty buffer,
// [TCPConn.Read] reports [io.EOF] once the peer has finished sending and
// its data has been drained. At that point [NetSocket.Read] returns (0, nil).
//
// By default, [UDPConn.Read] takes one queued datagram and discards any
// bytes that do not fit. Use a nonempty buffer to distinguish an empty
// datagram (0, nil) from an empty queue (0, [iox.ErrWouldBlock]).
// Use [UDPConn.ReadFrom] for the sender's address and [UDPConn.WriteTo] to reply.
//
// On Linux, UDP_SEGMENT can split one write into several datagrams.
// UDP_GRO can combine several datagrams in one read. Use ReadMsgUDP
// to retrieve the segment size from the accompanying control message.
//
// # Addresses and descriptors
//
// [TCPAddr], [UDPAddr], and [UnixAddr] are aliases for the corresponding
// net types. [Sockaddr] exposes the underlying kernel address directly.
// Built-in listeners return concrete connections from Accept and a
// [Socket] from AcceptSocket. To implement [ListenerSocket], embed a
// listener in a wrapper and have its Accept method call AcceptSocket.
//
// To set or change a datagram peer, call [UDPConn.Connect] or
// [UnixConn.Connect] with exclusive access to the connection. These
// methods refresh RemoteAddr from the kernel. Changing the peer through
// the embedded socket or a raw descriptor bypasses that update.
//
// [NetSocket.FD] returns a borrowed [iofd.FD]. Keep the socket open until
// all operations using it have finished, including calls on a handle from
// [TCPConn.SyscallConn]. Use [iofd.FD.Dup] for a descriptor you can close
// independently.
package sock
