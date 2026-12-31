# sock

[![Go Reference](https://pkg.go.dev/badge/code.hybscloud.com/sock.svg)](https://pkg.go.dev/code.hybscloud.com/sock)
[![Benchmarks](https://github.com/hayabusa-cloud/sock/actions/workflows/benchmarks.yml/badge.svg)](https://github.com/hayabusa-cloud/sock/actions/workflows/benchmarks.yml)
[![Codecov](https://codecov.io/gh/hayabusa-cloud/sock/graph/badge.svg)](https://codecov.io/gh/hayabusa-cloud/sock)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Nonblocking socket I/O and direct file descriptor access for Go on Unix.

**English** | [简体中文](./README.zh-CN.md) | [Español](./README.es.md) | [日本語](./README.ja.md) | [Français](./README.fr.md)

## Overview

Package `sock` is a Go library for nonblocking TCP, UDP, and Unix domain sockets. It lets you choose who waits for a socket to become ready. An event loop can try a read, serve other connections, and come back when data arrives. A goroutine handling one connection can set a deadline and let `sock` retry the same read.

The byte count tells you how much data moved. The error and the socket type tell you what to do next. When reading UDP into a nonempty buffer, `(0, iox.ErrWouldBlock)` means the queue is empty. Wait for readability and retry. With `(0, nil)`, deliver the empty datagram.

## Installation

Use Go 1.27 or later. The examples below run locally and use the standard library, `code.hybscloud.com/sock` and `code.hybscloud.com/iox`.

```bash
go get code.hybscloud.com/sock
```

## UDP datagrams

`ListenUDP4` binds a socket. Port zero lets the kernel choose an available port. The first `Read` below returns immediately. The sender then connects to that port and sends an empty datagram with `Write(nil)`. A read deadline lets the receiver wait for delivery.

```go
receiver, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
if err != nil {
	panic(err)
}
defer receiver.Close()

var buf [1]byte
n, err := receiver.Read(buf[:])
fmt.Println(n, iox.IsWouldBlock(err))

sender, err := sock.DialUDP4(nil, receiver.LocalAddr().(*sock.UDPAddr))
if err != nil {
	panic(err)
}
defer sender.Close()

if _, err := sender.Write(nil); err != nil {
	panic(err)
}
receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
n, err = receiver.Read(buf[:])
fmt.Println(n, err)
```

The [example](example_linux_test.go) prints `0 true` followed by `0 <nil>`. `DialUDP4` sets the peer for `Read` and `Write`. To serve several peers, pass the sender's address from `ReadFrom` to `WriteTo`. [UDP echo examples](examples/udp_test.go)

By default, `Read` takes one datagram from the queue and discards any bytes that do not fit. Make room for the largest datagram you expect. `Read(nil)` can discard a whole datagram. On macOS, it can also return `(0, nil)` when the queue is empty.

With a four-byte buffer, `Read` copies `"ping"` and returns `(4, nil)` for both `"ping"` and `"ping!"`. On Linux, `ReadMsgUDP` tells them apart. It sets `sock.MSG_TRUNC` only for `"ping!"`.

## TCP streams

TCP preserves byte order. A single write can arrive across several reads, so the peers need a way to recognize a complete request. Here both know that `"ping"` is four bytes. `iox.CopyNPolicy` counts bytes across calls, and the server prints `4 ping <nil>`.

```go
ln, err := sock.ListenTCP4(&sock.TCPAddr{IP: sock.IPv4LoopBack})
if err != nil {
	panic(err)
}
defer ln.Close()

dialer := sock.TCPDialer{Timeout: 2 * time.Second}
client, err := dialer.Dial4(nil, ln.Addr().(*sock.TCPAddr))
if err != nil {
	panic(err)
}
defer client.Close()

deadline := time.Now().Add(2 * time.Second)
ln.SetDeadline(deadline)
server, err := ln.Accept()
if err != nil {
	panic(err)
}
defer server.Close()

client.SetWriteDeadline(deadline)
server.SetReadDeadline(deadline)
const msg = "ping"
const size = int64(len(msg))
if _, err := iox.CopyNPolicy(client, strings.NewReader(msg), size, iox.YieldPolicy{}); err != nil {
	panic(err)
}

var received strings.Builder
n, err := iox.CopyNPolicy(&received, server, size, iox.YieldPolicy{})
fmt.Println(n, received.String(), err)
```

The dial timeout covers the handshake. This example then sets the same absolute deadline for the accept, write and read. `Accept` uses the deadline in effect when it starts. Each accepted connection has its own deadline settings.

If your protocol uses EOF to mark the end of a request, call `Shutdown(sock.SHUT_WR)` after sending. The peer can read to EOF with `iox.CopyPolicy` and still send a reply.

Use a nonempty buffer to detect EOF. Once the peer finishes sending and you drain the stream, `TCPConn.Read` returns `(0, io.EOF)`. The underlying `NetSocket` and `FD()` return `(0, nil)`. With an empty buffer, `TCPConn.Read` always returns `(0, nil)` and leaves queued bytes untouched. [TCP examples](examples/tcp_test.go)

### Pending connections

| TCP or SCTP call | Result while the handshake is pending |
|---|---|
| `NetSocket.Connect` | `sock.ErrInProgress`. The socket retains the pending attempt. |
| `DialTCP`, `DialSCTP` and their IPv4 and IPv6 variants | A connection and `nil`. The handshake can still fail. |
| `TCPDialer` or `SCTPDialer` with zero `Timeout` | `(nil, sock.ErrInProgress)`. The dialer closes the socket. |
| Dialer with positive `Timeout` | The call waits for success, failure or timeout. |

## Readiness and retries

Without a deadline, `Read`, `Write` and `Accept` return `iox.ErrWouldBlock` when the socket is not ready. Account for any progress before deciding whether to wait. If a stream accepts `"pi"` from `"ping"`, send only `"ng"` next. Continue immediately on `nil` or wait for writability on `iox.ErrWouldBlock`.

- **Event loop.** Retry a read or accept on readability and a write on writability. If you poll, use `iox.Backoff.Wait` after a stall and `Reset` after progress. The [accept loop](examples/event_loop_test.go) assigns each connection to a handler and waits for the handlers at shutdown.
- **Deadline.** `SetReadDeadline` and `SetWriteDeadline` enable retries in one direction. `SetDeadline` sets both on a connection. If an attempt would block, the connection checks the current deadline. An expired deadline yields `sock.ErrTimedOut`. Clearing it with `time.Time{}` restores `iox.ErrWouldBlock` on the next attempt that would block.

In the Strike–Spin–Adapt model, `sock` starts with a nonblocking system call through `zcall` (Strike). Socket readiness depends on the kernel or a peer, so deadline retries sleep with backoff (Adapt). The Spin tier serves local contention.

## UDP batches on Linux

`SendMessages` and `RecvMessages` use `sendmmsg` and `recvmmsg`. Both return a message count and stay nonblocking even with a deadline. The `Adaptive` variants use the deadline to retry when the socket would block. A successful call can process only part of a batch.

This socket sends two datagrams to itself. The buffers `"pi"` and `"ng"` form one message. The second message is empty. If the first send returns `(1, nil)`, `pending[k:]` leaves just the empty datagram to send.

```go
conn, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
if err != nil {
	panic(err)
}
defer conn.Close()

dst := conn.LocalAddr().(*sock.UDPAddr)
pending := []sock.UDPMessage{
	{Addr: dst, Buffers: [][]byte{[]byte("pi"), []byte("ng")}},
	{Addr: dst},
}
conn.SetDeadline(time.Now().Add(2 * time.Second))
for len(pending) > 0 {
	k, err := conn.SendMessagesAdaptive(pending)
	pending = pending[k:]
	if err != nil {
		panic(err)
	}
}

in := []sock.UDPMessage{
	{Buffers: [][]byte{make([]byte, 8)}},
	{Buffers: [][]byte{make([]byte, 8)}},
}
for len(in) > 0 {
	k, err := conn.RecvMessagesAdaptive(in)
	for _, msg := range in[:k] {
		if msg.Flags&(sock.MSG_TRUNC|sock.MSG_CTRUNC) != 0 {
			panic("truncated UDP message")
		}
		fmt.Println(msg.N, msg.NN)
	}
	in = in[k:]
	if err != nil {
		panic(err)
	}
}
```

The example prints `4 0` and `0 0` in either order. `N` counts payload bytes across `Buffers`, and `NN` counts control bytes in `OOB[:NN]`.

Check `Flags` for lost payload bytes (`MSG_TRUNC`) and lost control data (`MSG_CTRUNC`). A received message with `N == 0` has an empty payload only if `MSG_TRUNC` is clear. For a single message with control data, use `ReadMsgUDP` or `WriteMsgUDP`.

`UDP_SEGMENT` can split one outgoing message into several datagrams. `UDP_GRO` can combine several datagrams into one incoming message. Allow room for the combined payload and use the segment size in the `UDP_GRO` control message to separate the datagrams.

## Unix domain sockets

`UnixConnPair` connects two local endpoints without a pathname. Choose `"unix"` for a stream, `"unixgram"` for datagrams or `"unixpacket"` for sequenced packets. This pair exchanges one datagram and prints `ping <nil>`.

```go
pair, err := sock.UnixConnPair("unixgram")
if err != nil {
	panic(err)
}
defer pair[0].Close()
defer pair[1].Close()

if _, err := pair[0].Write([]byte("ping")); err != nil {
	panic(err)
}
var buf [8]byte
n, err := pair[1].Read(buf[:])
fmt.Println(string(buf[:n]), err)
```

For named sockets, use `ListenUnix` or `ListenUnixgram` with `sock.UnixAddr`. Match `UnixAddr.Net` to the socket kind when calling `WriteTo`. Linux treats `@name` as an abstract address. On Darwin and FreeBSD it is a pathname.

## Addresses and file descriptors

`NetSocket` provides the common socket operations. `TCPConn`, `UDPConn` and `UnixConn` add protocol-specific behavior and deadlines. The address types `TCPAddr`, `UDPAddr` and `UnixAddr` are aliases for Go's `net` types. Each listener's `Accept` returns a concrete connection, so these listeners do not implement `net.Listener`.

`SockaddrInet4`, `SockaddrInet6` and `SockaddrUnix` store the address in kernel format. `Raw()` returns a pointer and length without allocating or copying the address. Use `TCPAddrToSockaddr` and `SockaddrToTCPAddr` to convert between representations. If you supply a local address when dialing TCP or UDP, `LocalAddr()` retains your request. Call `sock.GetSockname(conn.FD())` for the actual binding.

`FD()` returns a borrowed `*iofd.FD`. Keep the socket open until all uses finish, including calls through `SyscallConn()`. Use `FD().Dup()` for a descriptor you can close independently. Submit an [ordinary io_uring accept](examples/AGENTS.md#uring-handoff) on the listener. Use the new descriptor from the successful completion for stream I/O and close it after that I/O finishes.

## Socket options and diagnostics

| Task | API |
|---|---|
| TCP and keepalive | `conn.SetNoDelay(true)`, `conn.SetKeepAlive(true)`, `conn.SetKeepAlivePeriod(30 * time.Second)` |
| Buffers and close behavior | `SetSendBuffer`, `SetRecvBuffer`, `SetLinger` |
| Linux TCP and polling | `SetTCPUserTimeout` (ms), `SetTCPNotsentLowat` (bytes), `SetBusyPoll` (µs), `GetTCPInfo` |
| Linux UDP offload | `SetUDPSegment` for send segmentation and `SetUDPGRO` for receive coalescing |
| Linux network interfaces | `Links`, `LinkByName`, `LinkByIndex` |

Pass the socket's `FD()` to the option functions and check each error. Enabling `SO_ZEROCOPY` alone leaves ordinary writes unchanged. A send must also request `MSG_ZEROCOPY`.

For repeated TCP diagnostics, reuse a `TCPInfo` with `GetTCPInfoInto`. To decode `ECNBits`, use `SplitAccECN` for the Linux 6.18 and 6.19 layout or `PackedECN` for the layout introduced in Linux 7.0.

## Platform support

| Platform | Support |
|---|---|
| `linux/amd64`, `linux/arm64`, `linux/riscv64`, `linux/loong64` | Full on Linux 6.18+ |
| `darwin/arm64` | Partial |
| `freebsd/amd64` | Cross-compilation only |

On Linux with SCTP support, use `ListenSCTP4` and `SCTPDialer.Dial4` with `sock.SCTPAddr`. The Linux raw IP API requires `-tags rawsock` and `CAP_NET_RAW`. For IPv4 ICMP, `NewICMPSocket4` provides `SendTo` and `RecvFrom` with `sock.IPAddr`.

## Benchmarks

On Linux, `make bench` runs each case ten times with `-cpu=1 -benchtime=200ms` and reports time and allocations. To run one workload, use its name in `make bench BENCH=UDPDelivery`.

| Workload | What one operation measures |
|---|---|
| `UnixSocketPair_ReadWrite` | Write five bytes on an established Unix socket pair and read them back. |
| `UDPDelivery` | Send one 64-byte or 1,200-byte datagram over IPv4 loopback with `sock` or Go’s `net`. Each verified receive counts toward `datagrams/s` and payload `MB/s`. |
| `UDPBatch` | Compare `SendMessages` and `RecvMessages` with scalar `WriteMsgUDP` and `ReadMsgUDP`. A burst contains 1, 8, or 32 datagrams of 64 bytes, or 8 of 1,200 bytes. `ns/datagram` measures time per delivery, `datagrams/send-call` and `datagrams/recv-call` count deliveries per call, and `allocs/op` covers the whole burst. |
| `StreamDelivery` | Compare `sock` and `net` on established IPv4 TCP and Unix streams. For 64 bytes, `ns/op` runs through the reader’s payload check and acknowledgment. For 1 MiB, compare payload `MB/s` with 4 KiB and 64 KiB writes. Reads are capped at 64 KiB and each byte counts once. |
| `WouldBlock` | Read an empty Unix stream or write to a full Unix datagram queue. `ns/op` measures one call returning `iox.ErrWouldBlock`, through either `sock.UnixConn` or its borrowed `iofd.FD`. |
| `TCPLifecycle` | Compare `sock` and `net` on IPv4 loopback. `listen` opens, binds, listens, and closes. `connect` reuses a listener and counts `connections/s` after dial, accept, verification of both peer addresses, and close at both ends. |

To compare revisions, save the output from each on the same machine with the same kernel and Go version, then run `benchstat before.txt after.txt`. The Benchmarks workflow publishes the raw samples in its job summary and as a downloadable artifact.

## License

MIT, see [LICENSE](./LICENSE).

©2025 [Hayabusa Cloud Co., Ltd.](https://code.hybscloud.com)
