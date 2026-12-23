# Count bytes or messages

Use the operation to interpret `n`, then use `err` to decide what happens next. With a nonempty receive buffer, zero bytes can mean three different things.

| Result | Next action |
|---|---|
| `(0, iox.ErrWouldBlock)` | [Wait for readability](readiness.md), then try the read again. |
| `TCPConn.Read` returns `(0, io.EOF)` | Finish the input stream. The underlying `NetSocket.Read` and `FD().Read` report `(0, nil)` at this point. |
| `UDPConn.Read` returns `(0, nil)` | Deliver one empty datagram. Another read takes the next message. |

## Streams

Use a nonempty buffer to detect EOF. On a stream, `Read(nil)` returns `(0, nil)` without consuming data or testing whether the peer has finished sending.

If `Write` accepts three bytes of `"hello"`, retain `"lo"`. Continue on `nil` and wait for writability on `iox.ErrWouldBlock`. A peer can combine or split those bytes across reads.

Choose a [stream copy](../examples/stream_helpers_test.go) by how the protocol ends a request.

- For an exact byte count, use `iox.CopyNPolicy`. Early EOF yields `io.ErrUnexpectedEOF`.
- For a request ending at EOF, use `iox.CopyPolicy`. The sender can call `Shutdown(sock.SHUT_WR)` and still read the reply.

If you need to return to an event loop after a [partial write](../examples/AGENTS.md#partial-writes), keep the unsent bytes in a bounded buffer. A socket source cannot rewind.

## Datagrams

Use `ListenUDP4` or `ListenUDP6` with `ReadFrom` and `WriteTo` to reply to each sender. `DialUDP4` or `DialUDP6` sets a peer for `Read` and `Write`. A stream copy can stop at an empty datagram.

By default, a successful `UDPConn.Read` consumes one datagram and discards any bytes that do not fit. `Read(nil)` can discard the entire datagram. A successful connected `Write(nil)` sends one empty datagram. The underlying `FD().Read(nil)` and `FD().Write(nil)` skip the syscall.

`UnixConn` also preserves empty records on `unixgram` and `unixpacket`. `ReadFrom` can return a `nil` address for an unnamed sender. For `WriteTo`, match `UnixAddr.Net` to the socket kind.

### Change a datagram peer

Take exclusive access to the connection and pass a valid socket address to `Connect`.

| Connection `c` | Peer address | Call |
|---|---|---|
| `*sock.UDPConn` | `*sock.UDPAddr` with an IP | `c.Connect(sock.UDPAddrToSockaddr(peer))` |
| `*sock.UnixConn` on `unixgram` | `*sock.UnixAddr` | `c.Connect(sock.UnixAddrToSockaddr(peer))` |

On success, these methods refresh `RemoteAddr()` from the kernel. It returns `nil` when no peer is known. Changing the peer through the embedded socket or a raw descriptor [bypasses the update](../doc.go#L49-L52).

### Linux UDP messages

`SetUDPSegment(fd, 4)` can split a 12-byte write into three datagrams. If the receiver enables `UDP_GRO` with `SetUDPGRO`, a four-byte read can return the first datagram and discard the other two.

With `UDP_GRO`, use `ReadMsgUDP` with room for the combined payload and control data. Check `MSG_TRUNC` (payload) and `MSG_CTRUNC` (control data) before interpreting the message. For an intact message, look for `UDP_GRO` in `oob[:oobn]`. If present, split `b[:n]` by the reported segment size. Otherwise deliver one datagram. For connected `WriteMsgUDP`, pass `nil` as the destination.

In a [batch](../examples/udp_test.go), `k` counts processed entries, including empty messages. On send, keep `msgs[k:]` even after a short batch with `nil` error. On receive, inspect only `msgs[:k]`. Check each entry's `Flags` for truncation, read `N` payload bytes across `Buffers` and take control bytes from `OOB[:NN]`.

Run the stream and message checks from the module root on Linux.

```sh
go test -count=1 -timeout=120s -run '^(TestTCPStreamCopy|TestUDPReadIntoEmptyBuffer|TestConnectedUDPDatagrams|TestUDPConnConnect|TestUnixgramConnect|TestUnixPacketRecords|TestUDPBatch|TestUDPBatchControlCounts)$' . ./examples
```
