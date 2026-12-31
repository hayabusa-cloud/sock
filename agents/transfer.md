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

By default, `UDPConn.Read` takes one queued datagram and discards any bytes that do not fit. Use a nonempty buffer to distinguish an empty datagram from an empty queue. `Read(nil)` can discard a queued datagram, and on macOS it can also return `(0, nil)` on an empty queue.

A successful connected `Write(nil)` sends one empty datagram. The underlying `FD().Read(nil)` and `FD().Write(nil)` skip the syscall.

`UnixConn` also preserves empty records on `unixgram` and `unixpacket`. For `WriteTo`, match `UnixAddr.Net` to the socket kind.

`LocalAddr()` returns `nil` on both ends of `UnixConnPair` and on clients created by `DialUnix(network, nil, peer)`. For a datagram from an unnamed sender, `ReadFrom` returns a `nil` source address. Bind the sender to a name if it needs a reply.

### Change a datagram peer

Take exclusive access to the connection and pass a valid socket address to `Connect`.

| Connection `c` | Peer address | Call |
|---|---|---|
| `*sock.UDPConn` | `*sock.UDPAddr` with an IP | `c.Connect(sock.UDPAddrToSockaddr(peer))` |
| `*sock.UnixConn` on `unixgram` | `*sock.UnixAddr` | `c.Connect(sock.UnixAddrToSockaddr(peer))` |

On success, these methods refresh `RemoteAddr()` from the kernel. It returns `nil` when no peer is known. Changing the peer through the embedded socket or a raw descriptor [bypasses the update](../doc.go#L49-L52).

After `DialUDP`, `DialUDP4`, or `DialUDP6`, `RemoteAddr()` reports the requested destination. If you dial `0.0.0.0` or `::`, use `sock.GetPeername(c.FD())` to find the peer the kernel selected.

`UDPConn.Connect` leaves `LocalAddr()` unchanged. On Linux, disconnecting with `AF_UNSPEC` can release an automatically assigned port. After reconnecting, call `sock.GetSockname(c.FD())` for the current binding.

### Linux UDP messages

For `WriteMsgUDP` and each `SendMessages` entry, a `nil` destination uses the connected peer. An explicit address overrides the destination for one message and leaves the peer unchanged. To exchange messages with several peers, use an unconnected socket and supply a destination for every send.

Linux filters new arrivals by the connected peer. After `Connect`, a read can still return a datagram queued from the previous peer. Check the sender returned by `ReadFrom` or `ReadMsgUDP`, or inspect `UDPMessage.Addr` for each message in a receive batch.

On a successful `WriteMsgUDP`, `n` counts payload bytes and `oobn` counts submitted control bytes.

Use [`ReadMsgUDP`](../example_linux_test.go) to tell an exact fit from a truncated payload. Even on success, check `sock.MSG_TRUNC` for lost payload bytes and `sock.MSG_CTRUNC` for lost control data. `ReadMsgUDP(nil, oob)` can discard the payload and still return complete control data in `oob[:oobn]`. The next read starts a new message.

In a [batch](../examples/udp_test.go), `k` counts messages. After a short send, continue with `msgs[k:]` even if the error is nil. After a receive, inspect only `msgs[:k]`. Check each entry's `Flags` before using the `N` payload bytes across `Buffers` or the control data in `OOB[:NN]`.

| Where you see zero | What it means |
|---|---|
| `SendMessages` returns `(0, iox.ErrWouldBlock)` | No message was sent. Wait for writability and retry the same batch. |
| `RecvMessages` returns `(0, iox.ErrWouldBlock)` | No message was available. Wait for readability and retry. |
| On receive, `msg.N == 0` with `MSG_TRUNC` clear | The message had an empty payload. It counts toward `k`. |
| On receive, `msg.N == 0` with `MSG_TRUNC` set | None of the payload fit. The message still counts toward `k` and cannot be read again. |

`SetUDPSegment(fd, 4)` can split a 12-byte write into three datagrams. If the receiver enables `UDP_GRO` with `SetUDPGRO`, a four-byte read can return the first datagram and discard the other two. Give `ReadMsgUDP` room for the combined payload and control data. For an intact message, look for `UDP_GRO` in `oob[:oobn]`. If present, split `b[:n]` by the reported segment size. Otherwise deliver one datagram.

Run the stream and message checks from the module root on Linux.

```sh
go test -count=1 -timeout=120s -run '^Test((TCP|UDP|Unix)Socket_ReadWrite|TCPStreamCopy|UDPReadIntoEmptyBuffer|ConnectedUDPDatagrams|DialUDPUnspecifiedPeer|UDPConnConnect|DialUnix|DialUnix_Dgram|UnixConnPair_AllTypes|UnixReadFromUnnamedSender|UnixgramConnect|UnixPacketRecords|UDPDatagramErrorCounts|UDPMessageDestinations|UDPMessageControlCounts|UDPBatch.*)$' . ./examples
```
