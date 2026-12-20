# Count bytes or messages

Use the operation to interpret `n`, then use `err` to decide what happens next. With a nonempty receive buffer, zero bytes can mean three different things.

| Result | Next action |
|---|---|
| `(0, iox.ErrWouldBlock)` | Keep the pending read and [wait for readiness](readiness.md). |
| `TCPConn.Read` returns `(0, io.EOF)` | Finish the input stream. The underlying `NetSocket.Read` and `FD().Read` report `(0, nil)` at this point. |
| `UDPConn.Read` returns `(0, nil)` | Deliver one empty datagram. Another read takes the next message. |

## Streams

Use a nonempty buffer to detect EOF. On a stream, `Read(nil)` returns `(0, nil)` without consuming data or testing whether the peer has finished sending.

If `Write` accepts three bytes of `"hello"`, retain `"lo"`. Continue on `nil` and wait for writability on `iox.ErrWouldBlock`. A peer can combine or split those bytes across reads.

Choose the end of a [stream copy](../examples/stream_helpers_test.go) from the protocol. `iox.CopyNPolicy` succeeds once the destination accepts the requested count. `iox.CopyPolicy` can read to EOF. Use `Shutdown(sock.SHUT_WR)` to signal the end of a request while keeping the reply path open. Bound any staging buffer for untrusted input.

## Datagrams

Use `ReadFrom` and `WriteTo` to reply to the sender. `DialUDP4` or `DialUDP6` sets a peer for `Read` and `Write`. A short receive buffer discards the rest of that datagram. On Linux, check `ReadMsgUDP` flags for payload or control truncation.

In a [Linux batch](../examples/udp_test.go), `k` counts complete message entries. On send, keep `msgs[k:]`. On receive, inspect only `msgs[:k]`. For each entry, `N` counts payload bytes across `Buffers` and `NN` counts control bytes. Use `OOB[:NN]` and check `Flags` for `MSG_TRUNC` and `MSG_CTRUNC` before using the data.

Run `go test -timeout=120s -run 'TestTCPStreamCopy|TestUDPBatch|ExampleUDPConn_Read' . ./examples` on Linux.
