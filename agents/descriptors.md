# Connect and share descriptors

## Pending handshakes

| TCP or SCTP call | Result while pending |
|---|---|
| `NetSocket.Connect` | `sock.ErrInProgress`. The caller retains the socket and the attempt is underway. |
| `DialTCP`, `DialSCTP` and their family variants | A connection and `nil`. On Linux, wait for writability or an error and check `sock.GetSocketError(conn.FD())`. An SCTP refusal can signal only an error. This check clears the pending socket error. |
| `TCPDialer` or `SCTPDialer` with zero `Timeout` | `(nil, sock.ErrInProgress)`. The dialer closes the socket. |
| Dialer with positive `Timeout` | The dialer waits for success, failure or timeout. Set I/O deadlines separately. |

With an explicit local INET bind, a dialed connection's `LocalAddr()` reports the requested address. For the address and port the kernel selected, call `sock.GetSockname(conn.FD())`.

On Linux, a full Unix stream or sequenced-packet accept queue can return `iox.ErrWouldBlock` before the connect is queued. Retry after the listener makes room.

## Ownership

- `s.FD()` and `s.FD().Raw()` borrow the socket's descriptor. Keep `s` open until all uses finish. `s.FD().Dup()` gives the recipient a descriptor to close independently. Both descriptors refer to the same socket.
- A readiness notification lets you retry `Accept`. A successful [ordinary io_uring accept](../examples/AGENTS.md#uring-handoff) already returned a new descriptor. Use it for that stream and close it after its I/O completes.

## Raw callbacks

Keep the socket open through each `Control`, `Read` or `Write` call on a `SyscallConn()` handle. Use the descriptor number only inside the callback. Raw reads and writes ignore connection deadlines. Return `false` to retry with backoff on would-block. Return `true` on success, EOF or a terminal error. A short transfer or an empty datagram also completes the callback. Capture the operation's error separately from the handle's error.

Run `go test -timeout=120s -run TestFDExtractionForUring -v ./examples` on Linux to see which descriptor each operation uses.
