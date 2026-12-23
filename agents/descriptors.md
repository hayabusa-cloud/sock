# Connect and share descriptors

## Pending handshakes

| TCP or SCTP call | Result while pending |
|---|---|
| `NetSocket.Connect` | `sock.ErrInProgress`. The caller retains the socket and the pending attempt. |
| `DialTCP`, `DialSCTP` and their family variants | A connection and `nil`. The handshake can still fail. |
| `TCPDialer` or `SCTPDialer` with zero `Timeout` | `(nil, sock.ErrInProgress)`. The dialer closes the socket. |
| Dialer with positive `Timeout` | The dialer waits for success, failure or timeout. Set I/O deadlines separately. |

If you retain a pending socket on Linux, wait for writability or an error, then call `sock.GetSocketError(conn.FD())`. Assign this check to one caller because it clears the pending socket error. Success requires writability and no error. An [SCTP refusal](../sctp.go#L254-L280) can signal `POLLERR` alone. Repeating `Connect` can start a new association.

When dialing TCP, UDP or SCTP with a non-nil `laddr`, `LocalAddr()` reports the requested address, including port zero. Call `sock.GetSockname(conn.FD())` for the address and port the kernel selected.

On Linux, a full `unix` or `unixpacket` accept queue makes `DialUnix` return `(nil, iox.ErrWouldBlock)`. The attempt never entered the queue. Retry the dial after the listener makes room. To keep a local pathname across retries, bind a `UnixSocket` and retry `Connect` on it.

## Accept a connection

Use `ListenTCP4` or `ListenTCP6` for TCP, `ListenUnix` for Unix streams or sequenced packets, and `ListenSCTP4` or `ListenSCTP6` for SCTP on Linux. The caller owns each accepted connection and closes it independently of the listener.

Call `Accept` for a concrete connection or `AcceptSocket` for a `sock.Socket`. Go requires the exact return type for `Accept` in `net.Listener` and `sock.ListenerSocket`. To pass a built-in listener as `sock.ListenerSocket`, [adapt its method](../sock_test.go#L2419-L2448).

```go
type unixListener struct{ *sock.UnixListener }

func (l unixListener) Accept() (sock.Socket, error) { return l.AcceptSocket() }

var _ sock.ListenerSocket = unixListener{}
```

## Ownership

- `s.FD()` returns a borrowed `*iofd.FD`. Its `Raw()` number has the same lifetime. Keep `s` open until all uses finish.
- `s.FD().Dup()` gives the recipient a descriptor to close independently. Both descriptors share the socket options and nonblocking mode.
- Readiness lets you retry `Accept`. A successful [ordinary io_uring accept](../examples/AGENTS.md#uring-handoff) gives you a new descriptor. Use it for that stream and close it after its I/O completes.

## Raw callbacks

Keep the socket open through each call on a `SyscallConn()` handle. Use the descriptor number only inside the callback. Capture the operation's error separately from the handle's error.

On an open socket, `Control` calls its callback once. Raw `Read` and `Write` ignore connection deadlines. Return `false` to retry with backoff on would-block. Return `true` on success, EOF or a terminal error. A short transfer or an empty datagram also completes the callback.

Run the listener and connect checks from the module root on Linux.

```sh
go test -count=1 -timeout=120s -run '^(TestUnixListener_AcceptSocket|TestDialUnixFullAcceptQueue|TestSCTPPollResult|TestFDExtractionForUring)$' . ./examples
```
