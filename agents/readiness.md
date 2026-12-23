# Choose who waits

Choose one layer to wait. A deadline limits retries. A ready operation can still succeed after the deadline because the socket tries the operation first.

| Caller | How to wait |
|---|---|
| Readiness loop | On `iox.ErrWouldBlock`, wait for readability to retry `Read` or `Accept`, or writability to retry `Write`. Another caller can consume readiness first. |
| Polling loop | On `iox.ErrWouldBlock`, use one `iox.Backoff` per loop. Call `Wait()` to sleep or `NextDelay()` to schedule a timer. Each consumes one interval. `Reset()` after progress, including an accept or an empty datagram. |
| Goroutine using deadlines | Set the corresponding deadline before the call. The connection or listener retries internally and reports `sock.ErrTimedOut` if it remains blocked when it checks the deadline. |

`SetDeadline` covers both directions on a connection. `SetReadDeadline` and `SetWriteDeadline` select one. A pending call checks the current deadline each time an attempt would block. Clear it with `time.Time{}` to get `iox.ErrWouldBlock` on the next such attempt. An in-flight sleep can finish first. `time.Unix(0, 0)` sets an expired deadline.

`Accept` takes the listener deadline at entry. Each accepted connection starts with its own deadlines unset.

## Classify a result

Process [counts and message boundaries](transfer.md) first. `iox.Classify` recognizes wrapped signals. Ordinary socket calls expose `iox.ErrWouldBlock`. `iox.ErrMore` applies to operations such as multishot requests in a higher layer.

| First matching condition | `iox.Classify(err)` | Caller action |
|---|---|---|
| `err == nil` | `iox.OutcomeOK` | Interpret the count according to the socket and operation. |
| `iox.IsWouldBlock(err)` | `iox.OutcomeWouldBlock` | Wait for readiness if work remains. |
| `iox.IsMore(err)` | `iox.OutcomeMore` | Observe the next result of the same operation, as with a multishot request. The byte count can be zero. |
| Otherwise | `iox.OutcomeFailure` | Interpret the original error. `io.EOF` ends the input stream. On `sock.ErrInProgress`, check [whether the call retained the socket](descriptors.md#pending-handshakes). |

Use the [outcome lattice](../AGENTS.md#the-ioxoutcome-lattice) to distinguish the two signals. The numeric values of the Go constants have no ordering semantics.

## Backoff

### Caller polling

Leave the listener deadline unset and reuse one `iox.Backoff`. The loop waits as long as needed for `n` accepts. The handler owns each connection and closes it when finished.

```go
func acceptN(ln *sock.TCPListener, n int, handle func(*sock.TCPConn)) error {
	var backoff iox.Backoff
	for n > 0 {
		conn, err := ln.Accept()
		if iox.IsWouldBlock(err) {
			backoff.Wait()
			continue
		}
		if err != nil {
			return err
		}
		backoff.Reset()
		handle(conn)
		n--
	}
	return nil
}
```

The zero-value `iox.Backoff` supplies `k` intervals of `min(k × 500 µs, 100 ms)` in block `k`, starting at 1, with up to 12.5% jitter after capping. See the [accept loop](../examples/event_loop_test.go) for dispatch and shutdown.

### Socket retries

On Linux, `ReadMsgUDP`, `WriteMsgUDP`, `RecvMessagesAdaptive` and `SendMessagesAdaptive` honor the corresponding connection deadline. `RecvMessages` and `SendMessages` make direct attempts even with a deadline set. Calls through `NetSocket` or `FD()` bypass connection deadlines.

Deadline retries, positive [dial timeouts](descriptors.md#pending-handshakes) and [raw callback retries](descriptors.md#raw-callbacks) use a private network backoff. The starting tier adapts across calls. Intervals double from 1 ms to 128 ms, then rise by 64 ms to 640 ms before jitter.

To avoid early CPU wakeups, each wait lasts a full jittered tier, even if it crosses the deadline. On waking, the dialer checks the original handshake first. Success or refusal takes precedence over timeout. Only a still-pending handshake can expire.

Run the deadline and polling checks from the module root on Linux.

```sh
go test -count=1 -timeout=120s -run '^(TestReadReadyAfterDeadline|TestClear(Read|Write)DeadlineDuringRetry|TestEventLoopEcho|TestTCPNonBlockingSemantics)$' . ./examples
```
