# sock/examples generation guide

Start with [doc.go](doc.go). Use the public API from `package sock_test`. Keep socket setup, the result of each call, the next action and the matching close visible.

| Caller decision | Example |
|---|---|
| Read a known length or wait for the peer to finish | [TCP echo](tcp_test.go) and [stream helpers](stream_helpers_test.go) |
| Reply to a sender, connect to one peer or batch messages | [UDP echo and batches](udp_test.go) |
| Recognize empty datagrams and truncated payloads | [UDP reads](../example_linux_test.go) |
| Poll `Accept`, dispatch handlers and wait for them at shutdown | [Event loop](event_loop_test.go) |

Run `go test -count=1 -timeout=120s -v ./examples` from the module root on Linux. See [caller responsibilities](../AGENTS.md) for socket lifetimes and retry choices.

## Stream copies

Choose `iox.CopyNPolicy` for an exact count and `iox.CopyPolicy` for a stream ending at EOF. The examples use `iox.YieldPolicy{}` and set [deadlines](../agents/readiness.md) on the sockets. The socket handles readiness waits first. If `iox.ErrWouldBlock` reaches `YieldPolicy{}`, it calls `runtime.Gosched()` and retries. In a readiness loop, retain any [unwritten bytes](#partial-writes) and yield control to the loop instead.

## `uring` handoff

[TestFDExtractionForUring](event_loop_test.go) identifies the descriptors without submitting I/O. With `code.hybscloud.com/uring`, queue an ordinary accept on TCP listener `ln` after `ring.Start()` succeeds. For the default single-issuer ring, call `runtime.LockOSThread()` before `Start` and keep the owner on that thread through `Stop`.

```go
listenerFD := ln.FD().Raw()
if err := ring.Accept(uring.ForFD(listenerFD)); err != nil {
	return err
}
```

| Result | Caller action |
|---|---|
| `ring.Accept` returns `iox.ErrWouldBlock` | The submission queue had no room. Make space, then retry the submission. |
| `ring.Accept` returns `nil` | One accept is queued. Keep `ln` open. Call `ring.Wait(cqes)` with a nonempty slice to flush submissions. |
| `Wait` returns `(0, iox.ErrWouldBlock)` | Poll again for the original accept. Resubmitting would queue another accept. |
| `Wait` returns completions | Process `cqes[:n]` before handling the wait error. Match the accept and check `cqe.Err()`. |

On success, `cqe.Res` is the new connection descriptor. Use it for `RECV` and `SEND`, then close it after those operations finish. An epoll readiness notification lets you retry `ln.Accept()`.

## Historical context

Parts of `sock` came from `code.hybscloud.com/sox`, whose loop dispatched completions to `HandleAccept` and `HandleData`. The example keeps that division of work in caller code.

## The `iox` effect system

### The algebra behind `iox`

Each I/O call has a result and one of four outcomes.

```
Outcome = { OK, WouldBlock, More, Failure }
```

`iox.Classify(err)` describes one call. `OK` can mean a short stream write or a complete datagram. On `Failure`, handle the original error. Use `iox.IsSemantic`, `iox.IsNonFailure` or `iox.IsProgress` to test the error. Use the count to measure bytes or message entries according to the operation.

- `WouldBlock` means further progress requires readiness. If a read returns `(2, ErrWouldBlock)`, consume the two bytes before waiting to retry.
- `More` means the operation remains active. On `(0, ErrMore)`, keep observing the same operation.

Any ordering of `WouldBlock` and `More` comes from an explicit merge policy.

Ordinary `sock` calls expose `ErrWouldBlock` directly. `ErrMore` can appear in a higher layer, such as a multishot request. See the [outcome lattice](../AGENTS.md#the-ioxoutcome-lattice) for wrapped signals and precedence.

### Semantic errors as algebraic effects

In the algebraic-effects interpretation, `ErrWouldBlock` and `ErrMore` are *effect constructors*. They suspend the copy engine at a specific operation and give control to a handler. The handler decides whether to *resume* the operation or *discharge* the effect by returning the signal to the caller.

Bare `iox.Copy` returns control on a semantic signal. A partial write can also produce a [recovery error](#partial-writes).

### SemanticPolicy as effect handler

`SemanticPolicy` interprets each suspended effect. `Op` identifies a direct read or write, or a delegated `WriterTo` or `ReaderFrom` call.

```
SemanticPolicy : (Op × SemanticError) → PolicyAction
PolicyAction   = { Return, Retry }
```

- `PolicyReturn` discharges the effect by propagating the signal to the caller.
- `PolicyRetry` resumes the operation after `Yield(op)`. The handler can wait for readiness, poll a completion or yield the processor.

### Composing CopyPolicy and CopyNPolicy

`CopyPolicy` and `CopyNPolicy` compose the copy engine with a handler.

```
CopyPolicy(dst, src, policy) = interpret(policy, Copy(dst, src))
```

A nil policy uses `Copy` or `CopyN`. While work remains, policy callbacks match the exact sentinels. `iox.Classify` also recognizes wrapped errors. Once the destination accepts the requested count, `CopyNPolicy` succeeds without a callback for the final byte.

| Policy | Would block | More |
|---|---|---|
| `ReturnPolicy` | Return | Return |
| `YieldPolicy` | Retry | Return |
| `YieldOnWriteWouldBlockPolicy` | Retry writes and delegated copies, return on direct reads | Return |
| `PolicyFunc` | Caller chooses | Caller chooses |

### Partial writes

If a destination accepts two bytes of `hello` and returns `ErrWouldBlock`, the generic copy loop has three bytes left to write.

- With `PolicyRetry`, the loop keeps `llo`, calls `Yield`, and retries that suffix. The destination may still be full.
- With `PolicyReturn`, the loop tries to rewind the source by three bytes. A successful seek leaves `llo` available for the caller. A socket source cannot seek, so the copy returns `(2, iox.ErrNoSeeker)`. A failed seek on a seekable source returns the seek error.

With a non-nil policy, the generic loop continues after a positive short write with `nil` error. A write of `(0, nil)` yields `io.ErrShortWrite` when bytes remain. The generic `Copy` loop reports `io.ErrShortWrite` for either short write.

A wrapped semantic error skips the policy callbacks. The generic loop still tries to rewind after a partial write when `iox.IsSemantic(err)` holds.

When `CopyPolicy` delegates to `WriterTo` or `ReaderFrom`, that method owns recovery of any unwritten bytes.

### Summary of the `iox` effect system

The diagram separates the outcome of one call from the policy decision. Only an exact sentinel with work remaining reaches a handler. Other results follow the copy loop's count and error rules.

```
  I/O call
    │
    ▼
  Result ────► Outcome ∈ {OK, WouldBlock, More, Failure}
                 │
            ┌────┴────┐
         ordinary   semantic (effect)
         (OK/Fail)     │ exact sentinel and work remains
                       ▼
                 SemanticPolicy.On{WouldBlock,More}(op)
                       │
                 ┌─────┴─────┐
              Return       Retry
           (discharge)   (resume)
                            │
                         Yield(op)
                            │
                         re-enter
```
