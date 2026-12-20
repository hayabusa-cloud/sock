# sock

Use `code.hybscloud.com/sock` with Go 1.27+ for [nonblocking sockets](README.md#overview). Decide who waits for readiness and who owns each descriptor.

- [Choose a wait strategy](agents/readiness.md). Leave deadlines unset for an event loop. On `iox.ErrWouldBlock`, retry when ready. Set a deadline to let the connection or listener retry with backoff.
- [Count bytes or messages](agents/transfer.md). Account for the returned count before handling the error. Resume a short stream write at the first unwritten byte. An empty UDP datagram counts as one message.
- [Connect and share descriptors](agents/descriptors.md). `DialTCP4` can return a connection while the handshake is pending. Set a positive `TCPDialer.Timeout` to wait. Keep a socket open until all uses of its borrowed `FD()` finish. An ordinary io_uring accept gives the caller a new descriptor to close.

## The three-tier progress model

- **Strike** makes one nonblocking attempt through `zcall`.
- **Spin** uses `spin.Pause` for short local contention when another CPU core can release a resource.
- **Adapt** waits for external progress, such as a kernel event or data from a peer.

Socket readiness depends on the kernel or a peer, so retries go straight from **Strike** to **Adapt**. With deadlines unset, wait for a readiness event or [poll with `iox.Backoff.Wait()`](agents/readiness.md#backoff). With a deadline, `sock` handles the wait.

## The `iox.Outcome` lattice

```text
          Failure
          /     \
         /       \
ErrWouldBlock   ErrMore
         \       /
          \     /
          nil (OK)
```

`WouldBlock` and `More` are incomparable. On `iox.ErrWouldBlock`, wait for readiness if work remains. On `iox.ErrMore`, keep observing the same operation, even after zero bytes. Switch on [named outcomes](agents/readiness.md#classify-a-result). `iox.Classify` recognizes wrapped signals and selects `WouldBlock` if both match.

## The `iox` effect system

A copy policy can return either signal to the caller or call `Yield` and resume the suspended operation. The policy handles exact sentinels. See [the `iox` effect system](examples/AGENTS.md#the-iox-effect-system) for the algebra, dispatch diagram and partial-write recovery.

For a resumable handler above the socket, `iox` classifies the I/O result, `kont` represents suspended work, `tempo` tracks what earlier events still require, `cove` checks the current context and `takt` drives the next step. `sess` describes the exchange between peers.

## Check the examples

Run `go test -count=1 -timeout=120s -run '^Example' -v .` on Linux from the module root. See the [loopback examples](examples/AGENTS.md) for complete exchanges and [contributor guidance](.github/instructions/copilot.instructions.md) for package review.
