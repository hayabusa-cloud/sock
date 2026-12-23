# Copilot Code Review Instructions

## Repository Context

`sock` provides nonblocking socket I/O for Go with zero-allocation address encoding. It uses three packages.

- `zcall`: Zero-overhead syscalls (raw assembly, no runtime hooks)
- `iofd`: File descriptor abstractions
- `iox`: Non-blocking I/O semantics (ErrWouldBlock, ErrMore)

Target: Linux kernel 6.18+, Go 1.27+

## iox Outcome Algebra

```text
        failure
       /       \
ErrWouldBlock ErrMore
       \       /
          nil
```

- `nil`: completion for this call
- `ErrWouldBlock` means further progress requires readiness.
- `ErrMore` means the operation remains active, even when the count is zero.
- Other errors classify as `iox.OutcomeFailure`. Interpret `io.EOF` and `ErrInProgress` according to the operation.

Review by this algebra:

- counts carry progress; errors carry control flow
- `(n > 0, ErrMore)` and `(n > 0, ErrWouldBlock)` can be valid
- preserve semantic sentinels across layers; do not wrap or collapse them into generic failure

Without a deadline, a read, write or accept that would block returns `iox.ErrWouldBlock`. Deadline-aware methods retry internally and can return `ErrTimedOut`. Direct UDP batches stay nonblocking. Ordinary socket calls leave `ErrMore` to higher layers.

A pending INET connect returns `ErrInProgress` from `NetSocket.Connect`. On Linux, a full AF_UNIX accept queue can return `iox.ErrWouldBlock` before the attempt is queued.

## Three-Tier Progress Model

- **Strike**: one direct non-blocking syscall via `zcall`
- **Spin**: local CPU-core contention only; not a `sock` socket-readiness path
- **Adapt**: external readiness wait; caller-owned loops above `sock` use
  `iox.Backoff` or readiness/CQE waiting, while `sock` keeps its own adaptive
  backoff internal

Socket retries use `netBackoff.wait()` for a full jittered tier to avoid early
CPU wakeups. The dial timeout determines whether to start another wait.
After each wait, check the original handshake before reporting timeout.

## Review Focus

Only report issues that are:
- **Critical**: Security vulnerabilities, data loss, crash bugs, race conditions
- **Important**: Logic errors, incorrect syscall usage, wrong errno mapping
- **Must-fix**: Build failures, API contract violations, memory safety issues

## Do NOT Report

- Style suggestions (formatting, naming)
- Documentation improvements
- Performance micro-optimizations (unless hot path)
- Missing tests
- Pragma changes (`//go:nosplit`, `//go:noescape`) - trade-offs are intentional
- Suggestions to add error handling that already exists elsewhere
- "Consider" or "could" suggestions

## Codebase Patterns (Do NOT flag these)

### Error Handling
```go
// Semantic errors are control flow, not failures
if err == iox.ErrWouldBlock { /* return now, or retry via owned wait policy */ }
if err == ErrInProgress { /* async connect */ }
```

### Unsafe Pointer Usage
```go
// Direct syscall usage - intentional, zero-copy design
zcall.Read(uintptr(fd), buf)  // buf is []byte
unsafe.Add(ptr, offset)       // Go 1.17+ idiom
```

### Build Tags
```go
//go:build linux      // Standard platform code
//go:build rawsock    // Requires CAP_NET_RAW
//go:build unix       // Cross-Unix code
```

### Atomic FD Operations

`NetSocket.Close` delegates to `iofd.FD.Close`. It atomically swaps the descriptor number to -1. Repeated closes on the same variable are harmless. The owner still has to wait for all descriptor users before closing.

## Before Review

1. Read the PR description for intent
2. Check related files for existing patterns
3. Check whether the path is pure non-blocking or deadline-driven adaptive I/O
4. Understand Linux kernel behavior for the specific socket family
5. Verify errno mappings against kernel documentation

## Review Output

- One line per issue maximum
- State the problem, not suggestions
- No praise, no filler text
- Skip if no critical issues found

## Linux Socket Internals

### Non-Blocking INET/TCP Connect Flow

- A TCP dialer can check the pending attempt with a second `connect()`. On Linux, the `TCP_CLOSE` path in `af_inet.c` calls `sock_error()`, which returns and clears `sk_err`. Preserve that error.
- A caller monitoring readiness can instead check `SO_ERROR` after writability or an error event. Reading it clears the pending error.
- The Linux SCTP dialer polls the original attempt and checks `SO_ERROR`. A refusal can signal `POLLERR` alone. Repeating `connect()` can start a new association.

On Linux, `DialUnix` returns `(nil, iox.ErrWouldBlock)` when a stream or
sequenced-packet listener's accept queue is full. Retry the dial after the
listener accepts a connection.

### Error Semantics

| Errno | Category | Meaning |
|-------|----------|---------|
| EAGAIN/EWOULDBLOCK | Control flow | Try again (non-blocking) |
| EINPROGRESS | Control flow | Connect started, poll for completion |
| EALREADY | Control flow | Connect already in progress |
| EISCONN | Success | Already connected (treat as success) |
| ECONNREFUSED | Fatal | No listener on port |
| ECONNRESET | Fatal | Peer closed unexpectedly |
| ETIMEDOUT | Fatal | Connection timed out |
| EADDRINUSE | Fatal | Address already bound |

### Socket Options

| Option | Purpose | Notes |
|--------|---------|-------|
| SO_REUSEADDR | Reuse TIME_WAIT addresses | Always set for servers |
| SO_REUSEPORT | Multi-listener load balancing | Linux 3.9+ |
| SO_ZEROCOPY | Zero-copy sendmsg | Requires MSG_ZEROCOPY flag |
| SOCK_NONBLOCK | Non-blocking mode | Set at socket()/accept4() |
| SOCK_CLOEXEC | Close-on-exec | Prevents FD leaks to children |

### Protocol Specifics

**TCP**: SOCK_STREAM, reliable, connection-oriented
- Listen backlog: pending connection queue
- accept4(): Returns new connected socket FD

**UDP**: SOCK_DGRAM, unreliable, connectionless
- connect(): Sets default destination (optional)
- Can use sendto()/recvfrom() without connect()

**SCTP**: SOCK_STREAM or SOCK_SEQPACKET
- Multi-homing, multi-streaming
- socket(AF_INET, SOCK_STREAM, IPPROTO_SCTP)
- Listener uses SOCK_STREAM (NOT SOCK_SEQPACKET)

**Unix Domain**: AF_UNIX
- Pathname: /path/to/socket (filesystem visible)
- Abstract: @name (Linux-only, no filesystem entry)
- SCM_RIGHTS: Pass file descriptors between processes

### Address Structures

```c
struct sockaddr_in {   // IPv4, 16 bytes
    sa_family_t sin_family;  // AF_INET
    in_port_t sin_port;      // Network byte order (big-endian)
    struct in_addr sin_addr; // Network byte order
};

struct sockaddr_in6 {  // IPv6, 28 bytes
    sa_family_t sin6_family;
    in_port_t sin6_port;
    uint32_t sin6_flowinfo;
    struct in6_addr sin6_addr;
    uint32_t sin6_scope_id;
};

struct sockaddr_un {   // Unix, 110 bytes
    sa_family_t sun_family;  // AF_UNIX
    char sun_path[108];      // Pathname or abstract (starts with \0)
};
```

### Common Review Mistakes (Avoid These)

1. **Flagging EISCONN as unhandled error** - It means success for non-blocking connect
2. **Suggesting SO_ERROR after second connect()** - Kernel already returned error directly
3. **Flagging missing EWOULDBLOCK handling** - It's ErrWouldBlock, control flow not error
4. **Suggesting mutex for fd.Close()** - Atomic swap is intentional (lock-free)
5. **Flagging raw pointer in syscall args** - zcall requires unsafe.Pointer, zero-copy design
6. **Suggesting error wrapping** - Sentinel errors enable errors.Is() matching
