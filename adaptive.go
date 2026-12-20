// ©Hayabusa Cloud Co., Ltd. 2025. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build unix

package sock

import (
	"math"
	"sync/atomic"
	"time"

	"code.hybscloud.com/iox"
)

// Adaptive I/O implements Strike and Adapt from the Three-Tier Progress Model.
//
// sock does not use the Spin tier. Spin (hardware yield via spin.Pause) is for
// local atomic synchronization where the producer is on another CPU core. In
// sock, the producer is the kernel or a network peer, so the Adapt tier applies.
//
//   - Strike: non-blocking syscall via zcall. Returns iox.ErrWouldBlock if not ready.
//   - Adapt:  network-tuned backoff (netBackoff) when a deadline is set.
//
// By default, operations return iox.ErrWouldBlock immediately (pure non-blocking).
// Setting a deadline activates the Adapt loop: retry with progressive sleep and
// jitter until completion, timeout, or a return to nonblocking mode.

// deadlineState holds read and write deadlines for adaptive I/O.
// Zero time means no deadline (non-blocking mode).
type deadlineState struct {
	read  atomic.Int64 // Unix nano timestamp, 0 = no deadline
	write atomic.Int64 // Unix nano timestamp, 0 = no deadline
}

// deadlineNanos reserves zero for an unset deadline. Clamp dates outside
// the positive Unix nanosecond range so a past deadline stays expired and
// a distant future deadline cannot wrap into the past.
func deadlineNanos(t time.Time) int64 {
	switch {
	case t.IsZero():
		return 0
	case !t.After(time.Unix(0, 0)):
		return -1
	case t.After(time.Unix(0, math.MaxInt64)):
		return math.MaxInt64
	default:
		return t.UnixNano()
	}
}

func (d *deadlineState) setReadDeadline(t time.Time) {
	d.read.Store(deadlineNanos(t))
}

func (d *deadlineState) setWriteDeadline(t time.Time) {
	d.write.Store(deadlineNanos(t))
}

func (d *deadlineState) setDeadline(t time.Time) {
	ns := deadlineNanos(t)
	d.read.Store(ns)
	d.write.Store(ns)
}

// retryDeadline decides whether to wait after a would-block result.
// Only a future deadline permits another attempt.
func retryDeadline(ns int64) error {
	if ns == 0 {
		return iox.ErrWouldBlock
	}
	if time.Now().UnixNano() >= ns {
		return ErrTimedOut
	}
	return nil
}

// retryInterrupted restarts the same syscall without waiting for readiness.
func retryInterrupted[T any](call func() (T, error)) (T, error) {
	for {
		result, err := call()
		if err != ErrInterrupted {
			return result, err
		}
	}
}

// adaptiveIO consults the deadline once per readiness miss. A connection
// loads its current deadline. Accept keeps the deadline captured at entry.
func adaptiveIO[T any](call func() (T, error), deadline func() int64) (T, error) {
	result, err := retryInterrupted(call)
	if err != iox.ErrWouldBlock {
		return result, err
	}

	var backoff netBackoff
	for {
		if err := retryDeadline(deadline()); err != nil {
			return result, err
		}
		backoff.wait()
		result, err = retryInterrupted(call)
		if err != iox.ErrWouldBlock {
			backoff.done()
			return result, err
		}
	}
}

func adaptiveRead(readFn func() (int, error), deadline *deadlineState) (int, error) {
	return adaptiveIO(readFn, deadline.read.Load)
}

func adaptiveWrite(writeFn func() (int, error), deadline *deadlineState) (int, error) {
	return adaptiveIO(writeFn, deadline.write.Load)
}

func adaptiveReadMsg(readFn func() (int, int, int, *UDPAddr, error), deadline *deadlineState) (int, int, int, *UDPAddr, error) {
	var oobn, flags int
	var addr *UDPAddr
	n, err := adaptiveRead(func() (n int, err error) {
		n, oobn, flags, addr, err = readFn()
		return n, err
	}, deadline)
	return n, oobn, flags, addr, err
}

func adaptiveWriteMsg(writeFn func() (int, int, error), deadline *deadlineState) (int, int, error) {
	var oobn int
	n, err := adaptiveWrite(func() (n int, err error) {
		n, oobn, err = writeFn()
		return n, err
	}, deadline)
	return n, oobn, err
}

func adaptiveAccept[T any](acceptFn func() (T, error), deadlineNs int64) (T, error) {
	return adaptiveIO(acceptFn, func() int64 { return deadlineNs })
}

// adaptiveConnect performs an adaptive connect operation.
// If timeout is zero, returns immediately after first connect attempt (non-blocking).
// If timeout is set, probes connection status with backoff until connected or timeout.
//
// The connect operation for non-blocking sockets returns ErrInProgress on the
// first call.
//
// For TCP sockets on Linux, subsequent connect() probes are used as follows:
//   - nil (EISCONN mapped to nil) when connected
//   - ErrInProgress (EALREADY) while the handshake is in progress
//   - other errors if the connection failed
//
// SCTP completion and failure are observed through readiness and socket error
// state rather than relying on repeated connect() probes to return the final
// status directly.
//
// Parameters:
//   - sock: the socket to connect
//   - sa: the destination address
//   - timeout: connection timeout (0 = non-blocking, return immediately)
//
// Returns:
//   - nil on success
//   - ErrInProgress if non-blocking and connection still pending
//   - ErrTimedOut if timeout exceeded
//   - other error if connection failed
func adaptiveConnect(sock *NetSocket, sa Sockaddr, timeout time.Duration) error {
	// First attempt (Strike)
	err := sock.Connect(sa)
	if err == nil {
		return nil // Connected immediately (rare for non-blocking)
	}
	if err != ErrInProgress {
		return err // Real error
	}

	// No timeout set: return immediately (non-blocking contract)
	if timeout == 0 {
		return ErrInProgress
	}

	// Calculate deadline
	deadlineNs := time.Now().Add(timeout).UnixNano()

	// Check if already expired
	if time.Now().UnixNano() >= deadlineNs {
		return ErrTimedOut
	}

	// Adapt: probe with second connect() + backoff until deadline
	// Second connect() on a connecting socket returns:
	// - EISCONN (mapped to nil): connection established
	// - EALREADY (mapped to ErrInProgress): still connecting
	// - Other errors: connection failed (ECONNREFUSED, ETIMEDOUT, etc.)
	var backoff netBackoff
	for {
		backoff.wait()

		// Probe connection status via second connect()
		// Linux kernel behavior (af_inet.c:735): when socket is TCP_CLOSE,
		// connect() calls sock_error() which atomically returns sk_err and
		// clears it. This gives us the actual error directly without needing
		// to check SO_ERROR separately.
		err = sock.Connect(sa)
		if err == nil {
			backoff.done()
			return nil // Connected (EISCONN mapped to nil)
		}
		if err != ErrInProgress {
			backoff.done()
			return err // Connection failed with specific error
		}
		// err == ErrInProgress (EALREADY): still connecting, continue backoff

		if time.Now().UnixNano() >= deadlineNs {
			return ErrTimedOut
		}
	}
}
