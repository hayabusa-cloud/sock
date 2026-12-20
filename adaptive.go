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

// retryInterrupted restarts a syscall attempt until it stops returning EINTR.
// Wait policy starts only after the operation reaches ErrWouldBlock.
func retryInterrupted(call func() error) error {
	for {
		err := call()
		if err != ErrInterrupted {
			return err
		}
	}
}

// adaptiveRead performs an adaptive read operation.
// If no deadline is set, returns immediately (non-blocking).
// If a deadline is set, retries with backoff until success or deadline exceeded.
//
// Parameters:
//   - readFn: the underlying non-blocking read function
//   - deadline: the deadline state
//
// Returns:
//   - n: bytes read
//   - err: nil on success, iox.ErrWouldBlock if non-blocking and not ready,
//     ErrTimedOut if deadline exceeded
func adaptiveRead(readFn func() (int, error), deadline *deadlineState) (int, error) {
	// First attempt (Strike)
	var n int
	var err error
	err = retryInterrupted(func() error {
		n, err = readFn()
		return err
	})
	if err != iox.ErrWouldBlock {
		return n, err
	}

	// Adapt: check the current deadline after each readiness miss.
	var backoff netBackoff
	for {
		if err := retryDeadline(deadline.read.Load()); err != nil {
			return n, err
		}
		backoff.wait()

		err = retryInterrupted(func() error {
			n, err = readFn()
			return err
		})
		if err != iox.ErrWouldBlock {
			backoff.done()
			return n, err
		}
	}
}

// adaptiveWrite performs an adaptive write operation.
// If no deadline is set, returns immediately (non-blocking).
// If a deadline is set, retries with backoff until success or deadline exceeded.
//
// Parameters:
//   - writeFn: the underlying non-blocking write function
//   - deadline: the deadline state
//
// Returns:
//   - n: bytes written
//   - err: nil on success, iox.ErrWouldBlock if non-blocking and not ready,
//     ErrTimedOut if deadline exceeded
func adaptiveWrite(writeFn func() (int, error), deadline *deadlineState) (int, error) {
	// First attempt (Strike)
	var n int
	var err error
	err = retryInterrupted(func() error {
		n, err = writeFn()
		return err
	})
	if err != iox.ErrWouldBlock {
		return n, err
	}

	// Adapt: check the current deadline after each readiness miss.
	var backoff netBackoff
	for {
		if err := retryDeadline(deadline.write.Load()); err != nil {
			return n, err
		}
		backoff.wait()

		err = retryInterrupted(func() error {
			n, err = writeFn()
			return err
		})
		if err != iox.ErrWouldBlock {
			backoff.done()
			return n, err
		}
	}
}

// adaptiveReadMsg performs an adaptive message read operation.
// If no deadline is set, returns immediately (non-blocking).
// If a deadline is set, retries with backoff until success or deadline exceeded.
func adaptiveReadMsg(readFn func() (int, int, int, *UDPAddr, error), deadline *deadlineState) (int, int, int, *UDPAddr, error) {
	var n, oobn, flags int
	var addr *UDPAddr
	var err error

	err = retryInterrupted(func() error {
		n, oobn, flags, addr, err = readFn()
		return err
	})
	if err != iox.ErrWouldBlock {
		return n, oobn, flags, addr, err
	}

	// Adapt: check the current deadline after each readiness miss.
	var backoff netBackoff
	for {
		if err := retryDeadline(deadline.read.Load()); err != nil {
			return n, oobn, flags, addr, err
		}
		backoff.wait()

		err = retryInterrupted(func() error {
			n, oobn, flags, addr, err = readFn()
			return err
		})
		if err != iox.ErrWouldBlock {
			backoff.done()
			return n, oobn, flags, addr, err
		}
	}
}

// adaptiveWriteMsg performs an adaptive message write operation.
// If no deadline is set, returns immediately (non-blocking).
// If a deadline is set, retries with backoff until success or deadline exceeded.
func adaptiveWriteMsg(writeFn func() (int, int, error), deadline *deadlineState) (int, int, error) {
	var n, oobn int
	var err error

	err = retryInterrupted(func() error {
		n, oobn, err = writeFn()
		return err
	})
	if err != iox.ErrWouldBlock {
		return n, oobn, err
	}

	// Adapt: check the current deadline after each readiness miss.
	var backoff netBackoff
	for {
		if err := retryDeadline(deadline.write.Load()); err != nil {
			return n, oobn, err
		}
		backoff.wait()

		err = retryInterrupted(func() error {
			n, oobn, err = writeFn()
			return err
		})
		if err != iox.ErrWouldBlock {
			backoff.done()
			return n, oobn, err
		}
	}
}

// adaptiveAccept performs an adaptive accept operation.
// If no deadline is set, returns immediately (non-blocking).
// If a deadline is set, retries with backoff until success or deadline exceeded.
//
// Parameters:
//   - acceptFn: the underlying non-blocking accept function
//   - deadlineNs: deadline as Unix nanoseconds (0 = no deadline)
//
// Returns:
//   - result from acceptFn, or ErrTimedOut if deadline exceeded
func adaptiveAccept[T any](acceptFn func() (T, error), deadlineNs int64) (T, error) {
	var zero T

	// First attempt (Strike) with EINTR retry
	var result T
	var err error
	err = retryInterrupted(func() error {
		result, err = acceptFn()
		return err
	})
	if err != iox.ErrWouldBlock {
		return result, err
	}

	// No deadline set: return immediately (non-blocking contract)
	if deadlineNs == 0 {
		return zero, err
	}

	// Check if already expired
	if time.Now().UnixNano() >= deadlineNs {
		return zero, ErrTimedOut
	}

	// Adapt: retry with backoff until deadline
	var backoff netBackoff
	for {
		backoff.wait()

		err = retryInterrupted(func() error {
			result, err = acceptFn()
			return err
		})
		if err != iox.ErrWouldBlock {
			backoff.done()
			return result, err
		}

		if time.Now().UnixNano() >= deadlineNs {
			return zero, ErrTimedOut
		}
	}
}

// adaptiveConnect performs an adaptive TCP connect.
// If timeout is zero, returns immediately after first connect attempt (non-blocking).
// If timeout is set, probes connection status with backoff until connected or timeout.
//
// A pending nonblocking connect returns ErrInProgress on the first call.
//
// For TCP sockets on Linux, subsequent connect() probes are used as follows:
//   - nil (EISCONN mapped to nil) when connected
//   - ErrInProgress (EALREADY) while the handshake is in progress
//   - other errors if the connection failed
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
	// On Linux, a second TCP connect reports and clears the pending
	// socket error. A subsequent SO_ERROR check would lose the failure.
	return waitConnect(sock.Connect(sa), timeout, func() error { return sock.Connect(sa) })
}

// waitConnect checks the timeout between attempts. Each wait takes a full
// jittered tier to avoid early wakeups. Probe before expiring a pending dial.
func waitConnect(err error, timeout time.Duration, probe func() error) error {
	if err != ErrInProgress || timeout == 0 {
		return err
	}

	start := time.Now()
	var backoff netBackoff
	for time.Since(start) < timeout {
		backoff.wait()
		if err := probe(); err != ErrInProgress {
			backoff.done()
			return err
		}
	}
	return ErrTimedOut
}
