// ©Hayabusa Cloud Co., Ltd. 2026. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

// Package sock_test shows how callers choose who waits for socket readiness.
//
//   - tcp_test.go shows how to handle an empty queue and use deadlines
//     to exchange a fixed number of bytes or read a stream to EOF.
//   - udp_test.go replies to a sender, connects to a single peer, and
//     counts messages in a batch that includes an empty datagram.
//   - event_loop_test.go polls Accept with iox.Backoff, hands each
//     connection to a handler, and identifies the descriptors for io_uring.
//
// Run the examples on Linux with:
//
//	go test -count=1 -timeout=120s -v code.hybscloud.com/sock/examples
package sock_test
