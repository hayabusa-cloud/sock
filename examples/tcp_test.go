// ©Hayabusa Cloud Co., Ltd. 2026. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock_test

import (
	"io"
	"testing"
	"time"

	"code.hybscloud.com/iox"
	"code.hybscloud.com/sock"
)

// TestTCPEchoAdaptive exchanges a fixed-size request. TCP can split the
// request across reads, so both peers use its byte length to find the end.
// The listener and each endpoint have separate deadlines.
func TestTCPEchoAdaptive(t *testing.T) {
	// 1. Create listener on ephemeral port.
	// Port 0 → kernel assigns an available port.
	ln, err := sock.ListenTCP4(&sock.TCPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatalf("ListenTCP4: %v", err)
	}
	defer ln.Close()

	srvAddr := ln.Addr().(*sock.TCPAddr)

	// 2. Client connects in a background goroutine.
	type clientResult struct {
		echo string
		err  error
	}
	ch := make(chan clientResult, 1)
	go func() {
		// A positive timeout lets the dialer finish a pending handshake.
		// Subsequent reads and writes have their own deadlines.
		dialer := sock.TCPDialer{Timeout: 3 * time.Second}
		client, err := dialer.Dial4(nil, srvAddr)
		if err != nil {
			ch <- clientResult{err: err}
			return
		}
		defer client.Close()

		// Write with deadline (adaptive mode).
		client.SetWriteDeadline(time.Now().Add(2 * time.Second))
		const msg = "hello sock"
		if err := copyString(client, msg); err != nil {
			ch <- clientResult{err: err}
			return
		}

		// Read the full echoed payload via the iox copy engine.
		client.SetReadDeadline(time.Now().Add(2 * time.Second))
		echo, err := readStringN(client, len(msg))
		if err != nil {
			ch <- clientResult{err: err}
			return
		}
		ch <- clientResult{echo: echo}
	}()

	// 3. Server accepts with deadline.
	// Without deadline: Accept returns (nil, iox.ErrWouldBlock) immediately.
	// With deadline: retries with sock's built-in adaptive backoff until
	// connection or timeout.
	ln.SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer conn.Close()

	// 4. Server reads exactly one message into an iox-compatible buffer and then
	// writes the staged bytes back to the socket.
	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if err := echoFixed(conn, len("hello sock")); err != nil {
		t.Fatalf("echoFixed: %v", err)
	}

	// 5. Verify client received the echo.
	result := <-ch
	if result.err != nil {
		t.Fatalf("Client: %v", result.err)
	}
	if result.echo != "hello sock" {
		t.Errorf("Echo: got %q, want %q", result.echo, "hello sock")
	}
}

// TestTCPNonBlockingSemantics observes an empty accept queue and an idle
// stream before giving sock a deadline for the next read. A readiness loop
// can instead wait for readability and retry Accept or Read itself.
func TestTCPNonBlockingSemantics(t *testing.T) {
	ln, err := sock.ListenTCP4(&sock.TCPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatalf("ListenTCP4: %v", err)
	}
	defer ln.Close()

	// No deadline set → pure non-blocking Accept.
	_, err = ln.Accept()
	if !iox.IsWouldBlock(err) {
		t.Fatalf("Accept without deadline: got %v, want iox.ErrWouldBlock", err)
	}

	// Use the listener descriptor for io_uring accepts. Stream reads and writes
	// use the accepted connection descriptor.
	fd := ln.FD().Raw()
	if fd < 0 {
		t.Fatal("expected valid fd")
	}
	t.Logf("listener fd=%d (usable for io_uring/epoll)", fd)

	// Demonstrate non-blocking read on a connected pair.
	// Create a connected TCP pair via listener + dial.
	srvAddr := ln.Addr().(*sock.TCPAddr)

	dialer := sock.TCPDialer{Timeout: 2 * time.Second}
	client, err := dialer.Dial4(nil, srvAddr)
	if err != nil {
		t.Fatalf("Dial4: %v", err)
	}
	defer client.Close()

	ln.SetDeadline(time.Now().Add(2 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer conn.Close()

	// Read without deadline: returns ErrWouldBlock (no data yet).
	var buf [64]byte
	n, err := conn.Read(buf[:])
	if n != 0 || !iox.IsWouldBlock(err) {
		t.Fatalf("idle read: got (%d, %v), want (0, iox.ErrWouldBlock)", n, err)
	}

	// Now send data and read again with deadline.
	client.SetWriteDeadline(time.Now().Add(time.Second))
	const msg = "data"
	if err := copyString(client, msg); err != nil {
		t.Fatalf("Write: %v", err)
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	// An empty stream buffer leaves the request available for the next read.
	if n, err := conn.Read(buf[:0]); n != 0 || err != nil {
		t.Fatalf("empty read: got (%d, %v), want (0, nil)", n, err)
	}
	got, err := readStringN(conn, len(msg))
	if err != nil {
		t.Fatalf("Read with data: %v", err)
	}
	if got != msg {
		t.Fatalf("Read: got %q, want %q", got, msg)
	}

	// After the peer finishes sending and the queue drains, a nonempty
	// buffer lets TCPConn report EOF. NetSocket exposes the kernel result.
	if err := client.Shutdown(sock.SHUT_WR); err != nil {
		t.Fatal(err)
	}
	n, err = conn.Read(buf[:])
	if n != 0 || err != io.EOF {
		t.Fatalf("drained stream: got (%d, %v), want (0, io.EOF)", n, err)
	}
	n, err = conn.NetSocket.Read(buf[:])
	if n != 0 || err != nil {
		t.Fatalf("raw stream: got (%d, %v), want (0, nil)", n, err)
	}
}

// TestTCPStreamCopy uses EOF as the request boundary. The client shuts down
// only its write side, so the server can finish reading and send the reply.
// Both peers would wait for each other if both kept their write sides open.
func TestTCPStreamCopy(t *testing.T) {
	ln, err := sock.ListenTCP4(&sock.TCPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatalf("ListenTCP4: %v", err)
	}
	defer ln.Close()
	srvAddr := ln.Addr().(*sock.TCPAddr)

	const payload = "the quick brown fox jumps over the lazy dog"

	type clientResult struct {
		echo string
		err  error
	}
	done := make(chan clientResult, 1)
	go func() {
		dialer := sock.TCPDialer{Timeout: 2 * time.Second}
		client, err := dialer.Dial4(nil, srvAddr)
		if err != nil {
			done <- clientResult{err: err}
			return
		}
		defer client.Close()

		client.SetWriteDeadline(time.Now().Add(2 * time.Second))
		if err := copyString(client, payload); err != nil {
			done <- clientResult{err: err}
			return
		}
		if err := client.Shutdown(sock.SHUT_WR); err != nil {
			done <- clientResult{err: err}
			return
		}

		// Read the echoed stream to EOF with the iox copy engine.
		client.SetReadDeadline(time.Now().Add(2 * time.Second))
		echo, err := readString(client)
		if err != nil {
			done <- clientResult{err: err}
			return
		}
		done <- clientResult{echo: echo}
	}()

	ln.SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer conn.Close()

	// Echo the full stream by staging it through an iox-compatible buffer:
	//   - Read from conn into the buffer with iox.CopyPolicy until EOF
	//   - Write the buffered bytes back to conn with iox.CopyPolicy
	//   - YieldPolicy retries if either step encounters ErrWouldBlock
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	written, err := echoToEOF(conn)
	if err != nil {
		t.Fatalf("echoToEOF: %v (written %d)", err, written)
	}
	if written != int64(len(payload)) {
		t.Fatalf("echoed %d bytes, want %d", written, len(payload))
	}
	// Give the client's copy the same end-of-stream signal.
	if err := conn.Shutdown(sock.SHUT_WR); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}

	result := <-done
	if result.err != nil {
		t.Fatalf("Client: %v", result.err)
	}
	if result.echo != payload {
		t.Errorf("Echo: got %q, want %q", result.echo, payload)
	}
}
