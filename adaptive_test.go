// ©Hayabusa Cloud Co., Ltd. 2025. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock_test

import (
	"io"
	"testing"
	"testing/synctest"
	"time"

	"code.hybscloud.com/iox"
	"code.hybscloud.com/sock"
)

func TestUnixStreamEmptyRead(t *testing.T) {
	pair, err := sock.UnixConnPair("unix")
	if err != nil {
		t.Fatal(err)
	}
	defer pair[0].Close()
	defer pair[1].Close()
	if n, err := pair[0].Write([]byte{'x'}); n != 1 || err != nil {
		t.Fatalf("Write = (%d, %v)", n, err)
	}
	if err := pair[0].Shutdown(sock.SHUT_WR); err != nil {
		t.Fatal(err)
	}

	var buf [1]byte
	c := pair[1]
	// Ready data and EOF both win over an expired deadline.
	c.SetReadDeadline(time.Unix(0, 0))
	if n, err := c.Read(buf[:0]); n != 0 || err != nil {
		t.Fatalf("empty read with queued data = (%d, %v)", n, err)
	}
	if n, err := c.Read(buf[:]); n != 1 || err != nil || buf[0] != 'x' {
		t.Fatalf("queued byte = (%d, %v, %q)", n, err, buf)
	}
	if n, err := c.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty read after draining = (%d, %v)", n, err)
	}
	if n, err := c.Read(buf[:]); n != 0 || err != io.EOF {
		t.Fatalf("drained stream = (%d, %v), want (0, EOF)", n, err)
	}
}

func TestReadReadyAfterDeadline(t *testing.T) {
	pair, err := sock.UnixConnPair("unix")
	if err != nil {
		t.Fatal(err)
	}
	defer pair[0].Close()
	defer pair[1].Close()

	synctest.Test(t, func(t *testing.T) {
		// The byte arrives after expiry but before the shortest jittered tier.
		start := time.Now()
		pair[0].SetReadDeadline(start.Add(time.Microsecond))
		time.AfterFunc(100*time.Microsecond, func() {
			if n, err := pair[1].Write([]byte{'x'}); n != 1 || err != nil {
				t.Errorf("Write = (%d, %v)", n, err)
			}
		})
		var buf [1]byte
		n, err := pair[0].Read(buf[:])
		if n != 1 || err != nil || buf[0] != 'x' {
			t.Fatalf("Read = (%d, %v, %q), want the queued byte", n, err, buf)
		}
		if elapsed := time.Since(start); elapsed < 875*time.Microsecond {
			t.Fatalf("Read returned after %v, before a full backoff tier", elapsed)
		}
	})
}

func TestRecvMessagesAdaptiveSuccess(t *testing.T) {
	receiver, sender := newUDPTestPair(t)
	synctest.Test(t, func(t *testing.T) {
		if err := receiver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		const payload = "hello"
		go func() {
			synctest.Wait() // Let the empty receive queue put the reader into backoff.
			if n, err := sender.Write([]byte(payload)); err != nil || n != len(payload) {
				t.Errorf("Write = (%d, %v)", n, err)
			}
		}()

		var buf [16]byte
		msgs := []sock.UDPMessage{{Buffers: [][]byte{buf[:]}}}
		k, err := receiver.RecvMessagesAdaptive(msgs)
		if err != nil || k != 1 {
			t.Fatalf("RecvMessagesAdaptive = (%d, %v), want (1, nil)", k, err)
		}
		if got := string(buf[:msgs[0].N]); got != payload {
			t.Errorf("received %q, want %q", got, payload)
		}
	})
}

func TestClearReadDeadlineDuringRetry(t *testing.T) {
	c, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var buf [1]byte
	msgs := []sock.UDPMessage{{Buffers: [][]byte{buf[:]}}}
	for _, tc := range []struct {
		name string
		read func() error
	}{
		{"Read", func() error { _, err := c.Read(buf[:]); return err }},
		{"ReadMsgUDP", func() error { _, _, _, _, err := c.ReadMsgUDP(buf[:], nil); return err }},
		{"RecvMessagesAdaptive", func() error { _, err := c.RecvMessagesAdaptive(msgs); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkClearDeadline(t, c.SetReadDeadline, tc.read)
		})
	}
}

func TestClearWriteDeadlineDuringRetry(t *testing.T) {
	pair, err := sock.UnixConnPair("unixgram")
	if err != nil {
		t.Fatal(err)
	}
	defer pair[0].Close()
	defer pair[1].Close()
	c := pair[0]
	if err := sock.SetSendBuffer(c.FD(), 4096); err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 2048)
	write := func() error { _, err := c.Write(payload); return err }
	// Leave the peer idle so the queue stays full across retries.
	for range 32 {
		if err := write(); err == iox.ErrWouldBlock {
			checkClearDeadline(t, c.SetWriteDeadline, write)
			return
		} else if err != nil {
			t.Fatal(err)
		}
	}
	t.Fatal("failed to fill the send buffer")
}

func checkClearDeadline(t *testing.T, set func(time.Time) error, attempt func() error) {
	t.Helper()
	set(time.Unix(0, 0))
	if err := attempt(); err != sock.ErrTimedOut {
		t.Errorf("Unix epoch: got %v, want ErrTimedOut", err)
	}

	synctest.Test(t, func(t *testing.T) {
		set(time.Now().Add(time.Hour))
		done := make(chan error, 1)
		go func() { done <- attempt() }()
		synctest.Wait() // The call must reach backoff before the clear.
		select {
		case err := <-done:
			t.Fatalf("returned before clearing the deadline: %v", err)
		default:
		}
		set(time.Time{})
		select {
		case err := <-done:
			if err != iox.ErrWouldBlock {
				t.Fatalf("after clearing deadline: got %v, want ErrWouldBlock", err)
			}
		case <-time.After(time.Second):
			set(time.Now()) // End the stuck retry before closing the socket.
			<-done
			t.Fatal("kept retrying after the deadline was cleared")
		}
	})
}

// TestTCPConn_NonBlockingDefault verifies that TCPConn Read/Write
// return iox.ErrWouldBlock immediately when no deadline is set.
func TestTCPConn_NonBlockingDefault(t *testing.T) {
	// Create a TCP listener
	laddr := &sock.TCPAddr{IP: sock.IPv4LoopBack, Port: 0}
	listener, err := sock.ListenTCP4(laddr)
	if err != nil {
		t.Fatalf("ListenTCP4: %v", err)
	}
	defer listener.Close()

	// Get the actual bound address
	boundAddr := listener.Addr().(*sock.TCPAddr)

	// Create a client socket and connect
	client, err := sock.DialTCP4(nil, boundAddr)
	if err != nil && err != sock.ErrInProgress {
		t.Fatalf("DialTCP4: %v", err)
	}
	defer client.Close()

	// Accept should return ErrWouldBlock if no connection pending (non-blocking)
	// But since we just connected, it might succeed. Let's test Read instead.

	// Accept the connection
	serverConn, err := listener.Accept()
	if err != nil && err != iox.ErrWouldBlock {
		t.Fatalf("Accept: %v", err)
	}
	if serverConn != nil {
		defer serverConn.Close()

		// Read on server should return ErrWouldBlock (no data sent yet)
		buf := make([]byte, 1024)
		_, err = serverConn.Read(buf)
		if err != iox.ErrWouldBlock {
			t.Errorf("Read without data: expected iox.ErrWouldBlock, got %v", err)
		}
	}
}

// TestTCPListener_NonBlockingAccept verifies that TCPListener.Accept
// returns iox.ErrWouldBlock immediately when no connection is pending.
func TestTCPListener_NonBlockingAccept(t *testing.T) {
	laddr := &sock.TCPAddr{IP: sock.IPv4LoopBack, Port: 0}
	listener, err := sock.ListenTCP4(laddr)
	if err != nil {
		t.Fatalf("ListenTCP4: %v", err)
	}
	defer listener.Close()

	allocs := testing.AllocsPerRun(100, func() {
		if conn, err := listener.Accept(); conn != nil || err != iox.ErrWouldBlock {
			t.Fatalf("Accept on empty queue = (%v, %v)", conn, err)
		}
	})
	if allocs != 0 {
		t.Errorf("Accept on empty queue = %g allocations per call, want 0", allocs)
	}
}

// TestTCPListener_DeadlineTimeout verifies that TCPListener.Accept
// returns ErrTimedOut when deadline expires without a connection.
func TestTCPListener_DeadlineTimeout(t *testing.T) {
	laddr := &sock.TCPAddr{IP: sock.IPv4LoopBack, Port: 0}
	listener, err := sock.ListenTCP4(laddr)
	if err != nil {
		t.Fatalf("ListenTCP4: %v", err)
	}
	defer listener.Close()

	listener.SetDeadline(time.Unix(0, 0))
	if conn, err := listener.Accept(); conn != nil || err != sock.ErrTimedOut {
		t.Fatalf("Accept at Unix epoch = (%v, %v), want (nil, ErrTimedOut)", conn, err)
	}

	// Set a short deadline
	deadline := time.Now().Add(50 * time.Millisecond)
	listener.SetDeadline(deadline)

	start := time.Now()
	_, err = listener.Accept()
	elapsed := time.Since(start)

	if err != sock.ErrTimedOut {
		t.Errorf("Accept with deadline: expected ErrTimedOut, got %v", err)
	}

	// Verify that we actually waited (at least some time)
	if elapsed < 40*time.Millisecond {
		t.Errorf("Accept returned too quickly: %v", elapsed)
	}
}

// TestTCPConn_ReadDeadlineTimeout verifies that TCPConn.Read
// returns ErrTimedOut when read deadline expires.
// Uses a Linux-autobound Unix listener for reliable connection establishment.
func TestTCPConn_ReadDeadlineTimeout(t *testing.T) {
	laddr := &sock.UnixAddr{Name: "", Net: "unix"}
	listener, err := sock.ListenUnix("unix", laddr)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer listener.Close()

	boundAddr := listener.Addr().(*sock.UnixAddr)

	// Connect in goroutine
	stop := make(chan struct{})
	done := make(chan struct{})
	defer func() {
		close(stop)
		<-done
	}()
	go func() {
		defer close(done)
		client, err := sock.DialUnix("unix", nil, boundAddr)
		if err != nil && err != sock.ErrInProgress && err != iox.ErrWouldBlock {
			return
		}
		if client != nil {
			defer client.Close()
			// Keep connection alive until test completes
			<-stop
		}
	}()

	// Accept with deadline
	listener.SetDeadline(time.Now().Add(1 * time.Second))
	serverConn, err := listener.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer serverConn.Close()

	// Now test read deadline timeout
	serverConn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))

	buf := make([]byte, 1024)
	start := time.Now()
	_, err = serverConn.Read(buf)
	elapsed := time.Since(start)

	if err != sock.ErrTimedOut {
		t.Errorf("Read with deadline: expected ErrTimedOut, got %v", err)
	}

	if elapsed < 40*time.Millisecond {
		t.Errorf("Read returned too quickly: %v", elapsed)
	}
}

// TestDeadlineState verifies the deadlineState helper functions.
func TestDeadlineState(t *testing.T) {
	// Create a TCP connection to test deadline state
	laddr := &sock.TCPAddr{IP: sock.IPv4LoopBack, Port: 0}
	listener, err := sock.ListenTCP4(laddr)
	if err != nil {
		t.Fatalf("ListenTCP4: %v", err)
	}
	defer listener.Close()

	boundAddr := listener.Addr().(*sock.TCPAddr)

	client, err := sock.DialTCP4(nil, boundAddr)
	if err != nil && err != sock.ErrInProgress {
		t.Fatalf("DialTCP4: %v", err)
	}
	defer client.Close()

	// Test SetDeadline
	future := time.Now().Add(1 * time.Hour)
	if err := client.SetDeadline(future); err != nil {
		t.Errorf("SetDeadline: %v", err)
	}

	// Test SetReadDeadline
	if err := client.SetReadDeadline(future); err != nil {
		t.Errorf("SetReadDeadline: %v", err)
	}

	// Test SetWriteDeadline
	if err := client.SetWriteDeadline(future); err != nil {
		t.Errorf("SetWriteDeadline: %v", err)
	}

	// Test clearing deadline with zero time
	if err := client.SetDeadline(time.Time{}); err != nil {
		t.Errorf("SetDeadline(zero): %v", err)
	}
}

// TestUDPConn_NonBlockingDefault verifies that UDPConn Read
// returns iox.ErrWouldBlock immediately when no deadline is set.
func TestUDPConn_NonBlockingDefault(t *testing.T) {
	laddr := &sock.UDPAddr{IP: sock.IPv4LoopBack, Port: 0}
	conn, err := sock.ListenUDP4(laddr)
	if err != nil {
		t.Fatalf("ListenUDP4: %v", err)
	}
	defer conn.Close()

	// Read should return ErrWouldBlock (no data)
	buf := make([]byte, 1024)
	_, _, err = conn.ReadFrom(buf)
	if err != iox.ErrWouldBlock {
		t.Errorf("ReadFrom without data: expected iox.ErrWouldBlock, got %v", err)
	}
}

// TestUDPConn_ReadDeadlineTimeout verifies that UDPConn.ReadFrom
// returns ErrTimedOut when read deadline expires.
func TestUDPConn_ReadDeadlineTimeout(t *testing.T) {
	laddr := &sock.UDPAddr{IP: sock.IPv4LoopBack, Port: 0}
	conn, err := sock.ListenUDP4(laddr)
	if err != nil {
		t.Fatalf("ListenUDP4: %v", err)
	}
	defer conn.Close()

	// Set a short read deadline
	conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))

	buf := make([]byte, 1024)
	start := time.Now()
	_, _, err = conn.ReadFrom(buf)
	elapsed := time.Since(start)

	if err != sock.ErrTimedOut {
		t.Errorf("ReadFrom with deadline: expected ErrTimedOut, got %v", err)
	}

	if elapsed < 40*time.Millisecond {
		t.Errorf("ReadFrom returned too quickly: %v", elapsed)
	}
}

// TestUnixListener_NonBlockingAccept verifies that UnixListener.Accept
// returns iox.ErrWouldBlock immediately when no connection is pending.
func TestUnixListener_NonBlockingAccept(t *testing.T) {
	laddr := &sock.UnixAddr{Name: "", Net: "unix"}
	listener, err := sock.ListenUnix("unix", laddr)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer listener.Close()

	// Accept without any pending connection should return ErrWouldBlock
	_, err = listener.Accept()
	if err != iox.ErrWouldBlock {
		t.Errorf("Accept without connection: expected iox.ErrWouldBlock, got %v", err)
	}
}

// TestUnixListener_DeadlineTimeout verifies that UnixListener.Accept
// returns ErrTimedOut when deadline expires without a connection.
func TestUnixListener_DeadlineTimeout(t *testing.T) {
	laddr := &sock.UnixAddr{Name: "", Net: "unix"}
	listener, err := sock.ListenUnix("unix", laddr)
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer listener.Close()

	// Set a short deadline
	deadline := time.Now().Add(50 * time.Millisecond)
	listener.SetDeadline(deadline)

	start := time.Now()
	_, err = listener.Accept()
	elapsed := time.Since(start)

	if err != sock.ErrTimedOut {
		t.Errorf("Accept with deadline: expected ErrTimedOut, got %v", err)
	}

	if elapsed < 40*time.Millisecond {
		t.Errorf("Accept returned too quickly: %v", elapsed)
	}
}
