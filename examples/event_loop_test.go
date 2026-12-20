// ©Hayabusa Cloud Co., Ltd. 2026. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock_test

import (
	"sync"
	"testing"
	"time"

	"code.hybscloud.com/iox"
	"code.hybscloud.com/sock"
)

// TestEventLoopEcho polls the listener and hands each accepted connection
// to a handler. The original code.hybscloud.com/sox loop dispatched io_uring
// completions to HandleAccept and HandleData. Here the caller owns that
// dispatch, the wait between attempts, and shutdown.
func TestEventLoopEcho(t *testing.T) {
	ln, err := sock.ListenTCP4(&sock.TCPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatalf("ListenTCP4: %v", err)
	}
	defer ln.Close()
	srvAddr := ln.Addr().(*sock.TCPAddr)

	const msg = "ping"
	var server, clients sync.WaitGroup
	stop := make(chan struct{})
	server.Go(func() {
		var backoff iox.Backoff
		for {
			select {
			case <-stop:
				return
			default:
			}

			conn, err := ln.Accept()
			if iox.IsWouldBlock(err) {
				// With readiness notifications, wait for readability here.
				backoff.Wait()
				continue
			}
			if err != nil {
				t.Errorf("Accept: %v", err)
				return
			}
			backoff.Reset()

			// The handler owns this connection. The listener stays with the loop.
			server.Go(func() {
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(2 * time.Second))
				if err := echoFixed(conn, len(msg)); err != nil {
					t.Errorf("echo: %v", err)
				}
			})
		}
	})

	for id := range 3 {
		clients.Go(func() {
			dialer := sock.TCPDialer{Timeout: 3 * time.Second}
			client, err := dialer.Dial4(nil, srvAddr)
			if err != nil {
				t.Errorf("client %d Dial4: %v", id, err)
				return
			}
			defer client.Close()

			client.SetDeadline(time.Now().Add(2 * time.Second))
			if err := copyString(client, msg); err != nil {
				t.Errorf("client %d Write: %v", id, err)
				return
			}
			echo, err := readStringN(client, len(msg))
			if err != nil {
				t.Errorf("client %d Read: %v", id, err)
				return
			}
			if echo != msg {
				t.Errorf("client %d echo: got %q, want %q", id, echo, msg)
			}
		})
	}

	// Even a failed client finishes its turn. Stop accepting, then let all
	// handlers release their connections before the listener closes.
	clients.Wait()
	close(stop)
	server.Wait()
}

// TestFDExtractionForUring demonstrates extracting the raw fd from sock
// types for use with io_uring or epoll.
//
// Use the listening TCP descriptor for ACCEPT, a connected TCP descriptor for
// stream I/O, and the bound UDP descriptor for datagrams. Keep each socket
// open until operations using its borrowed descriptor have finished.
func TestFDExtractionForUring(t *testing.T) {
	// TCP listener fd — used for IORING_OP_ACCEPT.
	ln, err := sock.ListenTCP4(&sock.TCPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatalf("ListenTCP4: %v", err)
	}
	defer ln.Close()
	lnFd := ln.FD().Raw()
	if lnFd < 0 {
		t.Fatal("listener: invalid fd")
	}
	t.Logf("TCP listener fd=%d → IORING_OP_ACCEPT", lnFd)

	// UDP socket fd — used for IORING_OP_RECVMSG / IORING_OP_SENDMSG.
	udp, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatalf("ListenUDP4: %v", err)
	}
	defer udp.Close()
	udpFd := udp.FD().Raw()
	if udpFd < 0 {
		t.Fatal("udp: invalid fd")
	}
	t.Logf("UDP socket fd=%d → IORING_OP_RECVMSG", udpFd)

	// Connected TCP fd — used for IORING_OP_RECV / IORING_OP_SEND.
	srvAddr := ln.Addr().(*sock.TCPAddr)
	dialer := sock.TCPDialer{Timeout: 2 * time.Second}
	client, err := dialer.Dial4(nil, srvAddr)
	if err != nil {
		t.Fatalf("Dial4: %v", err)
	}
	defer client.Close()
	connFd := client.FD().Raw()
	if connFd < 0 {
		t.Fatal("conn: invalid fd")
	}
	t.Logf("TCP conn fd=%d → IORING_OP_SEND/RECV", connFd)

	// This example borrows descriptors without submitting work to a ring.
	// Accept returns a separate socket for the server end of the stream.
	ln.SetDeadline(time.Now().Add(2 * time.Second))
	srv, err := ln.Accept()
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	defer srv.Close()
	if fd := srv.FD().Raw(); fd < 0 || fd == lnFd {
		t.Fatalf("accepted fd=%d, listener fd=%d", fd, lnFd)
	}
}
