// ©Hayabusa Cloud Co., Ltd. 2026. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock_test

import (
	"slices"
	"testing"
	"time"

	"code.hybscloud.com/iox"
	"code.hybscloud.com/sock"
)

// TestUDPEchoAdaptive uses two unconnected sockets. ReadFrom supplies the
// return address for each reply. Both peers set deadlines so sock can
// retry with backoff while a queue is empty or full.
func TestUDPEchoAdaptive(t *testing.T) {
	// 1. Server: bind to ephemeral port (unconnected mode).
	// Unlike TCP, UDP uses UDPConn for both listening and communication.
	srv, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatalf("ListenUDP4 server: %v", err)
	}
	defer srv.Close()
	srvAddr := srv.LocalAddr().(*sock.UDPAddr)

	// 2. Client: bind to ephemeral port (unconnected mode).
	client, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatalf("ListenUDP4 client: %v", err)
	}
	defer client.Close()

	// 3. Client sends datagram to server.
	// WriteTo with deadline: adaptive retry inside sock if send buffer fills.
	client.SetWriteDeadline(time.Now().Add(2 * time.Second))
	msg := []byte("hello udp")
	n, err := client.WriteTo(msg, srvAddr)
	if err != nil {
		t.Fatalf("WriteTo: %v", err)
	}
	if n != len(msg) {
		t.Fatalf("WriteTo: sent %d, want %d", n, len(msg))
	}

	// 4. Server receives datagram.
	// ReadFrom decodes the sender's address from kernel format for the reply path.
	var buf [512]byte
	srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := srv.ReadFrom(buf[:])
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != "hello udp" {
		t.Errorf("Received: got %q, want %q", buf[:n], "hello udp")
	}

	// 5. Server echoes back to the sender address.
	srv.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := srv.WriteTo(buf[:n], from); err != nil {
		t.Fatalf("Echo WriteTo: %v", err)
	}

	// 6. Client receives echo.
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err = client.ReadFrom(buf[:])
	if err != nil {
		t.Fatalf("Echo ReadFrom: %v", err)
	}
	if string(buf[:n]) != "hello udp" {
		t.Errorf("Echo: got %q, want %q", buf[:n], "hello udp")
	}
}

// TestUDPConnectedMode gives the client one peer. Write uses that peer as
// its destination and the kernel filters incoming datagrams by source.
// The server still uses ReadFrom and WriteTo to handle different clients.
func TestUDPConnectedMode(t *testing.T) {
	// 1. Server: unconnected mode (accepts from any client).
	srv, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatalf("ListenUDP4: %v", err)
	}
	defer srv.Close()
	srvAddr := srv.LocalAddr().(*sock.UDPAddr)

	// 2. Client: connected mode (locked to server address).
	// connect(2) on a UDP socket sets the default destination.
	client, err := sock.DialUDP4(nil, srvAddr)
	if err != nil {
		t.Fatalf("DialUDP4: %v", err)
	}
	defer client.Close()

	// 3. Client writes using Write (not WriteTo — address is implicit).
	client.SetWriteDeadline(time.Now().Add(2 * time.Second))
	msg := []byte("connected udp")
	if _, err := client.Write(msg); err != nil {
		t.Fatalf("Write: %v", err)
	}

	// 4. Server receives via ReadFrom (unconnected, needs sender address).
	var buf [512]byte
	srv.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := srv.ReadFrom(buf[:])
	if err != nil {
		t.Fatalf("ReadFrom: %v", err)
	}
	if string(buf[:n]) != "connected udp" {
		t.Errorf("Received: got %q, want %q", buf[:n], "connected udp")
	}

	// 5. Server echoes back.
	srv.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := srv.WriteTo(buf[:n], from); err != nil {
		t.Fatalf("Echo WriteTo: %v", err)
	}

	// 6. Client reads using Read (connected mode — no address returned).
	client.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = client.Read(buf[:])
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	if string(buf[:n]) != "connected udp" {
		t.Errorf("Echo: got %q, want %q", buf[:n], "connected udp")
	}
}

// TestUDPNonBlockingSemantics leaves the deadline unset. After a read stalls,
// a caller can watch the bound socket for readability and retry ReadFrom.
func TestUDPNonBlockingSemantics(t *testing.T) {
	srv, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatalf("ListenUDP4: %v", err)
	}
	defer srv.Close()

	// No deadline → ReadFrom returns immediately with ErrWouldBlock.
	var buf [64]byte
	n, from, err := srv.ReadFrom(buf[:])
	if n != 0 || from != nil || !iox.IsWouldBlock(err) {
		t.Fatalf("empty queue: got (%d, %v, %v), want (0, nil, iox.ErrWouldBlock)", n, from, err)
	}

	// FD access for event-loop integration.
	fd := srv.FD().Raw()
	if fd < 0 {
		t.Fatal("expected valid fd")
	}
	t.Logf("udp fd=%d (usable for io_uring IORING_OP_RECVMSG)", fd)
}

// TestUDPBatch sends two datagrams. The first has two buffers and the
// second has no payload. Both consume one entry in the receive batch.
func TestUDPBatch(t *testing.T) {
	receiver, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatal(err)
	}
	defer receiver.Close()
	sender, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	dst := receiver.LocalAddr().(*sock.UDPAddr)
	pending := []sock.UDPMessage{
		{Addr: dst, Buffers: [][]byte{[]byte("pi"), []byte("ng")}},
		{Addr: dst},
	}
	sender.SetWriteDeadline(time.Now().Add(2 * time.Second))
	for len(pending) > 0 {
		k, err := sender.SendMessagesAdaptive(pending)
		pending = pending[k:] // A short batch leaves whole datagrams to send.
		if err != nil {
			t.Fatalf("send: %v (%d left)", err, len(pending))
		}
	}

	in := []sock.UDPMessage{
		{Buffers: [][]byte{make([]byte, 8)}},
		{Buffers: [][]byte{make([]byte, 8)}},
	}
	var got []string
	receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
	for len(in) > 0 {
		k, err := receiver.RecvMessagesAdaptive(in)
		for _, msg := range in[:k] {
			// A truncated message has already left the queue.
			if msg.Flags&(sock.MSG_TRUNC|sock.MSG_CTRUNC) != 0 {
				t.Fatalf("truncated UDP message: flags=%#x", msg.Flags)
			}
			got = append(got, string(msg.Buffers[0][:msg.N]))
		}
		in = in[k:] // An empty datagram still consumes one entry.
		if err != nil {
			t.Fatalf("receive: %v (%d left)", err, len(in))
		}
	}
	// UDP does not guarantee delivery order.
	slices.Sort(got)
	if !slices.Equal(got, []string{"", "ping"}) {
		t.Errorf("received %q, want one empty datagram and one ping", got)
	}
}
