// ©Hayabusa Cloud Co., Ltd. 2026. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

package sock_test

import (
	"testing"
	"time"
	"unsafe"

	"code.hybscloud.com/sock"
)

// Linux disconnects a datagram socket when the address family is AF_UNSPEC.
type disconnectAddr struct{ raw sock.RawSockaddr }

func (*disconnectAddr) Family() uint16 { return sock.AF_UNSPEC }
func (a *disconnectAddr) Raw() (unsafe.Pointer, uint32) {
	return unsafe.Pointer(&a.raw), uint32(unsafe.Sizeof(a.raw))
}

func checkDatagramPeer(t *testing.T, sender, receiver sock.Conn) {
	t.Helper()
	want, got := receiver.LocalAddr(), sender.RemoteAddr()
	if got == nil || got.String() != want.String() || got.Network() != want.Network() {
		t.Errorf("RemoteAddr = %v, want %v", got, want)
	}
	if n, err := sender.Write([]byte{42}); n != 1 || err != nil {
		t.Fatalf("Write = (%d, %v)", n, err)
	}
	if err := receiver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var buf [1]byte
	if n, err := receiver.Read(buf[:]); n != 1 || err != nil || buf[0] != 42 {
		t.Fatalf("Read at %v = (%d, %v), data %v", want, n, err, buf)
	}
}

func listenUDPLoopback(t *testing.T, network string) *sock.UDPConn {
	t.Helper()
	ip := sock.IPv4LoopBack
	if network == "udp6" {
		ip = sock.IPv6LoopBack
	}
	c, err := sock.ListenUDP(network, &sock.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func TestDialUDPUnspecifiedPeer(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			peer := listenUDPLoopback(t, network)
			addr := peer.LocalAddr().(*sock.UDPAddr)
			dst := &sock.UDPAddr{IP: sock.IPV4zero, Port: addr.Port}
			if network == "udp6" {
				dst.IP = sock.IPV6unspecified
			}
			want := dst.String()
			c, err := sock.DialUDP(network, nil, dst)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			if got := c.RemoteAddr(); got == nil || got.String() != want {
				t.Fatalf("RemoteAddr after dial = %v, want %s", got, want)
			}
			sa, err := sock.GetPeername(c.FD())
			if err != nil {
				t.Fatal(err)
			}
			if got := sock.SockaddrToUDPAddr(sa); got == nil || got.String() != addr.String() {
				t.Fatalf("kernel peer = %v, want %v", got, addr)
			}
			if err := c.Connect(sock.UDPAddrToSockaddr(dst)); err != nil {
				t.Fatal(err)
			}
			checkDatagramPeer(t, c, peer)
		})
	}
}

func TestUDPConnConnect(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			a, b := listenUDPLoopback(t, network), listenUDPLoopback(t, network)
			addr := a.LocalAddr().(*sock.UDPAddr)
			c := listenUDPLoopback(t, network)
			// Linux selects loopback for an unspecified destination.
			var dst sock.Sockaddr = sock.NewSockaddrInet4([4]byte{}, uint16(addr.Port))
			if network == "udp6" {
				dst = sock.NewSockaddrInet6([16]byte{}, uint16(addr.Port), 0)
			}
			if err := c.Connect(dst); err != nil {
				t.Fatal(err)
			}
			checkDatagramPeer(t, c, a)

			d, err := sock.DialUDP(network, nil, addr)
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			initialLocal := d.LocalAddr().String()
			if n, err := a.WriteTo([]byte{'a'}, d.LocalAddr()); err != nil || n != 1 {
				t.Fatalf("WriteTo = (%d, %v)", n, err)
			}
			waitForUDPDatagram(t, d) // Confirm the message is queued before changing peers.
			if err := d.Connect(sock.UDPAddrToSockaddr(b.LocalAddr().(*sock.UDPAddr))); err != nil {
				t.Fatal(err)
			}
			checkDatagramPeer(t, d, b)
			var buf [1]byte
			n, from, err := d.ReadFrom(buf[:])
			if err != nil || n != 1 || buf[0] != 'a' || from == nil || from.String() != addr.String() {
				t.Fatalf("ReadFrom after peer change = (%d, %v, %v), data %q, want 'a' from %v", n, from, err, buf, addr)
			}

			if err := d.Connect(sock.NewSockaddrUnix("@invalid-family")); err == nil {
				t.Fatal("UDP accepted a Unix address")
			}
			checkDatagramPeer(t, d, b)

			if err := d.Connect(&disconnectAddr{}); err != nil {
				t.Fatal(err)
			}
			if got := d.RemoteAddr(); got != nil {
				t.Errorf("RemoteAddr after disconnect = %v, want nil", got)
			}
			if n, err := d.Write(nil); n != 0 || err != sock.ErrNotConnected {
				t.Fatalf("Write after disconnect = (%d, %v)", n, err)
			}

			// Linux may assign a different port when the socket reconnects.
			if err := d.Connect(sock.UDPAddrToSockaddr(addr)); err != nil {
				t.Fatal(err)
			}
			checkDatagramPeer(t, d, a)
			if got := d.LocalAddr(); got == nil || got.String() != initialLocal {
				t.Errorf("LocalAddr after reconnect = %v, want %s", got, initialLocal)
			}
		})
	}
}

func TestUDPMessageDestinations(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			sender := listenUDPLoopback(t, network)
			if n, oobn, err := sender.WriteMsgUDP([]byte("x"), nil, nil); n != 0 || oobn != 0 || err != sock.ErrNotConnected {
				t.Fatalf("WriteMsgUDP without destination = (%d, %d, %v)", n, oobn, err)
			}
			if k, err := sender.SendMessages([]sock.UDPMessage{{}}); k != 0 || err != sock.ErrNotConnected {
				t.Fatalf("SendMessages without destination = (%d, %v)", k, err)
			}

			peer, other := listenUDPLoopback(t, network), listenUDPLoopback(t, network)
			if err := sender.Connect(sock.UDPAddrToSockaddr(peer.LocalAddr().(*sock.UDPAddr))); err != nil {
				t.Fatal(err)
			}
			receive := func(c *sock.UDPConn, want string) {
				t.Helper()
				waitForUDPDatagram(t, c)
				var buf [16]byte
				n, _, flags, from, err := c.ReadMsgUDP(buf[:], nil)
				if err != nil || flags&sock.MSG_TRUNC != 0 || string(buf[:n]) != want {
					t.Fatalf("ReadMsgUDP at %v = (%d, %#x, %v), buffer %q, want %q", c.LocalAddr(), n, flags, err, buf, want)
				}
				if from == nil || from.String() != sender.LocalAddr().String() {
					t.Fatalf("source = %v, want %v", from, sender.LocalAddr())
				}
			}

			// An empty message can have its own destination.
			dst := other.LocalAddr().(*sock.UDPAddr)
			if n, oobn, err := sender.WriteMsgUDP(nil, nil, dst); err != nil || n != 0 || oobn != 0 {
				t.Fatalf("WriteMsgUDP to %v = (%d, %d, %v)", dst, n, oobn, err)
			}
			receive(other, "")
			if n, oobn, err := sender.WriteMsgUDP([]byte("peer"), nil, nil); err != nil || n != len("peer") || oobn != 0 {
				t.Fatalf("WriteMsgUDP to peer = (%d, %d, %v)", n, oobn, err)
			}
			receive(peer, "peer")

			msgs := []sock.UDPMessage{
				{Addr: dst, Buffers: [][]byte{[]byte("other")}},
				{Buffers: [][]byte{[]byte("default")}},
			}
			sock.TransferUDPBatchForTest(t, sender.SendMessages, msgs)
			receive(other, "other")
			receive(peer, "default")
			checkDatagramPeer(t, sender, peer)
		})
	}
}

func TestUnixgramConnect(t *testing.T) {
	bind := func() *sock.UnixConn {
		t.Helper()
		c, err := sock.ListenUnixgram("unixgram", &sock.UnixAddr{Net: "unixgram"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	a, b, c := bind(), bind(), bind()
	addr := a.LocalAddr().(*sock.UnixAddr)
	if err := c.Connect(sock.UnixAddrToSockaddr(addr)); err != nil {
		t.Fatal(err)
	}
	checkDatagramPeer(t, c, a)

	d, err := sock.DialUnix("unixgram", nil, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := d.Connect(sock.UnixAddrToSockaddr(b.LocalAddr().(*sock.UnixAddr))); err != nil {
		t.Fatal(err)
	}
	checkDatagramPeer(t, d, b)
	if err := d.Connect(sock.NewSockaddrUnix(t.TempDir() + "/missing")); err == nil {
		t.Fatal("connect to a missing Unix socket succeeded")
	}
	checkDatagramPeer(t, d, b)
	if err := d.Connect(&disconnectAddr{}); err != nil {
		t.Fatal(err)
	}
	if got := d.RemoteAddr(); got != nil {
		t.Errorf("RemoteAddr after disconnect = %v, want nil", got)
	}
}
