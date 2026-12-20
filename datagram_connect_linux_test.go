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

func TestUDPConnConnect(t *testing.T) {
	for _, network := range []string{"udp4", "udp6"} {
		t.Run(network, func(t *testing.T) {
			ip := sock.IPv4LoopBack
			if network == "udp6" {
				ip = sock.IPv6LoopBack
			}
			bind := func() *sock.UDPConn {
				t.Helper()
				c, err := sock.ListenUDP(network, &sock.UDPAddr{IP: ip})
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { c.Close() })
				return c
			}
			a, b := bind(), bind()
			addr := a.LocalAddr().(*sock.UDPAddr)
			c := bind()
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
			if err := d.Connect(sock.UDPAddrToSockaddr(b.LocalAddr().(*sock.UDPAddr))); err != nil {
				t.Fatal(err)
			}
			checkDatagramPeer(t, d, b)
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
