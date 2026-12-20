// ©Hayabusa Cloud Co., Ltd. 2026. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock_test

import (
	"math"
	"testing"
	"time"

	"code.hybscloud.com/sock"
)

// Keep the port bound without listening so the peer refuses each handshake.
func refusedPort(t *testing.T, ip sock.IP, proto int) int {
	t.Helper()
	addr := sock.TCPAddrToSockaddr(&sock.TCPAddr{IP: ip})
	s, err := sock.NewNetSocket(int(addr.Family()), sock.SOCK_STREAM, proto)
	if proto == sock.IPPROTO_SCTP && (err == sock.ErrProtocolNotSupported || err == sock.ErrAddressFamilyNotSupported) {
		t.Skipf("SCTP unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.Bind(addr); err != nil {
		t.Fatal(err)
	}
	bound, err := sock.GetSockname(s.FD())
	if err != nil {
		t.Fatal(err)
	}
	return sock.SockaddrToTCPAddr(bound).Port
}

func TestDialRefused(t *testing.T) {
	for _, ip := range []sock.IP{sock.IPv4LoopBack, sock.IPv6LoopBack} {
		t.Run("tcp/"+ip.String(), func(t *testing.T) {
			dst := &sock.TCPAddr{IP: ip, Port: refusedPort(t, ip, sock.IPPROTO_TCP)}
			c, err := sock.DialTCP("tcp", nil, dst)
			if c != nil {
				c.Close()
			}
			if !(c != nil && err == nil || c == nil && err == sock.ErrConnectionRefused) {
				t.Fatalf("DialTCP = (%v, %v), want pending connection or refusal", c, err)
			}

			d := sock.TCPDialer{Timeout: time.Second}
			c, err = d.Dial("tcp", nil, dst)
			if c != nil {
				c.Close()
			}
			if c != nil || err != sock.ErrConnectionRefused {
				t.Fatalf("TCPDialer.Dial = (%v, %v), want (nil, ErrConnectionRefused)", c, err)
			}
		})
		t.Run("sctp/"+ip.String(), func(t *testing.T) {
			dst := &sock.SCTPAddr{IP: ip, Port: refusedPort(t, ip, sock.IPPROTO_SCTP)}
			c, err := sock.DialSCTP("sctp", nil, dst)
			if c != nil {
				c.Close()
			}
			if !(c != nil && err == nil || c == nil && err == sock.ErrConnectionRefused) {
				t.Fatalf("DialSCTP = (%v, %v), want pending connection or refusal", c, err)
			}

			d := sock.SCTPDialer{Timeout: time.Second}
			c, err = d.Dial("sctp", nil, dst)
			if c != nil {
				c.Close()
			}
			if c != nil || err != sock.ErrConnectionRefused {
				t.Fatalf("SCTPDialer.Dial = (%v, %v), want (nil, ErrConnectionRefused)", c, err)
			}
		})
	}
}

func TestDialMaxTimeout(t *testing.T) {
	ln, err := sock.ListenTCP4(&sock.TCPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	d := sock.TCPDialer{Timeout: math.MaxInt64}
	c, err := d.Dial4(nil, ln.Addr().(*sock.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}
