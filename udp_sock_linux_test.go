// ©Hayabusa Cloud Co., Ltd. 2022. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock_test

import (
	"testing"

	"code.hybscloud.com/sock"
)

func TestUDPSocket_ReadWrite(t *testing.T) {
	server := listenUDPLoopback(t, "udp6")
	client, err := sock.DialUDP6(nil, server.LocalAddr().(*sock.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	wantSender := client.LocalAddr().(*sock.UDPAddr).AddrPort()
	for _, payload := range []string{"ping", "", "pong"} {
		if n, err := client.Write([]byte(payload)); err != nil || n != len(payload) {
			t.Fatalf("Write(%q) = %d, %v", payload, n, err)
		}

		waitForUDPDatagram(t, server)
		var buf [16]byte
		n, from, err := server.RecvFrom(buf[:])
		if err != nil || from == nil || from.AddrPort() != wantSender || string(buf[:n]) != payload {
			t.Fatalf("RecvFrom = %q from %v, %v, want %q from %v", buf[:n], from, err, payload, wantSender)
		}
		if sent, err := server.SendTo(buf[:n], from); err != nil || sent != n {
			t.Fatalf("SendTo(%q) = %d, %v", payload, sent, err)
		}

		waitForUDPDatagram(t, client)
		var reply [16]byte
		n, err = client.Read(reply[:])
		if err != nil || string(reply[:n]) != payload {
			t.Fatalf("Read = %q, %v, want %q", reply[:n], err, payload)
		}
	}
}
