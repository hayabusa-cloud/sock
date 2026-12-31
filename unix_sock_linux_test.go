// ©Hayabusa Cloud Co., Ltd. 2022. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock_test

import (
	"testing"
	"time"

	"code.hybscloud.com/sock"
)

func TestUnixSocket_ReadWrite(t *testing.T) {
	const network = "unixpacket"
	ln, err := sock.ListenUnix(network, &sock.UnixAddr{Net: network})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	client, err := sock.DialUnix(network, &sock.UnixAddr{Net: network}, ln.Addr().(*sock.UnixAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	deadline := time.Now().Add(2 * time.Second)
	ln.SetDeadline(deadline)
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client.SetDeadline(deadline)
	server.SetDeadline(deadline)

	// Queue all three records so the empty one must retain its place.
	records := []string{"ping", "", "pong"}
	for _, record := range records {
		if n, err := client.Write([]byte(record)); err != nil || n != len(record) {
			t.Fatalf("Write(%q) = %d, %v", record, n, err)
		}
	}
	for _, want := range records {
		var buf [16]byte
		n, err := server.Read(buf[:])
		if err != nil || string(buf[:n]) != want {
			t.Fatalf("server Read = %q, %v, want %q", buf[:n], err, want)
		}
		if sent, err := server.Write(buf[:n]); err != nil || sent != n {
			t.Fatalf("echo Write(%q) = %d, %v", want, sent, err)
		}
		var reply [16]byte
		n, err = client.Read(reply[:])
		if err != nil || string(reply[:n]) != want {
			t.Fatalf("client Read = %q, %v, want %q", reply[:n], err, want)
		}
	}
}
