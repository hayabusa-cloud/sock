// ©Hayabusa Cloud Co., Ltd. 2022. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock_test

import (
	"strings"
	"testing"
	"time"

	"code.hybscloud.com/iox"
	"code.hybscloud.com/sock"
)

func TestTCPSocket_ReadWrite(t *testing.T) {
	ln, err := sock.ListenTCP6(&sock.TCPAddr{IP: sock.IPv6LoopBack})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	const timeout = 2 * time.Second
	dialer := sock.TCPDialer{Timeout: timeout}
	client, err := dialer.Dial6(nil, ln.Addr().(*sock.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	deadline := time.Now().Add(timeout)
	ln.SetDeadline(deadline)
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	client.SetDeadline(deadline)
	server.SetDeadline(deadline)

	const payload = "hello tcp"
	const size = int64(len(payload))
	if _, err := iox.CopyN(client, strings.NewReader(payload), size); err != nil {
		t.Fatalf("send: %v", err)
	}
	// Echo the stream in chunks smaller than the request.
	var buf [3]byte
	if _, err := iox.CopyNBuffer(server, server, size, buf[:]); err != nil {
		t.Fatalf("echo: %v", err)
	}
	var reply strings.Builder
	if _, err := iox.CopyN(&reply, client, size); err != nil {
		t.Fatalf("receive: %v", err)
	}
	if got := reply.String(); got != payload {
		t.Fatalf("reply = %q, want %q", got, payload)
	}
}
