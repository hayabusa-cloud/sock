// ©Hayabusa Cloud Co., Ltd. 2026. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock_test

import (
	"bytes"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"code.hybscloud.com/iox"
	"code.hybscloud.com/sock"
	"code.hybscloud.com/zcall"
)

func TestUDPDatagramErrorCounts(t *testing.T) {
	conn, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	var buf [1]byte
	if n, err := conn.Read(buf[:]); n != 0 || err != iox.ErrWouldBlock {
		t.Errorf("Read on empty socket = (%d, %v)", n, err)
	}
	if n, oobn, _, _, err := conn.ReadMsgUDP(buf[:], nil); n != 0 || oobn != 0 || err != iox.ErrWouldBlock {
		t.Errorf("ReadMsgUDP on empty socket = (%d, %d, %v)", n, oobn, err)
	}
	slot := []sock.UDPMessage{{Buffers: [][]byte{buf[:]}}}
	if n, err := conn.RecvMessages(slot); n != 0 || err != iox.ErrWouldBlock {
		t.Errorf("RecvMessages on empty socket = (%d, %v)", n, err)
	}

	target := conn.LocalAddr().(*sock.UDPAddr)
	oversize := make([]byte, 1<<16)
	if n, err := conn.WriteTo(oversize, target); n != 0 || err != sock.ErrMessageTooLarge {
		t.Errorf("WriteTo oversized datagram = (%d, %v)", n, err)
	}
	if n, oobn, err := conn.WriteMsgUDP(oversize, nil, target); n != 0 || oobn != 0 || err != sock.ErrMessageTooLarge {
		t.Errorf("WriteMsgUDP oversized datagram = (%d, %d, %v)", n, oobn, err)
	}
	// A zero cmsg_len cannot describe even the control header.
	if n, oobn, err := conn.WriteMsgUDP(buf[:], make([]byte, sock.SizeofCmsghdr), target); n != 0 || oobn != 0 || err != sock.ErrInvalidParam {
		t.Errorf("WriteMsgUDP malformed control header = (%d, %d, %v)", n, oobn, err)
	}

	// The first datagram succeeds. Retrying the oversized suffix sends nothing.
	msgs := []sock.UDPMessage{
		{Addr: target, Buffers: [][]byte{{'x'}}},
		{Addr: target, Buffers: [][]byte{oversize}, N: -1, NN: -1},
	}
	k, err := conn.SendMessages(msgs)
	if k != 1 || err != nil || msgs[0].N != 1 {
		t.Fatalf("SendMessages = (%d, %v), first datagram size = %d", k, err, msgs[0].N)
	}
	if n, err := conn.SendMessages(msgs[k:]); n != 0 || err != sock.ErrMessageTooLarge {
		t.Errorf("SendMessages oversized suffix = (%d, %v)", n, err)
	}
	if msg := msgs[k]; msg.N != -1 || msg.NN != -1 {
		t.Errorf("unsent message (N, NN) = (%d, %d), want (-1, -1)", msg.N, msg.NN)
	}
	waitForUDPDatagram(t, conn)
	if n, _, err := conn.ReadFrom(buf[:]); n != 1 || err != nil || buf[0] != 'x' {
		t.Fatalf("ReadFrom = (%d, %v), payload = %q", n, err, buf)
	}
	checkEmptyUDPQueue(t, conn)
}

func TestUDPBatchPayloadCounts(t *testing.T) {
	receiver, sender := newUDPTestPair(t)
	if err := receiver.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}

	var buf [4]byte
	split := [][]byte{buf[:2:2], buf[2:]}
	// Reuse the first entry. A short receive must leave the second untouched.
	msgs := []sock.UDPMessage{{}, {N: -1}}
	for _, tc := range []struct {
		buffers   [][]byte
		payload   string
		want      string
		truncated bool
	}{
		{split, "ping!", "ping", true},
		{split, "pong", "pong", false},
		{split, "", "", false},
		{nil, "ping", "", true},
		{nil, "", "", false},
	} {
		if n, err := sender.Write([]byte(tc.payload)); err != nil || n != len(tc.payload) {
			t.Fatalf("Write(%q) = (%d, %v)", tc.payload, n, err)
		}
		msgs[0].Buffers = tc.buffers
		k, err := receiver.RecvMessagesAdaptive(msgs)
		if err != nil || k != 1 || msgs[1].N != -1 {
			t.Fatalf("RecvMessagesAdaptive = (%d, %v), second N = %d", k, err, msgs[1].N)
		}
		msg := msgs[0]
		truncated := msg.Flags&sock.MSG_TRUNC != 0
		if msg.N != len(tc.want) || string(buf[:msg.N]) != tc.want || truncated != tc.truncated {
			t.Fatalf("sent %q into %d buffers, got N=%d, flags=%#x, buffer=%q", tc.payload, len(tc.buffers), msg.N, msg.Flags, buf)
		}
	}
}

func setRecvTTL(t *testing.T, conn *sock.UDPConn, on int32) {
	t.Helper()
	if errno := zcall.Setsockopt(uintptr(conn.FD().Raw()), syscall.IPPROTO_IP, syscall.IP_RECVTTL,
		unsafe.Pointer(&on), unsafe.Sizeof(on)); errno != 0 {
		t.Fatalf("IP_RECVTTL = %d: %v", on, syscall.Errno(errno))
	}
}

func ttlControl(value int32) []byte {
	ttl := make([]byte, sock.CmsgSpace(4))
	header := (*sock.Cmsghdr)(unsafe.Pointer(&ttl[0]))
	*header = sock.Cmsghdr{Len: uint64(sock.CmsgLen(4)), Level: syscall.IPPROTO_IP, Type: syscall.IP_TTL}
	*(*int32)(sock.CmsgData(header)) = value
	return ttl
}

func TestUDPMessageControlCounts(t *testing.T) {
	receiver, sender := newUDPTestPair(t)
	setRecvTTL(t, receiver, 1)
	deadline := time.Now().Add(2 * time.Second)
	if err := receiver.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := sender.SetWriteDeadline(deadline); err != nil {
		t.Fatal(err)
	}

	// With no payload buffer, only MSG_TRUNC distinguishes an empty
	// datagram from a discarded payload. Control data can still fit.
	ttl := ttlControl(42)
	for _, tc := range []struct {
		payload   string
		space     int
		wantOOB   int
		wantFlags int
	}{
		{"", 64, len(ttl), 0},
		{"x", 64, len(ttl), sock.MSG_TRUNC},
		{"", 1, 0, sock.MSG_CTRUNC},
		{"x", 1, 0, sock.MSG_TRUNC | sock.MSG_CTRUNC},
	} {
		n, oobn, err := sender.WriteMsgUDP([]byte(tc.payload), ttl, nil)
		if err != nil || n != len(tc.payload) || oobn != len(ttl) {
			t.Fatalf("WriteMsgUDP(%q) = (%d, %d, %v), want (%d, %d, nil)", tc.payload, n, oobn, err, len(tc.payload), len(ttl))
		}
		oob := make([]byte, tc.space)
		n, oobn, flags, _, err := receiver.ReadMsgUDP(nil, oob)
		if err != nil || n != 0 || oobn != tc.wantOOB || flags&(sock.MSG_TRUNC|sock.MSG_CTRUNC) != tc.wantFlags {
			t.Fatalf("sent %q, control space %d: ReadMsgUDP = (%d, %d, %#x, %v), want (0, %d, %#x, nil)", tc.payload, tc.space, n, oobn, flags, err, tc.wantOOB, tc.wantFlags)
		}
		if oobn > 0 && !bytes.Equal(oob[:sock.CmsgLen(4)], ttl[:sock.CmsgLen(4)]) {
			t.Fatalf("unexpected TTL control message: %x", oob[:oobn])
		}
	}
}

func TestUDPBatchControlCounts(t *testing.T) {
	conn, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	setRecvTTL(t, conn, 1)

	ttl := ttlControl(42)
	target := conn.LocalAddr().(*sock.UDPAddr)
	send := []sock.UDPMessage{
		{Addr: target, Buffers: [][]byte{{'a'}}, OOB: ttl},
		{Addr: target, Buffers: [][]byte{{'b'}}, NN: -1},
	}
	sock.TransferUDPBatchForTest(t, conn.SendMessages, send)
	if send[0].NN != len(ttl) || send[1].NN != 0 {
		t.Fatalf("send control counts = (%d, %d), want (%d, 0)", send[0].NN, send[1].NN, len(ttl))
	}

	// Either datagram can arrive first. Give both slots room for the TTL.
	recv := []sock.UDPMessage{
		{Buffers: [][]byte{make([]byte, 1)}, OOB: make([]byte, 64)},
		{Buffers: [][]byte{make([]byte, 1)}, OOB: make([]byte, 64)},
	}
	sock.TransferUDPBatchForTest(t, conn.RecvMessages, recv)
	control := make(map[byte][]byte)
	for i, msg := range recv {
		if msg.N != 1 || msg.NN != len(ttl) || msg.Flags&(sock.MSG_TRUNC|sock.MSG_CTRUNC) != 0 {
			t.Fatalf("recv[%d]: N=%d, NN=%d, flags=%#x", i, msg.N, msg.NN, msg.Flags)
		}
		control[msg.Buffers[0][0]] = msg.OOB[:sock.CmsgLen(4)]
	}
	if !bytes.Equal(control['a'], ttl[:sock.CmsgLen(4)]) || control['b'] == nil {
		t.Fatalf("unexpected TTL control messages: %v", control)
	}

	// Both datagrams carry a TTL. Only the first slot should truncate it.
	sock.TransferUDPBatchForTest(t, conn.SendMessages, send)
	full := recv[0].OOB
	recv[0].OOB = full[:1]
	recv[1].NN, recv[1].Flags = -1, sock.MSG_CTRUNC
	sock.TransferUDPBatchForTest(t, conn.RecvMessages, recv)
	if recv[0].NN != 0 || recv[0].Flags&sock.MSG_CTRUNC == 0 {
		t.Fatalf("truncated control count = %d, flags = %#x", recv[0].NN, recv[0].Flags)
	}
	if recv[1].NN != len(ttl) || recv[1].Flags&sock.MSG_CTRUNC != 0 {
		t.Fatalf("intact control count = %d, flags = %#x", recv[1].NN, recv[1].Flags)
	}

	setRecvTTL(t, conn, 0)
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.WriteTo([]byte{'c'}, target); n != 1 || err != nil {
		t.Fatalf("WriteTo = (%d, %v)", n, err)
	}
	recv[0].OOB = full
	recv[0].NN, recv[1].NN = -1, -1
	if n, err := conn.RecvMessagesAdaptive(recv); n != 1 || err != nil {
		t.Fatalf("RecvMessagesAdaptive = (%d, %v)", n, err)
	}
	if recv[0].NN != 0 || recv[0].Flags&sock.MSG_CTRUNC != 0 || len(recv[0].OOB) != 64 || recv[1].NN != -1 {
		t.Fatalf("reused batch: control counts = (%d, %d), flags = %#x, buffer length = %d", recv[0].NN, recv[1].NN, recv[0].Flags, len(recv[0].OOB))
	}
}

func TestUnixDatagramErrorCounts(t *testing.T) {
	conn, err := sock.ListenUnixgram("unixgram", &sock.UnixAddr{Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if n, _, err := conn.ReadFrom(make([]byte, 1)); n != 0 || err != iox.ErrWouldBlock {
		t.Errorf("ReadFrom on empty socket = (%d, %v)", n, err)
	}
	if err := sock.SetSendBuffer(conn.FD(), 4096); err != nil {
		t.Fatal(err)
	}
	if n, err := conn.WriteTo(make([]byte, 1<<16), conn.LocalAddr()); n != 0 || err != sock.ErrMessageTooLarge {
		t.Errorf("WriteTo oversized datagram = (%d, %v)", n, err)
	}
}
