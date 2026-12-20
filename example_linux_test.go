// ©Hayabusa Cloud Co., Ltd. 2026. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock_test

import (
	"fmt"
	"time"

	"code.hybscloud.com/iox"
	"code.hybscloud.com/sock"
)

// A zero byte count has two meanings here. The error distinguishes them.
func ExampleUDPConn_Read() {
	receiver, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
	if err != nil {
		panic(err)
	}
	defer receiver.Close()

	var buf [1]byte
	n, err := receiver.Read(buf[:])
	fmt.Println(n, iox.IsWouldBlock(err))

	sender, err := sock.DialUDP4(nil, receiver.LocalAddr().(*sock.UDPAddr))
	if err != nil {
		panic(err)
	}
	defer sender.Close()

	if _, err := sender.Write(nil); err != nil {
		panic(err)
	}
	receiver.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err = receiver.Read(buf[:])
	fmt.Println(n, err)

	// Output:
	// 0 true
	// 0 <nil>
}
