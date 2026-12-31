# sock

[![Go Reference](https://pkg.go.dev/badge/code.hybscloud.com/sock.svg)](https://pkg.go.dev/code.hybscloud.com/sock)
[![Benchmarks](https://github.com/hayabusa-cloud/sock/actions/workflows/benchmarks.yml/badge.svg)](https://github.com/hayabusa-cloud/sock/actions/workflows/benchmarks.yml)
[![Codecov](https://codecov.io/gh/hayabusa-cloud/sock/graph/badge.svg)](https://codecov.io/gh/hayabusa-cloud/sock)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

在 Unix 系统上用 Go 进行非阻塞套接字 I/O，直接访问文件描述符。

[English](./README.md) | **简体中文** | [Español](./README.es.md) | [日本語](./README.ja.md) | [Français](./README.fr.md)

## 概述

`sock` 是一个 Go 语言库，提供非阻塞的 TCP、UDP 和 Unix 域套接字。套接字尚未就绪时，由谁来等待取决于应用的设计。事件循环可以先尝试读取，再去处理其他连接，等数据到达后回来重试。专门处理一个连接的 goroutine 则可以设置截止时间，让 `sock` 在调用内部重试。

字节数表示传输了多少数据，错误值和套接字类型决定下一步操作。用非空缓冲区读取 UDP 套接字时，`(0, iox.ErrWouldBlock)` 表示接收队列为空，等套接字可读后再试。`(0, nil)` 表示收到了一个空数据报，应将它交给应用处理。

## 安装

需要 Go 1.27 或更高版本。以下示例在本机运行，使用标准库、`code.hybscloud.com/sock` 和 `code.hybscloud.com/iox`。

```bash
go get code.hybscloud.com/sock
```

## UDP 数据报

`ListenUDP4` 绑定套接字。端口设为零时，内核会选择一个可用端口。下面第一次调用 `Read` 时会立即返回。随后，发送端连接到该端口，用 `Write(nil)` 发送一个空数据报。接收端设置读取截止时间后，就可以等待数据报到达。

```go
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
```

[示例](example_linux_test.go)依次输出 `0 true` 和 `0 <nil>`。`DialUDP4` 为 `Read` 和 `Write` 设置对端。要服务多个对端，可以将 `ReadFrom` 返回的发送方地址传给 `WriteTo`。[UDP 回显示例](examples/udp_test.go)

默认情况下，`Read` 从队列中取出一个数据报，丢弃缓冲区容纳不下的字节。请确保缓冲区能容纳预期收到的最大数据报。`Read(nil)` 可能会丢弃整个数据报。在 macOS 上，即使队列为空，它也可能返回 `(0, nil)`。

如果缓冲区只有 4 字节，无论数据报是 `"ping"` 还是 `"ping!"`，`Read` 都会复制 `"ping"` 并返回 `(4, nil)`。在 Linux 上，可以用 `ReadMsgUDP` 区分这两种情况。只有收到 `"ping!"` 时，它才会设置 `sock.MSG_TRUNC` 标志。

## TCP 字节流

TCP 保证字节顺序。一次写入的数据可能需要多次读取才能收全，因此双方需要约定如何判断请求已经结束。这里双方都知道 `"ping"` 占四个字节。`iox.CopyNPolicy` 在多次调用之间累计字节数，服务端输出 `4 ping <nil>`。

```go
ln, err := sock.ListenTCP4(&sock.TCPAddr{IP: sock.IPv4LoopBack})
if err != nil {
	panic(err)
}
defer ln.Close()

dialer := sock.TCPDialer{Timeout: 2 * time.Second}
client, err := dialer.Dial4(nil, ln.Addr().(*sock.TCPAddr))
if err != nil {
	panic(err)
}
defer client.Close()

deadline := time.Now().Add(2 * time.Second)
ln.SetDeadline(deadline)
server, err := ln.Accept()
if err != nil {
	panic(err)
}
defer server.Close()

client.SetWriteDeadline(deadline)
server.SetReadDeadline(deadline)
const msg = "ping"
const size = int64(len(msg))
if _, err := iox.CopyNPolicy(client, strings.NewReader(msg), size, iox.YieldPolicy{}); err != nil {
	panic(err)
}

var received strings.Builder
n, err := iox.CopyNPolicy(&received, server, size, iox.YieldPolicy{})
fmt.Println(n, received.String(), err)
```

拨号超时用于握手。随后，示例为接受连接、写入和读取设置同一个绝对截止时间。`Accept` 使用调用开始时的截止时间。每个新接受的连接都有独立的截止时间设置。

如果用 EOF 标记请求结束，发送完毕后调用 `Shutdown(sock.SHUT_WR)`。对端可以用 `iox.CopyPolicy` 读到 EOF，之后仍可发回响应。

请用非空缓冲区检测 EOF。对端结束发送且所有数据都已读完后，`TCPConn.Read` 返回 `(0, io.EOF)`，底层的 `NetSocket` 和 `FD()` 则返回 `(0, nil)`。如果缓冲区长度为零，`TCPConn.Read` 始终返回 `(0, nil)`，队列中的数据会保留到下次读取。[TCP 示例](examples/tcp_test.go)

### 连接尚在建立时

| TCP 或 SCTP 调用 | 握手尚未完成时的行为 |
|---|---|
| `NetSocket.Connect` | 返回 `sock.ErrInProgress`，套接字上的连接尝试仍在进行。 |
| `DialTCP`、`DialSCTP` 及其 IPv4 和 IPv6 版本 | 返回连接和 `nil`，此后握手仍有可能失败。 |
| `Timeout` 为零的 `TCPDialer` 或 `SCTPDialer` | 拨号器关闭套接字并返回 `(nil, sock.ErrInProgress)`。 |
| `Timeout` 为正的拨号器 | 等待握手成功、失败或超时。 |

## 就绪与重试

未设置截止时间时，如果套接字尚未就绪，`Read`、`Write` 和 `Accept` 会返回 `iox.ErrWouldBlock`。先处理已完成的部分，再决定是否等待。假如写入 `"ping"` 时，字节流只接受了 `"pi"`，下次只需发送 `"ng"`。错误值为 `nil` 时可立即继续，收到 `iox.ErrWouldBlock` 时则要等套接字可写。

- **事件循环。** 套接字可读时重试读取或接受连接，可写时重试写入。采用轮询时，遇到阻塞就调用 `iox.Backoff.Wait`，有进展后调用 `Reset`。[接受连接的循环](examples/event_loop_test.go)将每个连接交给一个处理程序，并在关闭时等待所有处理程序结束。
- **截止时间。** `SetReadDeadline` 和 `SetWriteDeadline` 分别为读写启用重试。连接的 `SetDeadline` 同时设置两个方向。每次操作将要阻塞时，连接都会检查当前的截止时间。若已到期，调用返回 `sock.ErrTimedOut`。传入 `time.Time{}` 清除截止时间后，下次操作将要阻塞时，调用会返回 `iox.ErrWouldBlock`。

在 Strike–Spin–Adapt 模型中，`sock` 先通过 `zcall` 发起一次非阻塞系统调用（Strike）。套接字是否就绪取决于内核或对端，因此设置截止时间后，重试之间会按退避策略休眠（Adapt）。Spin 层用于处理本地竞争。

## Linux 上的 UDP 批量收发

`SendMessages` 和 `RecvMessages` 分别使用 `sendmmsg` 和 `recvmmsg`。两者都返回消息条数，即使设置了截止时间也保持非阻塞。带 `Adaptive` 后缀的方法在操作会阻塞时根据截止时间决定是否重试。一次调用即使成功，也可能只处理了批次中的部分消息。

本例用一个套接字给自己发送两个数据报。`"pi"` 和 `"ng"` 两个缓冲区组成一条消息，第二条消息为空。如果第一次发送返回 `(1, nil)`，`pending[k:]` 中就只剩下待发送的空数据报。

```go
conn, err := sock.ListenUDP4(&sock.UDPAddr{IP: sock.IPv4LoopBack})
if err != nil {
	panic(err)
}
defer conn.Close()

dst := conn.LocalAddr().(*sock.UDPAddr)
pending := []sock.UDPMessage{
	{Addr: dst, Buffers: [][]byte{[]byte("pi"), []byte("ng")}},
	{Addr: dst},
}
conn.SetDeadline(time.Now().Add(2 * time.Second))
for len(pending) > 0 {
	k, err := conn.SendMessagesAdaptive(pending)
	pending = pending[k:]
	if err != nil {
		panic(err)
	}
}

in := []sock.UDPMessage{
	{Buffers: [][]byte{make([]byte, 8)}},
	{Buffers: [][]byte{make([]byte, 8)}},
}
for len(in) > 0 {
	k, err := conn.RecvMessagesAdaptive(in)
	for _, msg := range in[:k] {
		if msg.Flags&(sock.MSG_TRUNC|sock.MSG_CTRUNC) != 0 {
			panic("truncated UDP message")
		}
		fmt.Println(msg.N, msg.NN)
	}
	in = in[k:]
	if err != nil {
		panic(err)
	}
}
```

示例输出 `4 0` 和 `0 0` 两行，顺序不限。`N` 是 `Buffers` 中各缓冲区合计的有效载荷字节数，`NN` 是 `OOB[:NN]` 中的控制数据字节数。

检查 `Flags`，确认有效载荷（`MSG_TRUNC`）或控制数据（`MSG_CTRUNC`）是否被截断。`N == 0` 时，只有在 `MSG_TRUNC` 未置位的情况下，才能确认有效载荷为空。收发附带控制数据的单条消息时，使用 `ReadMsgUDP` 或 `WriteMsgUDP`。

发送时，`UDP_SEGMENT` 可以将一条消息拆分为多个数据报。接收时，`UDP_GRO` 可以将多个数据报合并为一条消息。请为合并后的全部有效载荷预留足够的空间，并根据 `UDP_GRO` 控制消息中的分段大小拆分出各个数据报。

## Unix 域套接字

`UnixConnPair` 无需路径名就能连接两个本地端点。`"unix"` 用于字节流，`"unixgram"` 用于数据报，`"unixpacket"` 用于有序分组。下面的套接字对传递一个数据报，输出 `ping <nil>`。

```go
pair, err := sock.UnixConnPair("unixgram")
if err != nil {
	panic(err)
}
defer pair[0].Close()
defer pair[1].Close()

if _, err := pair[0].Write([]byte("ping")); err != nil {
	panic(err)
}
var buf [8]byte
n, err := pair[1].Read(buf[:])
fmt.Println(string(buf[:n]), err)
```

使用具名套接字时，将 `sock.UnixAddr` 传给 `ListenUnix` 或 `ListenUnixgram`。调用 `WriteTo` 时，`UnixAddr.Net` 必须与套接字类型一致。Linux 将 `@name` 视为抽象地址，Darwin 和 FreeBSD 则将它视为路径名。

## 地址和文件描述符

`NetSocket` 提供通用的套接字操作。`TCPConn`、`UDPConn` 和 `UnixConn` 在此基础上增加了协议特有的行为和截止时间支持。`TCPAddr`、`UDPAddr` 和 `UnixAddr` 是 Go 标准库 `net` 中对应类型的别名。各监听器的 `Accept` 返回具体的连接类型，因此这些监听器不满足 `net.Listener` 接口。

`SockaddrInet4`、`SockaddrInet6` 和 `SockaddrUnix` 按内核格式存储地址。`Raw()` 直接返回指针和长度，无需分配内存或复制地址。可以用 `TCPAddrToSockaddr` 和 `SockaddrToTCPAddr` 在两种表示之间转换。发起 TCP 或 UDP 连接时，若指定本地地址，`LocalAddr()` 保留该请求值。要获得内核实际绑定的地址，可调用 `sock.GetSockname(conn.FD())`。

`FD()` 返回借用的 `*iofd.FD`。所有使用该描述符的操作结束后才能关闭套接字，这也包括通过 `SyscallConn()` 发起的调用。需要独立关闭描述符时，使用 `FD().Dup()`。将[普通的 io_uring accept 请求](examples/AGENTS.md#uring-handoff)提交到监听套接字上。使用成功完成时返回的新描述符进行流式 I/O，待相关操作全部结束后关闭它。

## 套接字选项和诊断

| 任务 | API |
|---|---|
| TCP 和保活探测 | `conn.SetNoDelay(true)`、`conn.SetKeepAlive(true)`、`conn.SetKeepAlivePeriod(30 * time.Second)` |
| 缓冲区和关闭行为 | `SetSendBuffer`、`SetRecvBuffer`、`SetLinger` |
| Linux TCP 和轮询 | `SetTCPUserTimeout`（毫秒）、`SetTCPNotsentLowat`（字节）、`SetBusyPoll`（微秒）、`GetTCPInfo` |
| Linux UDP 卸载 | `SetUDPSegment` 用于发送分段，`SetUDPGRO` 用于接收合并 |
| Linux 网络接口 | `Links`、`LinkByName`、`LinkByIndex` |

将套接字的 `FD()` 传给选项函数并逐一检查错误。单独启用 `SO_ZEROCOPY` 不会改变普通写入的行为。发送时还需指定 `MSG_ZEROCOPY`。

需要反复查询 TCP 连接状态时，可通过 `GetTCPInfoInto` 复用同一个 `TCPInfo`。解码 `ECNBits` 时，Linux 6.18 和 6.19 的格式使用 `SplitAccECN`，Linux 7.0 引入的格式使用 `PackedECN`。

## 平台支持

| 平台 | 支持范围 |
|---|---|
| `linux/amd64`、`linux/arm64`、`linux/riscv64`、`linux/loong64` | Linux 6.18 及以上版本完整支持 |
| `darwin/arm64` | 部分支持 |
| `freebsd/amd64` | 仅交叉编译 |

在支持 SCTP 的 Linux 系统上，可将 `sock.SCTPAddr` 与 `ListenSCTP4` 和 `SCTPDialer.Dial4` 配合使用。Linux 原始 IP 套接字 API 需要 `-tags rawsock` 和 `CAP_NET_RAW`。对于 IPv4 ICMP，`NewICMPSocket4` 创建的套接字可用 `SendTo` 和 `RecvFrom` 收发数据，地址类型为 `sock.IPAddr`。

## 基准测试

在 Linux 上，`make bench` 使用 `-cpu=1 -benchtime=200ms` 将每项基准测试运行十次，记录耗时和内存分配情况。要单独运行一项，可将 `make bench BENCH=UDPDelivery` 中的 `UDPDelivery` 换成表中的名称。

| 基准测试 | 一次操作测量什么 |
|---|---|
| `UnixSocketPair_ReadWrite` | 在已连接的 Unix 套接字对的一端写入 5 字节，从另一端读出。 |
| `UDPDelivery` | 用 `sock` 或 Go 的 `net` 通过 IPv4 回环接口发送一个 64 或 1,200 字节的数据报。接收方校验后才计入 `datagrams/s` 和有效载荷吞吐量 `MB/s`。 |
| `UDPBatch` | 比较批量调用 `SendMessages`、`RecvMessages` 与逐个调用 `WriteMsgUDP`、`ReadMsgUDP`。每轮发送 1、8 或 32 个 64 字节数据报，或 8 个 1,200 字节数据报。`ns/datagram` 是每个已交付数据报的平均耗时，`datagrams/send-call` 和 `datagrams/recv-call` 是每次调用平均交付的个数，`allocs/op` 是整轮的内存分配次数。 |
| `StreamDelivery` | 在已连接的 IPv4 TCP 和 Unix 域流套接字上比较 `sock` 与 `net`。传输 64 字节时，`ns/op` 计时到接收方校验数据并通知完成为止。传输 1 MiB 时，比较每次写入 4 KiB 和 64 KiB 时的有效载荷吞吐量 `MB/s`。每次最多读取 64 KiB，每个字节只计一次。 |
| `WouldBlock` | 从空的 Unix 流中读取，或向已满的 Unix 数据报队列写入。`ns/op` 衡量通过 `sock.UnixConn` 或从中借用的 `iofd.FD` 调用一次并返回 `iox.ErrWouldBlock` 所需的时间。 |
| `TCPLifecycle` | 在 IPv4 回环接口上比较 `sock` 与 `net`。`listen` 测量创建、绑定、监听并关闭套接字的耗时。`connect` 复用监听套接字，在连接、接受连接、核对两端地址并关闭两端后，才将该连接计入 `connections/s`。 |

比较不同版本时，在同一台机器上使用相同的内核和 Go 版本，分别保存输出，再运行 `benchstat before.txt after.txt`。Benchmarks 工作流在作业摘要中列出原始数据，并提供下载。

## 许可证

MIT，详见 [LICENSE](./LICENSE)。

©2025 [Hayabusa Cloud Co., Ltd.](https://code.hybscloud.com)
