# sock

[![Go Reference](https://pkg.go.dev/badge/code.hybscloud.com/sock.svg)](https://pkg.go.dev/code.hybscloud.com/sock)
[![Benchmarks](https://github.com/hayabusa-cloud/sock/actions/workflows/benchmarks.yml/badge.svg)](https://github.com/hayabusa-cloud/sock/actions/workflows/benchmarks.yml)
[![Codecov](https://codecov.io/gh/hayabusa-cloud/sock/graph/badge.svg)](https://codecov.io/gh/hayabusa-cloud/sock)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

Unix 上の Go プログラムで、ノンブロッキングのソケット I/O とファイル記述子への直接アクセスを提供します。

[English](./README.md) | [简体中文](./README.zh-CN.md) | [Español](./README.es.md) | **日本語** | [Français](./README.fr.md)

## 概要

`sock` は、TCP、UDP、Unix ドメインのソケットをノンブロッキングで扱うための Go パッケージです。ソケットの準備が整うまでどこで待つかを、アプリケーション側で選べます。イベントループなら、読み取りを一度試し、ほかの接続を処理してから、データが届いた時点で再試行できます。1 つの接続を専用の goroutine で扱う場合は、期限を設定して再試行を `sock` に任せることもできます。

転送量はバイト数で確認し、次の処理はエラー値とソケットの種類から判断します。空でないバッファで UDP ソケットを読み取るとき、`(0, iox.ErrWouldBlock)` は受信キューが空であることを示します。読み取りが可能になるのを待って再試行してください。`(0, nil)` なら、受信した空のデータグラムをアプリケーションに渡します。

## インストール

Go 1.27 以降が必要です。以下の例はローカルで実行でき、標準ライブラリと `code.hybscloud.com/sock`、`code.hybscloud.com/iox` を使います。

```bash
go get code.hybscloud.com/sock
```

## UDP データグラム

`ListenUDP4` はソケットをアドレスにバインドします。ポート番号に 0 を指定すると、カーネルが空きポートを選びます。以下の例では、最初の `Read` はすぐに戻ります。次に送信側がそのポートに接続し、`Write(nil)` で空のデータグラムを送ります。受信側は読み取り期限を設定して到着を待ちます。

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

[この例](example_linux_test.go)では `0 true`、`0 <nil>` の順に出力されます。`DialUDP4` は `Read` と `Write` の通信相手を設定します。複数の相手に応答する場合は、`ReadFrom` で取得した送信元アドレスを `WriteTo` に渡します。[UDP エコーの例](examples/udp_test.go)

デフォルトでは、`Read` はキューからデータグラムを 1 個取り出し、バッファに収まらない部分を破棄します。受信する可能性のある最大のデータグラムが収まるバッファを用意してください。`Read(nil)` はデータグラムを丸ごと破棄することがあります。macOS では、キューが空でも `(0, nil)` を返すことがあります。

4 バイトのバッファに `"ping"` と `"ping!"` のどちらを読み込んでも、`Read` は `"ping"` をコピーして `(4, nil)` を返します。Linux では `ReadMsgUDP` で両者を区別できます。`sock.MSG_TRUNC` フラグが立つのは `"ping!"` の場合だけです。

## TCP ストリーム

TCP はバイトの順序を保ちます。1 回の書き込みが複数回の読み取りに分かれることがあるため、どこで要求が終わるかを双方で決めておく必要があります。ここでは `"ping"` が 4 バイトだと双方が知っています。`iox.CopyNPolicy` が呼び出しをまたいでバイト数を数え、サーバーは `4 ping <nil>` と出力します。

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

接続時のタイムアウトはハンドシェイクに適用されます。その後、この例では接続の受け入れ、書き込み、読み取りの期限に同じ絶対時刻を指定しています。`Accept` は呼び出し開始時点の期限を使います。受け入れた各接続の期限は個別に設定します。

要求の終わりを EOF で示す場合は、送信後に `Shutdown(sock.SHUT_WR)` を呼び出します。相手は `iox.CopyPolicy` で EOF まで読み取った後も応答を送れます。

EOF を検出するには、長さが正のバッファを使います。相手が送信を終え、届いたデータをすべて読み取ると、`TCPConn.Read` は `(0, io.EOF)` を返します。基になる `NetSocket` と `FD()` は `(0, nil)` を返します。長さがゼロのバッファを渡すと、`TCPConn.Read` は常に `(0, nil)` を返し、受信キューのデータはそのまま残ります。[TCP の例](examples/tcp_test.go)

### 接続処理中の動作

| TCP または SCTP の呼び出し | ハンドシェイクが完了していない場合 |
|---|---|
| `NetSocket.Connect` | `sock.ErrInProgress` を返します。ソケットでは接続処理が続いています。 |
| `DialTCP`、`DialSCTP` とそれぞれの IPv4 版、IPv6 版 | 接続と `nil` を返します。その後にハンドシェイクが失敗することもあります。 |
| `Timeout` が 0 の `TCPDialer` または `SCTPDialer` | ソケットを閉じて `(nil, sock.ErrInProgress)` を返します。 |
| `Timeout` が正の場合 | 成功、失敗、タイムアウトのいずれかまで待ちます。 |

## 入出力待ちと再試行

期限が未設定でソケットの準備が整っていない場合、`Read`、`Write`、`Accept` は `iox.ErrWouldBlock` を返します。まず転送済みの分を処理し、その後で待つかどうかを決めます。たとえば `"ping"` のうち `"pi"` まで書き込めた場合、次に送るのは `"ng"` だけです。エラー値が `nil` ならすぐに続け、`iox.ErrWouldBlock` なら書き込み可能になるまで待ちます。

- **イベントループ。** 読み取り可能になったら読み取りや接続の受け入れを、書き込み可能になったら書き込みを再試行します。ポーリングする場合は、操作が進まないときに `iox.Backoff.Wait`、進んだときに `Reset` を呼びます。[接続を受け入れるループ](examples/event_loop_test.go)では、接続ごとにハンドラーを割り当て、終了時にすべてのハンドラーが処理を終えるまで待ちます。
- **期限。** `SetReadDeadline` と `SetWriteDeadline` はそれぞれ一方向の再試行を有効にします。接続の `SetDeadline` は両方向の期限を設定します。すぐに読み書きできない場合は、その都度、現在の期限を確認します。期限が切れていれば `sock.ErrTimedOut` を返します。`time.Time{}` で期限を解除すると、次の試行でも読み書きできなければ `iox.ErrWouldBlock` を返します。

Strike–Spin–Adapt モデルでは、`sock` はまず `zcall` 経由でノンブロッキングのシステムコールを実行します（Strike）。ソケットの準備が整うかどうかはカーネルや通信相手に依存するため、期限付きの再試行ではバックオフに従ってスリープします（Adapt）。Spin はローカルな競合に対して使う段階です。

## Linux での UDP の一括処理

`SendMessages` と `RecvMessages` はそれぞれ `sendmmsg` と `recvmmsg` を使います。どちらもメッセージ数を返し、期限を設定してもノンブロッキングで動作します。名前の末尾に `Adaptive` が付くメソッドは、操作がブロックする場合に期限を確認して再試行するかどうかを決めます。呼び出しが成功しても、バッチの一部しか処理されていないことがあります。

この例では、1 つのソケットから自身にデータグラムを 2 個送ります。`"pi"` と `"ng"` のバッファは 1 個のメッセージを構成し、2 個目のメッセージは空です。最初の送信で `(1, nil)` が返ると、次に送る `pending[k:]` には空のデータグラムだけが残ります。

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

出力は `4 0` と `0 0` の 2 行で、順序は問いません。`N` は `Buffers` 全体のペイロードのバイト数、`NN` は `OOB[:NN]` に格納された制御データのバイト数です。

`Flags` の `MSG_TRUNC` でペイロードの切り詰めを、`MSG_CTRUNC` で制御データの切り詰めを確認します。`N == 0` のとき、ペイロードが空と判断できるのは `MSG_TRUNC` が立っていない場合だけです。制御データ付きのメッセージを 1 個ずつ扱うには `ReadMsgUDP` または `WriteMsgUDP` を使います。

`UDP_SEGMENT` を使うと、送信時に 1 個のメッセージを複数のデータグラムに分割できます。`UDP_GRO` を有効にすると、受信時に複数のデータグラムが 1 個のメッセージにまとめられることがあります。ペイロード全体が収まるバッファを用意し、`UDP_GRO` 制御メッセージが示すセグメントサイズで元のデータグラムに分割してください。

## Unix ドメインソケット

`UnixConnPair` はパス名を使わずにローカルの 2 つの端点を接続します。ストリームには `"unix"`、データグラムには `"unixgram"`、順序付きパケットには `"unixpacket"` を選びます。この例ではデータグラムを 1 個送受信し、`ping <nil>` と出力します。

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

名前付きソケットには `sock.UnixAddr` とともに `ListenUnix` または `ListenUnixgram` を使います。`WriteTo` を呼ぶときは `UnixAddr.Net` をソケットの種類に合わせてください。Linux は `@name` を抽象アドレスとして扱い、Darwin と FreeBSD はパス名として扱います。

## アドレスとファイル記述子

`NetSocket` はソケットに共通の操作を提供します。`TCPConn`、`UDPConn`、`UnixConn` は各プロトコル固有の動作と期限の管理を加えます。`TCPAddr`、`UDPAddr`、`UnixAddr` は Go の `net` パッケージの対応する型のエイリアスです。各リスナーの `Accept` は接続を具象型で返すため、これらのリスナーは `net.Listener` を実装していません。

`SockaddrInet4`、`SockaddrInet6`、`SockaddrUnix` はカーネル形式でアドレスを保持します。`Raw()` はメモリの割り当てやアドレスのコピーをせずにポインタと長さを返します。表現の変換には `TCPAddrToSockaddr` と `SockaddrToTCPAddr` を使います。TCP や UDP で接続時にローカルアドレスを指定すると、`LocalAddr()` は指定した値を保持します。実際にバインドされたアドレスは `sock.GetSockname(conn.FD())` で取得できます。

`FD()` はソケットが所有する `*iofd.FD` を貸し出します。`SyscallConn()` 経由の呼び出しを含め、その記述子を使うすべての操作が終わるまでソケットを開いておきます。個別に閉じられる記述子が必要な場合は `FD().Dup()` を使います。[通常の io_uring accept](examples/AGENTS.md#uring-handoff) はリスナーに対して発行します。ストリーム I/O には成功時に返される新しい記述子を使い、関連する I/O が完了してから閉じます。

## ソケットオプションと診断

| 用途 | API |
|---|---|
| TCP とキープアライブ | `conn.SetNoDelay(true)`、`conn.SetKeepAlive(true)`、`conn.SetKeepAlivePeriod(30 * time.Second)` |
| バッファとクローズ時の動作 | `SetSendBuffer`、`SetRecvBuffer`、`SetLinger` |
| Linux の TCP とポーリング | `SetTCPUserTimeout`（ミリ秒）、`SetTCPNotsentLowat`（バイト）、`SetBusyPoll`（マイクロ秒）、`GetTCPInfo` |
| Linux の UDP オフロード | 送信時の分割には `SetUDPSegment`、受信時の集約には `SetUDPGRO` |
| Linux のネットワークインターフェース | `Links`、`LinkByName`、`LinkByIndex` |

オプション設定関数にはソケットの `FD()` を渡し、エラーをその都度確認します。`SO_ZEROCOPY` を有効にするだけでは通常の書き込みは変わりません。送信時に `MSG_ZEROCOPY` も指定する必要があります。

TCP の状態を繰り返し取得する場合は、`GetTCPInfoInto` で同じ `TCPInfo` を再利用できます。`ECNBits` のデコードには、Linux 6.18 と 6.19 の形式では `SplitAccECN` を、Linux 7.0 で導入された形式では `PackedECN` を使います。

## 対応プラットフォーム

| プラットフォーム | 対応状況 |
|---|---|
| `linux/amd64`、`linux/arm64`、`linux/riscv64`、`linux/loong64` | Linux 6.18 以降で完全対応 |
| `darwin/arm64` | 一部対応 |
| `freebsd/amd64` | クロスコンパイルのみ |

SCTP が有効な Linux では、`sock.SCTPAddr` とともに `ListenSCTP4` と `SCTPDialer.Dial4` を使います。Linux の IP raw ソケット API には `-tags rawsock` と `CAP_NET_RAW` が必要です。IPv4 の ICMP では、`NewICMPSocket4` で作成したソケットの `SendTo` と `RecvFrom` に `sock.IPAddr` を使います。

## ベンチマーク

Linux で `make bench` を実行すると、`-cpu=1 -benchtime=200ms` で各ケースの処理時間とメモリ割り当てを 10 回ずつ計測します。個別に実行するには、`make bench BENCH=UDPDelivery` の `BENCH` に表の名前を指定します。

| ベンチマーク | 1 回の操作で測るもの |
|---|---|
| `UnixSocketPair_ReadWrite` | 接続済みの Unix ソケットペアの一方に 5 バイトを書き込み、もう一方で読み取ります。 |
| `UDPDelivery` | `sock` または Go の `net` で、IPv4 ループバックに 64 バイトまたは 1,200 バイトのデータグラムを 1 個送ります。受信側で検証を終えたものを `datagrams/s` とペイロードの `MB/s` に数えます。 |
| `UDPBatch` | `SendMessages` と `RecvMessages` による一括処理を、`WriteMsgUDP` と `ReadMsgUDP` による個別処理と比較します。1 回に送るのは 64 バイトのデータグラム 1 個、8 個、32 個、または 1,200 バイトのもの 8 個です。`ns/datagram` は受信 1 個あたりの時間、`datagrams/send-call` と `datagrams/recv-call` は各呼び出しあたりの個数、`allocs/op` は一連の送受信のメモリ割り当て回数です。 |
| `StreamDelivery` | 接続済みの IPv4 TCP ストリームと Unix ドメインストリームで `sock` と `net` を比較します。64 バイトの `ns/op` は受信側が内容を検証して完了を通知するまでの時間です。1 MiB では 4 KiB ずつ書く場合と 64 KiB ずつ書く場合のペイロードの `MB/s` を比較します。1 回に最大 64 KiB を読み取り、各バイトを一度だけ数えます。 |
| `WouldBlock` | 空の Unix ストリームからの読み取り、または満杯の Unix データグラムキューへの書き込みを行います。`ns/op` は `sock.UnixConn` またはそこから借用した `iofd.FD` の呼び出しが `iox.ErrWouldBlock` を返すまでの時間です。 |
| `TCPLifecycle` | IPv4 ループバックで `sock` と `net` を比較します。`listen` はソケットの作成、バインド、待ち受け、クローズを測ります。`connect` はリスナーを再利用し、接続、受け入れ、両端のアドレスの照合、両端のクローズまで終えた接続を `connections/s` に数えます。 |

リビジョンを比較するには、同じマシンでカーネルと Go のバージョンをそろえてそれぞれの出力を保存し、`benchstat before.txt after.txt` を実行します。Benchmarks ワークフローは各回の測定結果をジョブのサマリーに掲載し、ダウンロード用のファイルにも保存します。

## ライセンス

MIT。[LICENSE](./LICENSE)を参照。

©2025 [Hayabusa Cloud Co., Ltd.](https://code.hybscloud.com)
