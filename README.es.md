# sock

[![Go Reference](https://pkg.go.dev/badge/code.hybscloud.com/sock.svg)](https://pkg.go.dev/code.hybscloud.com/sock)
[![Benchmarks](https://github.com/hayabusa-cloud/sock/actions/workflows/benchmarks.yml/badge.svg)](https://github.com/hayabusa-cloud/sock/actions/workflows/benchmarks.yml)
[![Codecov](https://codecov.io/gh/hayabusa-cloud/sock/graph/badge.svg)](https://codecov.io/gh/hayabusa-cloud/sock)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

E/S no bloqueante en sockets y acceso directo a descriptores de archivo con Go en Unix.

[English](./README.md) | [简体中文](./README.zh-CN.md) | **Español** | [日本語](./README.ja.md) | [Français](./README.fr.md)

## Resumen

El paquete `sock` es una biblioteca de Go que ofrece sockets TCP, UDP y de dominio Unix en modo no bloqueante. Permite elegir quién espera a que el socket esté listo. Un bucle de eventos puede intentar una lectura, atender otras conexiones y volver cuando lleguen los datos. Una goroutine dedicada a una sola conexión puede fijar un plazo y dejar que `sock` reintente la lectura.

El recuento indica cuántos bytes se transfirieron. El error y el tipo de socket determinan cómo continuar. Al leer un socket UDP con un búfer de longitud positiva, `(0, iox.ErrWouldBlock)` indica que la cola está vacía. Espera a que el socket esté listo para la lectura y vuelve a intentarlo. Si recibes `(0, nil)`, entrega el datagrama vacío a la aplicación.

## Instalación

Se requiere Go 1.27 o posterior. Los ejemplos se ejecutan en la máquina local y usan la biblioteca estándar, `code.hybscloud.com/sock` y `code.hybscloud.com/iox`.

```bash
go get code.hybscloud.com/sock
```

## Datagramas UDP

`ListenUDP4` vincula un socket a una dirección. Con el puerto cero, el kernel elige un puerto disponible. La primera llamada a `Read` regresa de inmediato. A continuación, el emisor se conecta a ese puerto y envía un datagrama vacío con `Write(nil)`. El plazo de lectura permite al receptor esperar a que llegue.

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

El [ejemplo](example_linux_test.go) imprime `0 true` y después `0 <nil>`. `DialUDP4` establece el extremo remoto para `Read` y `Write`. Para atender a varios clientes, pasa a `WriteTo` la dirección del emisor que devuelve `ReadFrom`. [Ejemplos de eco UDP](examples/udp_test.go)

De forma predeterminada, `Read` extrae un datagrama de la cola y descarta los bytes que no quepan en el búfer. Reserva espacio para el datagrama más grande que esperes recibir. `Read(nil)` puede descartar un datagrama entero. En macOS, también puede devolver `(0, nil)` cuando la cola está vacía.

Con un búfer de cuatro bytes, `Read` copia `"ping"` y devuelve `(4, nil)` tanto para `"ping"` como para `"ping!"`. En Linux, `ReadMsgUDP` permite distinguirlos. Solo activa la marca `sock.MSG_TRUNC` para `"ping!"`.

## Flujos TCP

TCP conserva el orden de los bytes. Los datos de una sola escritura pueden llegar en varias lecturas, por lo que ambos extremos deben acordar cómo reconocer una solicitud completa. Aquí los dos saben que `"ping"` ocupa cuatro bytes. `iox.CopyNPolicy` acumula el recuento entre llamadas y el servidor imprime `4 ping <nil>`.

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

El primer tiempo de espera limita el establecimiento de la conexión TCP. El ejemplo fija después el mismo instante límite para la aceptación, la escritura y la lectura. `Accept` usa el plazo vigente al inicio de la llamada. Cada conexión aceptada tiene sus propios plazos.

Si el fin del flujo (EOF) marca el final de la solicitud, llama a `Shutdown(sock.SHUT_WR)` al terminar de enviar. El otro extremo puede leer hasta EOF con `iox.CopyPolicy` y aún enviar una respuesta.

Usa un búfer de longitud positiva para detectar EOF. Cuando el otro extremo ha terminado de enviar y ya has leído todos los datos, `TCPConn.Read` devuelve `(0, io.EOF)`. Tanto el `NetSocket` subyacente como `FD()` devuelven `(0, nil)`. Con un búfer de longitud cero, `TCPConn.Read` siempre devuelve `(0, nil)` y deja intactos los bytes en cola. [Ejemplos de TCP](examples/tcp_test.go)

### Conexiones pendientes

| Llamada TCP o SCTP | Resultado mientras se establece la conexión |
|---|---|
| `NetSocket.Connect` | Devuelve `sock.ErrInProgress`. El intento sigue en curso en ese socket. |
| `DialTCP`, `DialSCTP` y sus variantes IPv4 e IPv6 | Devuelven una conexión y `nil`. El establecimiento aún puede fallar. |
| `TCPDialer` o `SCTPDialer` con `Timeout` igual a cero | Devuelve `(nil, sock.ErrInProgress)` y cierra el socket. |
| `Timeout` positivo | La llamada espera hasta que se establezca la conexión, se produzca un error o venza el plazo. |

## Disponibilidad y reintentos

Sin un plazo, `Read`, `Write` y `Accept` devuelven `iox.ErrWouldBlock` si el socket aún no está listo. Ten en cuenta el progreso antes de decidir si conviene esperar. Si al escribir `"ping"` el flujo acepta `"pi"`, solo queda por enviar `"ng"`. Continúa de inmediato si el error es `nil`. Si recibes `iox.ErrWouldBlock`, espera a que el socket admita la escritura.

- **Bucle de eventos.** Reintenta la lectura o la aceptación cuando el socket esté listo para leer y la escritura cuando esté listo para escribir. Si usas sondeo, llama a `iox.Backoff.Wait` cuando no puedas avanzar y a `Reset` al reanudar la actividad. El [bucle de aceptación](examples/event_loop_test.go) asigna cada conexión a un manejador y espera a que terminen todos al cerrarse.
- **Plazos.** `SetReadDeadline` y `SetWriteDeadline` habilitan los reintentos en una dirección. `SetDeadline` fija el plazo en ambas direcciones de una conexión. Cada vez que una operación se bloquearía, la conexión comprueba el plazo vigente. Si ha vencido, la llamada devuelve `sock.ErrTimedOut`. Si lo eliminas con `time.Time{}`, el siguiente intento que se bloquearía devuelve `iox.ErrWouldBlock`.

En el modelo Strike–Spin–Adapt, `sock` empieza con una llamada al sistema no bloqueante a través de `zcall` (Strike). Como la disponibilidad depende del kernel o del otro extremo, los reintentos con plazo dejan pausas progresivas entre llamadas (Adapt). El nivel Spin se reserva para la contención local.

## Lotes UDP en Linux

`SendMessages` y `RecvMessages` usan `sendmmsg` y `recvmmsg`. Ambas llamadas devuelven el número de mensajes y mantienen el modo no bloqueante incluso si se fija un plazo. Las variantes `Adaptive` consultan el plazo para decidir si deben reintentar una operación que se bloquearía. Una llamada puede procesar solo parte del lote sin devolver un error.

El socket se envía dos datagramas a sí mismo. Los búferes `"pi"` y `"ng"` forman un solo mensaje. El segundo está vacío. Si el primer envío devuelve `(1, nil)`, en `pending[k:]` solo queda el datagrama vacío por enviar.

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

El ejemplo imprime `4 0` y `0 0` en cualquier orden. `N` cuenta los bytes de carga útil repartidos entre los búferes de `Buffers` y `NN` los bytes de control de `OOB[:NN]`.

Comprueba en `Flags` si se truncaron la carga útil (`MSG_TRUNC`) o los datos de control (`MSG_CTRUNC`). Si `N == 0`, la carga útil solo está vacía si `MSG_TRUNC` está desactivada. Para un solo mensaje con datos de control, usa `ReadMsgUDP` o `WriteMsgUDP`.

`UDP_SEGMENT` puede dividir un mensaje saliente en varios datagramas. `UDP_GRO` puede agrupar varios datagramas en un solo mensaje al recibirlos. Reserva espacio para toda la carga útil y usa el tamaño de segmento indicado en el mensaje de control `UDP_GRO` para separar los datagramas.

## Sockets de dominio Unix

`UnixConnPair` conecta dos extremos locales sin necesidad de una ruta. Elige `"unix"` para un flujo, `"unixgram"` para datagramas o `"unixpacket"` para paquetes secuenciados. Este par intercambia un datagrama e imprime `ping <nil>`.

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

Para sockets con nombre, usa `ListenUnix` o `ListenUnixgram` con `sock.UnixAddr`. Al llamar a `WriteTo`, asegúrate de que `UnixAddr.Net` coincida con el tipo de socket. Linux interpreta `@name` como una dirección abstracta. En Darwin y FreeBSD es una ruta.

## Direcciones y descriptores de archivo

`NetSocket` ofrece las operaciones comunes. `TCPConn`, `UDPConn` y `UnixConn` añaden el comportamiento de cada protocolo y la gestión de plazos. `TCPAddr`, `UDPAddr` y `UnixAddr` son alias de los tipos correspondientes del paquete `net` de Go. El método `Accept` de cada socket de escucha devuelve un tipo concreto de conexión, por lo que estos sockets no implementan `net.Listener`.

`SockaddrInet4`, `SockaddrInet6` y `SockaddrUnix` almacenan la dirección en el formato del kernel. `Raw()` devuelve un puntero y una longitud sin asignar memoria ni copiar la dirección. Usa `TCPAddrToSockaddr` y `SockaddrToTCPAddr` para pasar de una representación a otra. Si indicas una dirección local al establecer una conexión TCP o UDP, `LocalAddr()` conserva el valor solicitado. Para consultar la dirección que asignó el kernel, llama a `sock.GetSockname(conn.FD())`.

`FD()` devuelve un `*iofd.FD` prestado. Mantén el socket abierto hasta que terminen todas las operaciones que lo usan, incluidas las llamadas a través de `SyscallConn()`. Con `FD().Dup()` obtienes un descriptor que puedes cerrar por separado. Envía la [solicitud de aceptación ordinaria de io_uring](examples/AGENTS.md#uring-handoff) al socket de escucha. Para la E/S del flujo, usa el nuevo descriptor que devuelve la operación al completarse con éxito y ciérralo al terminar la E/S.

## Opciones de socket y diagnóstico

| Tarea | API |
|---|---|
| TCP y mantenimiento de la conexión | `conn.SetNoDelay(true)`, `conn.SetKeepAlive(true)`, `conn.SetKeepAlivePeriod(30 * time.Second)` |
| Búferes y comportamiento al cerrar | `SetSendBuffer`, `SetRecvBuffer`, `SetLinger` |
| TCP y sondeo en Linux | `SetTCPUserTimeout` (ms), `SetTCPNotsentLowat` (bytes), `SetBusyPoll` (µs), `GetTCPInfo` |
| Procesamiento de UDP en Linux | `SetUDPSegment` para segmentar al enviar y `SetUDPGRO` para agrupar al recibir |
| Interfaces de red en Linux | `Links`, `LinkByName`, `LinkByIndex` |

Pasa el `FD()` del socket a las funciones de configuración y comprueba cada error. Activar `SO_ZEROCOPY` por sí solo no cambia las escrituras ordinarias. El envío también debe solicitar `MSG_ZEROCOPY`.

Para consultar el estado de TCP de forma periódica, reutiliza una estructura `TCPInfo` con `GetTCPInfoInto`. Para interpretar `ECNBits`, usa `SplitAccECN` con el formato de Linux 6.18 y 6.19 o `PackedECN` con el formato introducido en Linux 7.0.

## Plataformas compatibles

| Plataforma | Compatibilidad |
|---|---|
| `linux/amd64`, `linux/arm64`, `linux/riscv64`, `linux/loong64` | Completa en Linux 6.18 o posterior |
| `darwin/arm64` | Parcial |
| `freebsd/amd64` | Solo compilación cruzada |

En Linux con soporte para SCTP, usa `ListenSCTP4` y `SCTPDialer.Dial4` con `sock.SCTPAddr`. La API de sockets IP sin procesar de Linux requiere `-tags rawsock` y `CAP_NET_RAW`. Para ICMP sobre IPv4, `NewICMPSocket4` ofrece `SendTo` y `RecvFrom` con direcciones `sock.IPAddr`.

## Pruebas de rendimiento

En Linux, `make bench` ejecuta cada prueba diez veces con `-cpu=1 -benchtime=200ms` y registra el tiempo y las asignaciones de memoria. Para ejecutar una sola prueba, usa su nombre en `make bench BENCH=UDPDelivery`.

| Prueba | Qué mide una operación |
|---|---|
| `UnixSocketPair_ReadWrite` | Escribe cinco bytes en un par de sockets Unix ya conectado y léelos desde el otro extremo. |
| `UDPDelivery` | Envía un datagrama de 64 o 1200 bytes por la interfaz de loopback IPv4 con `sock` o con `net` de Go. Cada recepción verificada cuenta para `datagrams/s` y para los `MB/s` de carga útil. |
| `UDPBatch` | Compara `SendMessages` y `RecvMessages` con llamadas individuales a `WriteMsgUDP` y `ReadMsgUDP`. Cada ráfaga contiene 1, 8 o 32 datagramas de 64 bytes, u 8 de 1200 bytes. `ns/datagram` mide el tiempo por entrega, `datagrams/send-call` y `datagrams/recv-call` cuentan las entregas por llamada y `allocs/op` cubre la ráfaga completa. |
| `StreamDelivery` | Compara `sock` y `net` en conexiones TCP sobre IPv4 y en flujos Unix ya establecidos. Para 64 bytes, `ns/op` incluye la verificación del contenido y la confirmación del receptor. Para 1 MiB, compara los `MB/s` de carga útil con escrituras de 4 KiB y 64 KiB. Cada lectura abarca hasta 64 KiB y cada byte se cuenta una vez. |
| `WouldBlock` | Lee de un flujo Unix vacío o escribe en una cola de datagramas Unix llena. `ns/op` mide una llamada que devuelve `iox.ErrWouldBlock`, mediante `sock.UnixConn` o su descriptor prestado `iofd.FD`. |
| `TCPLifecycle` | Compara `sock` y `net` en loopback IPv4. `listen` abre un socket, lo vincula, lo pone en escucha y lo cierra. `connect` reutiliza un socket de escucha y cuenta `connections/s` tras conectar, aceptar, verificar las direcciones de ambos extremos y cerrarlos. |

Para comparar revisiones, guarda la salida de cada una en la misma máquina con las mismas versiones del kernel y de Go. Luego ejecuta `benchstat before.txt after.txt`. El flujo de trabajo Benchmarks publica las muestras en el resumen de la ejecución y en un archivo descargable.

## Licencia

MIT, ver [LICENSE](./LICENSE).

©2025 [Hayabusa Cloud Co., Ltd.](https://code.hybscloud.com)
