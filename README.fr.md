# sock

[![Go Reference](https://pkg.go.dev/badge/code.hybscloud.com/sock.svg)](https://pkg.go.dev/code.hybscloud.com/sock)
[![Benchmarks](https://github.com/hayabusa-cloud/sock/actions/workflows/benchmarks.yml/badge.svg)](https://github.com/hayabusa-cloud/sock/actions/workflows/benchmarks.yml)
[![Codecov](https://codecov.io/gh/hayabusa-cloud/sock/graph/badge.svg)](https://codecov.io/gh/hayabusa-cloud/sock)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

E/S non bloquantes sur sockets et accès direct aux descripteurs de fichiers en Go sous Unix.

[English](./README.md) | [简体中文](./README.zh-CN.md) | [Español](./README.es.md) | [日本語](./README.ja.md) | **Français**

## Vue d’ensemble

Le paquet `sock` est une bibliothèque Go qui fournit des sockets TCP, UDP et de domaine Unix en mode non bloquant. Il permet de choisir qui attend que le socket soit prêt. Une boucle d’événements peut tenter une lecture, traiter d’autres connexions et revenir à la première dès que les données arrivent. Une goroutine dédiée à une connexion peut fixer une échéance et laisser `sock` réessayer la lecture.

Le nombre d’octets indique la quantité de données transférées. L’erreur et le type de socket déterminent la suite du traitement. Lors d’une lecture sur un socket UDP avec un tampon de taille non nulle, `(0, iox.ErrWouldBlock)` indique que la file de réception est vide. Attendez que le socket soit prêt en lecture et réessayez. Si le résultat est `(0, nil)`, transmettez le datagramme vide à l’application.

## Installation

Utilisez Go 1.27 ou une version ultérieure. Les exemples s’exécutent en local avec la bibliothèque standard, `code.hybscloud.com/sock` et `code.hybscloud.com/iox`.

```bash
go get code.hybscloud.com/sock
```

## Datagrammes UDP

`ListenUDP4` lie un socket à une adresse. Le port zéro laisse le noyau choisir un port libre. Le premier appel à `Read` ci-dessous revient immédiatement. L’émetteur se connecte ensuite à ce port et envoie un datagramme vide avec `Write(nil)`. Une échéance de lecture permet au récepteur d’attendre son arrivée.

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

L’[exemple](example_linux_test.go) affiche `0 true` puis `0 <nil>`. `DialUDP4` définit le correspondant pour `Read` et `Write`. Pour répondre à plusieurs clients, passez à `WriteTo` l’adresse de l’émetteur renvoyée par `ReadFrom`. [Exemples d’écho UDP](examples/udp_test.go)

Par défaut, `Read` retire un datagramme de la file. Les octets qui dépassent la capacité du tampon sont perdus. Dimensionnez le tampon en fonction du plus grand datagramme attendu. `Read(nil)` peut écarter un datagramme entier. Sous macOS, cet appel peut aussi renvoyer `(0, nil)` lorsque la file est vide.

Avec un tampon de quatre octets, `Read` copie `"ping"` et renvoie `(4, nil)` aussi bien pour `"ping"` que pour `"ping!"`. Sous Linux, `ReadMsgUDP` permet de les distinguer. Cette méthode ne positionne le drapeau `sock.MSG_TRUNC` que pour `"ping!"`.

## Flux TCP

TCP préserve l’ordre des octets. Une seule écriture peut donner lieu à plusieurs lectures. Les deux extrémités doivent donc convenir d’un moyen de reconnaître une requête complète. Ici, chacune sait que `"ping"` occupe quatre octets. `iox.CopyNPolicy` cumule les octets transférés au fil des appels et le serveur affiche `4 ping <nil>`.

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

Le délai de connexion couvre la négociation initiale. L’exemple fixe ensuite la même échéance absolue pour l’acceptation, l’écriture et la lecture. `Accept` utilise l’échéance en vigueur au début de l’appel. Chaque connexion acceptée a ses propres échéances.

Si la fin du flux (EOF) marque la fin de la requête, appelez `Shutdown(sock.SHUT_WR)` après l’envoi. Le correspondant peut lire jusqu’à EOF avec `iox.CopyPolicy` puis envoyer sa réponse.

Utilisez un tampon de taille non nulle pour détecter EOF. Lorsque le correspondant a fini d’envoyer et que vous avez lu toutes les données, `TCPConn.Read` renvoie `(0, io.EOF)`. Le `NetSocket` sous-jacent et `FD()` renvoient `(0, nil)`. Avec un tampon de taille nulle, `TCPConn.Read` renvoie toujours `(0, nil)` et laisse les octets en attente dans la file. [Exemples TCP](examples/tcp_test.go)

### Connexions en cours d’établissement

| Appel TCP ou SCTP | Résultat tant que la négociation est en cours |
|---|---|
| `NetSocket.Connect` | Renvoie `sock.ErrInProgress`. La tentative se poursuit sur ce socket. |
| `DialTCP`, `DialSCTP` et leurs variantes IPv4 et IPv6 | Renvoient une connexion et `nil`. La négociation peut encore échouer. |
| `TCPDialer` ou `SCTPDialer` avec `Timeout` à zéro | Ferme le socket et renvoie `(nil, sock.ErrInProgress)`. |
| `Timeout` strictement positif | L’appel attend la réussite, l’échec ou l’expiration du délai. |

## Disponibilité et nouvelles tentatives

Sans échéance, `Read`, `Write` et `Accept` renvoient `iox.ErrWouldBlock` si le socket n’est pas prêt. Tenez compte du travail accompli avant de décider s’il faut attendre. Si le flux accepte `"pi"` lors de l’écriture de `"ping"`, il reste à envoyer `"ng"`. Continuez immédiatement si l’erreur vaut `nil`. Sur `iox.ErrWouldBlock`, attendez que le socket soit prêt pour l’écriture.

- **Boucle d’événements.** Réessayez la lecture ou l’acceptation lorsque le socket est prêt en lecture, et l’écriture lorsqu’il est prêt en écriture. Si vous procédez par interrogation, appelez `iox.Backoff.Wait` quand l’opération ne peut plus avancer et `Reset` dès qu’elle progresse. La [boucle d’acceptation](examples/event_loop_test.go) confie chaque connexion à un gestionnaire et attend que tous aient terminé avant de s’arrêter.
- **Échéance.** `SetReadDeadline` et `SetWriteDeadline` activent les nouvelles tentatives dans un seul sens. `SetDeadline` fixe les deux échéances d’une connexion. Chaque fois qu’une opération risque de bloquer, la connexion vérifie l’échéance en vigueur. Si elle est dépassée, l’appel renvoie `sock.ErrTimedOut`. Si vous la supprimez avec `time.Time{}`, la prochaine tentative qui devrait bloquer renvoie `iox.ErrWouldBlock`.

Dans le modèle Strike–Spin–Adapt, `sock` commence par un appel système non bloquant via `zcall` (Strike). La disponibilité dépend du noyau ou du correspondant. Avec une échéance, `sock` espace donc les tentatives par des pauses progressives (Adapt). Le niveau Spin concerne la contention locale.

## Lots UDP sous Linux

`SendMessages` et `RecvMessages` utilisent `sendmmsg` et `recvmmsg`. Chaque appel renvoie un nombre de messages et reste non bloquant même si une échéance est fixée. Les variantes `Adaptive` consultent l’échéance pour décider si elles doivent réessayer lorsqu’une opération risque de bloquer. Un appel peut ne traiter qu’une partie du lot sans renvoyer d’erreur.

Le socket s’envoie deux datagrammes. Les tampons `"pi"` et `"ng"` forment un seul message. Le second message est vide. Si le premier envoi renvoie `(1, nil)`, il ne reste dans `pending[k:]` que le datagramme vide à envoyer.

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

L’exemple affiche `4 0` et `0 0` dans un ordre quelconque. `N` compte les octets de charge utile répartis dans `Buffers` et `NN` les octets de contrôle dans `OOB[:NN]`.

Vérifiez dans `Flags` si la charge utile (`MSG_TRUNC`) ou les données de contrôle (`MSG_CTRUNC`) ont été tronquées. Si `N == 0`, la charge utile n’est vide que si le drapeau `MSG_TRUNC` est désactivé. Pour un seul message accompagné de données de contrôle, utilisez `ReadMsgUDP` ou `WriteMsgUDP`.

`UDP_SEGMENT` peut découper un message en plusieurs datagrammes à l’envoi. `UDP_GRO` peut regrouper plusieurs datagrammes en un seul message à la réception. Prévoyez assez de place pour toute la charge utile et utilisez la taille de segment indiquée dans le message de contrôle `UDP_GRO` pour séparer les datagrammes.

## Sockets de domaine Unix

`UnixConnPair` relie deux extrémités locales sans chemin dans le système de fichiers. Choisissez `"unix"` pour un flux, `"unixgram"` pour des datagrammes ou `"unixpacket"` pour des paquets séquencés. Cette paire échange un datagramme et l’exemple affiche `ping <nil>`.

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

Pour les sockets nommés, utilisez `ListenUnix` ou `ListenUnixgram` avec `sock.UnixAddr`. Lors d’un appel à `WriteTo`, `UnixAddr.Net` doit correspondre au type de socket. Linux interprète `@name` comme une adresse abstraite. Sous Darwin et FreeBSD, il s’agit d’un chemin.

## Adresses et descripteurs de fichiers

`NetSocket` fournit les opérations communes aux sockets. `TCPConn`, `UDPConn` et `UnixConn` ajoutent les comportements propres aux protocoles et la gestion des échéances. `TCPAddr`, `UDPAddr` et `UnixAddr` sont des alias des types correspondants du paquet `net` de Go. La méthode `Accept` de chaque socket d’écoute renvoie un type concret de connexion. Ces sockets d’écoute n’implémentent donc pas `net.Listener`.

`SockaddrInet4`, `SockaddrInet6` et `SockaddrUnix` conservent l’adresse au format du noyau. `Raw()` renvoie un pointeur et une longueur sans allocation ni copie de l’adresse. Utilisez `TCPAddrToSockaddr` et `SockaddrToTCPAddr` pour passer d’une représentation à l’autre. Si vous indiquez une adresse locale à l’ouverture d’une connexion TCP ou UDP, `LocalAddr()` conserve la valeur demandée. Appelez `sock.GetSockname(conn.FD())` pour connaître l’adresse effectivement attribuée.

`FD()` renvoie un `*iofd.FD` emprunté. Gardez le socket ouvert tant que des opérations utilisent ce descripteur, y compris les appels via `SyscallConn()`. Utilisez `FD().Dup()` pour obtenir un descripteur que vous pouvez fermer séparément. Soumettez la [demande d’acceptation ordinaire avec io_uring](examples/AGENTS.md#uring-handoff) sur le socket d’écoute. Utilisez le nouveau descripteur obtenu en cas de réussite pour les E/S du flux et fermez-le une fois ces opérations terminées.

## Options des sockets et diagnostic

| Tâche | API |
|---|---|
| TCP et maintien de la connexion | `conn.SetNoDelay(true)`, `conn.SetKeepAlive(true)`, `conn.SetKeepAlivePeriod(30 * time.Second)` |
| Tampons et comportement à la fermeture | `SetSendBuffer`, `SetRecvBuffer`, `SetLinger` |
| TCP et interrogation sous Linux | `SetTCPUserTimeout` (ms), `SetTCPNotsentLowat` (octets), `SetBusyPoll` (µs), `GetTCPInfo` |
| Délestage UDP sous Linux | `SetUDPSegment` pour la segmentation à l’envoi et `SetUDPGRO` pour le regroupement à la réception |
| Interfaces réseau sous Linux | `Links`, `LinkByName`, `LinkByIndex` |

Passez le `FD()` du socket aux fonctions de configuration et vérifiez chaque erreur. L’activation de `SO_ZEROCOPY` seule ne modifie pas les écritures ordinaires. L’envoi doit aussi spécifier `MSG_ZEROCOPY`.

Pour suivre l’état d’une connexion TCP, réutilisez une structure `TCPInfo` avec `GetTCPInfoInto`. Pour décoder `ECNBits`, utilisez `SplitAccECN` pour le format de Linux 6.18 et 6.19 ou `PackedECN` pour le format introduit dans Linux 7.0.

## Plateformes prises en charge

| Plateforme | Prise en charge |
|---|---|
| `linux/amd64`, `linux/arm64`, `linux/riscv64`, `linux/loong64` | Complète sous Linux 6.18 ou version ultérieure |
| `darwin/arm64` | Partielle |
| `freebsd/amd64` | Compilation croisée uniquement |

Sous Linux avec prise en charge de SCTP, utilisez `ListenSCTP4` et `SCTPDialer.Dial4` avec `sock.SCTPAddr`. L’API Linux des sockets IP bruts requiert `-tags rawsock` et `CAP_NET_RAW`. Pour ICMP sur IPv4, `NewICMPSocket4` fournit les méthodes `SendTo` et `RecvFrom` avec des adresses `sock.IPAddr`.

## Mesures de performance

Sous Linux, `make bench` exécute chaque test dix fois avec `-cpu=1 -benchtime=200ms` et relève le temps d’exécution et les allocations mémoire. Pour lancer un seul test, utilisez son nom dans `make bench BENCH=UDPDelivery`.

| Test | Ce que mesure une opération |
|---|---|
| `UnixSocketPair_ReadWrite` | Écrire cinq octets sur une paire de sockets Unix déjà connectée et les lire à l’autre extrémité. |
| `UDPDelivery` | Envoyer un datagramme de 64 ou 1 200 octets sur la boucle locale IPv4 avec `sock` ou le paquet `net` de Go. Chaque réception vérifiée compte dans les `datagrams/s` et le débit utile en `MB/s`. |
| `UDPBatch` | Comparer `SendMessages` et `RecvMessages` aux appels individuels à `WriteMsgUDP` et `ReadMsgUDP`. Une rafale comprend 1, 8 ou 32 datagrammes de 64 octets, ou 8 de 1 200 octets. `ns/datagram` donne le temps par datagramme livré, `datagrams/send-call` et `datagrams/recv-call` les livraisons par appel, et `allocs/op` les allocations pour toute la rafale. |
| `StreamDelivery` | Comparer `sock` et `net` sur des flux TCP/IPv4 et Unix déjà établis. Pour 64 octets, `ns/op` inclut la vérification du contenu et la confirmation du récepteur. Pour 1 MiB, comparer le débit utile en `MB/s` avec des écritures de 4 KiB et de 64 KiB. Chaque lecture porte sur 64 KiB au plus et chaque octet est compté une seule fois. |
| `WouldBlock` | Lire sur un flux Unix vide ou écrire dans une file de datagrammes Unix pleine. `ns/op` mesure un appel qui renvoie `iox.ErrWouldBlock`, via `sock.UnixConn` ou son descripteur emprunté `iofd.FD`. |
| `TCPLifecycle` | Comparer `sock` et `net` sur la boucle locale IPv4. `listen` ouvre un socket, le lie à une adresse, le met en écoute et le ferme. `connect` réutilise le socket d’écoute et compte les `connections/s` après la connexion, l’acceptation, la vérification des adresses et la fermeture des deux extrémités. |

Pour comparer deux révisions, enregistrez les résultats de chacune sur la même machine avec les mêmes versions du noyau et de Go, puis exécutez `benchstat before.txt after.txt`. Le workflow Benchmarks publie les mesures brutes dans le résumé du job et dans un fichier téléchargeable.

## Licence

MIT, voir [LICENSE](./LICENSE).

©2025 [Hayabusa Cloud Co., Ltd.](https://code.hybscloud.com)
