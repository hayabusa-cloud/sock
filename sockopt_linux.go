// ©Hayabusa Cloud Co., Ltd. 2025. All rights reserved.
// Use of this source code is governed by a MIT-style
// license that can be found in the LICENSE file.

//go:build linux

package sock

import "code.hybscloud.com/iofd"

// Linux-specific socket option functions.
// These options are only available on Linux and should not be used
// in cross-platform code.

// SetTCPCork controls whether TCP holds back partial segments.
// Clearing TCP_CORK flushes them. Linux can also flush them after
// about 200 ms while TCP_CORK remains enabled.
func SetTCPCork(fd *iofd.FD, enable bool) error {
	return setSockoptInt(fd, SOL_TCP, TCP_CORK, boolToInt(enable))
}

// GetTCPCork returns the current TCP_CORK setting.
func GetTCPCork(fd *iofd.FD) (bool, error) {
	v, err := getSockoptInt(fd, SOL_TCP, TCP_CORK)
	return v != 0, err
}

// SetTCPQuickAck enables or disables the TCP_QUICKACK socket option.
// When enabled, sends ACKs immediately rather than delaying them.
func SetTCPQuickAck(fd *iofd.FD, enable bool) error {
	return setSockoptInt(fd, SOL_TCP, TCP_QUICKACK, boolToInt(enable))
}

// GetTCPQuickAck returns the current TCP_QUICKACK setting.
func GetTCPQuickAck(fd *iofd.FD) (bool, error) {
	v, err := getSockoptInt(fd, SOL_TCP, TCP_QUICKACK)
	return v != 0, err
}

// SetZeroCopy controls whether sends can request zero-copy transmission
// with MSG_ZEROCOPY. Enabling SO_ZEROCOPY leaves ordinary writes unchanged.
func SetZeroCopy(fd *iofd.FD, enable bool) error {
	return setSockoptInt(fd, SOL_SOCKET, SO_ZEROCOPY, boolToInt(enable))
}

// GetZeroCopy returns the current SO_ZEROCOPY setting.
func GetZeroCopy(fd *iofd.FD) (bool, error) {
	v, err := getSockoptInt(fd, SOL_SOCKET, SO_ZEROCOPY)
	return v != 0, err
}

// SetTCPKeepIdle sets the TCP_KEEPIDLE socket option.
// This sets the time (in seconds) the connection needs to remain idle
// before TCP starts sending keepalive probes.
func SetTCPKeepIdle(fd *iofd.FD, secs int) error {
	return setSockoptInt(fd, SOL_TCP, TCP_KEEPIDLE, secs)
}

// GetTCPKeepIdle returns the current TCP_KEEPIDLE setting.
func GetTCPKeepIdle(fd *iofd.FD) (int, error) {
	return getSockoptInt(fd, SOL_TCP, TCP_KEEPIDLE)
}

// SetTCPDeferAccept sets TCP_DEFER_ACCEPT in seconds. A listener can
// defer reporting a connection as ready to accept until the peer sends data.
// Linux rounds positive values up to a TCP retransmission interval.
// Zero disables deferred accept.
func SetTCPDeferAccept(fd *iofd.FD, secs int) error {
	return setSockoptInt(fd, SOL_TCP, TCP_DEFER_ACCEPT, secs)
}

// GetTCPDeferAccept returns the current TCP_DEFER_ACCEPT setting.
func GetTCPDeferAccept(fd *iofd.FD) (int, error) {
	return getSockoptInt(fd, SOL_TCP, TCP_DEFER_ACCEPT)
}

// SetTCPFastOpen sets the TCP_FASTOPEN socket option.
// This sets the maximum length of pending SYNs for TFO (TCP Fast Open).
func SetTCPFastOpen(fd *iofd.FD, qlen int) error {
	return setSockoptInt(fd, SOL_TCP, TCP_FASTOPEN, qlen)
}

// GetTCPFastOpen returns the current TCP_FASTOPEN setting.
func GetTCPFastOpen(fd *iofd.FD) (int, error) {
	return getSockoptInt(fd, SOL_TCP, TCP_FASTOPEN)
}

// SetIPv6Only enables or disables the IPV6_V6ONLY socket option.
// When enabled, restricts the socket to IPv6 communication only.
func SetIPv6Only(fd *iofd.FD, enable bool) error {
	return setSockoptInt(fd, SOL_IPV6, IPV6_V6ONLY, boolToInt(enable))
}

// GetIPv6Only returns the current IPV6_V6ONLY setting.
func GetIPv6Only(fd *iofd.FD) (bool, error) {
	v, err := getSockoptInt(fd, SOL_IPV6, IPV6_V6ONLY)
	return v != 0, err
}

// SetTCPUserTimeout sets the TCP_USER_TIMEOUT socket option.
// This sets the maximum time (in milliseconds) that transmitted data may
// remain unacknowledged before the connection is forcefully closed.
func SetTCPUserTimeout(fd *iofd.FD, ms int) error {
	return setSockoptInt(fd, SOL_TCP, TCP_USER_TIMEOUT, ms)
}

// GetTCPUserTimeout returns the current TCP_USER_TIMEOUT setting.
func GetTCPUserTimeout(fd *iofd.FD) (int, error) {
	return getSockoptInt(fd, SOL_TCP, TCP_USER_TIMEOUT)
}

// SetTCPNotsentLowat sets the unsigned 32-bit threshold for unsent bytes
// in the TCP write queue. Zero selects the system default.
func SetTCPNotsentLowat(fd *iofd.FD, bytes int) error {
	return setSockoptInt(fd, SOL_TCP, TCP_NOTSENT_LOWAT, bytes)
}

// GetTCPNotsentLowat returns the socket's unsigned TCP_NOTSENT_LOWAT setting in bytes.
func GetTCPNotsentLowat(fd *iofd.FD) (int, error) {
	v, err := getSockoptInt(fd, SOL_TCP, TCP_NOTSENT_LOWAT)
	return int(uint32(v)), err
}

// SetUDPSegment sets the UDP_SEGMENT payload size in bytes, excluding
// the UDP header. Linux splits larger writes into datagrams of this size.
// The last datagram can be shorter. Zero disables segmentation.
func SetUDPSegment(fd *iofd.FD, segmentSize int) error {
	return setSockoptInt(fd, SOL_UDP, UDP_SEGMENT, segmentSize)
}

// GetUDPSegment returns the current UDP_SEGMENT setting.
func GetUDPSegment(fd *iofd.FD) (int, error) {
	return getSockoptInt(fd, SOL_UDP, UDP_SEGMENT)
}

// SetUDPGRO controls whether Linux can combine multiple datagrams in one
// receive operation. For combined messages, [UDPConn.ReadMsgUDP] returns
// the segment size in a UDP_GRO control message if space permits.
func SetUDPGRO(fd *iofd.FD, enable bool) error {
	return setSockoptInt(fd, SOL_UDP, UDP_GRO, boolToInt(enable))
}

// GetUDPGRO returns the current UDP_GRO setting.
func GetUDPGRO(fd *iofd.FD) (bool, error) {
	v, err := getSockoptInt(fd, SOL_UDP, UDP_GRO)
	return v != 0, err
}

// SetIPTransparent enables or disables the IP_TRANSPARENT socket option.
// When enabled, allows binding to non-local addresses and enables
// transparent proxying. Requires CAP_NET_ADMIN capability.
func SetIPTransparent(fd *iofd.FD, enable bool) error {
	return setSockoptInt(fd, SOL_IP, IP_TRANSPARENT, boolToInt(enable))
}

// GetIPTransparent returns the current IP_TRANSPARENT setting.
func GetIPTransparent(fd *iofd.FD) (bool, error) {
	v, err := getSockoptInt(fd, SOL_IP, IP_TRANSPARENT)
	return v != 0, err
}

// SetBusyPoll sets the SO_BUSY_POLL socket option.
// This sets the approximate time in microseconds to busy poll
// waiting for packets when the socket is idle.
func SetBusyPoll(fd *iofd.FD, usecs int) error {
	return setSockoptInt(fd, SOL_SOCKET, SO_BUSY_POLL, usecs)
}

// GetBusyPoll returns the current SO_BUSY_POLL setting.
func GetBusyPoll(fd *iofd.FD) (int, error) {
	return getSockoptInt(fd, SOL_SOCKET, SO_BUSY_POLL)
}
