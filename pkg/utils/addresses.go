package utils

import (
	"encoding/binary"
	"net"
)

// RawIPv4ToString formats an IPv4 address held in a little-endian uint32.
func RawIPv4ToString(ipInt uint32) string {
	ipBytes := make([]byte, 4)
	binary.LittleEndian.PutUint32(ipBytes, ipInt)
	return net.IP(ipBytes).String()
}

// RawIPv6ToString formats the 16 bytes of an IPv6 address.
func RawIPv6ToString(b []byte) string {
	return net.IP(b).String()
}
