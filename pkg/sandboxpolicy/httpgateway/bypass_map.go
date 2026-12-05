// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/cilium/ebpf"
)

// The pinned bypass map: the destinations each binding reaches directly, the
// only per-pod exception to the redirect. It is an LPM trie. Integers are in host
// byte order; addresses are 16 bytes in network order, IPv4 in its
// IPv6-mapped form:
//
//	bypass key    prefixlen:u32 binding:u32 port:u16 addr[16] pad[2]   28 bytes
//	bypass value  expiry:u64 source:u8 pad[7]                          16 bytes
//
// prefixlen counts the binding and port bits too (48), so a key always
// matches its binding and port exactly; port 0 means every port. expiry is on
// the clock of bpf_ktime_get_ns (0: no expiry). A connect to addr:port is
// bypassed when a lookup of {176, binding, port, addr} or of
// {176, binding, 0, addr} finds an entry whose expiry is 0 or in the future.
// The writer keeps an expiring entry from hiding a wider static one: it does
// not write a name's address that a static entry of the same binding and port
// already covers.
const (
	MapBypass          = "bypass"
	BypassKeySize      = 28
	BypassValueSize    = 16
	BypassMaxEntries   = 65536
	bypassKeyPrefixLen = 48
)

// BypassSource is where an entry came from; readers may report it, the kernel ignores it.
type BypassSource uint8

const (
	BypassFromAddress       BypassSource = 1
	BypassFromKubernetesAPI BypassSource = 2
	BypassFromName          BypassSource = 3
)

// BypassKey is one destination range of one binding; Port 0 is every port.
type BypassKey struct {
	Binding uint32
	Port    uint16
	Prefix  netip.Prefix
}

// BypassValue is an entry's expiry (kernel monotonic ns, 0: none) and source.
type BypassValue struct {
	Expiry uint64
	Source BypassSource
}

// BypassMapSpec is the map's definition. The redirect object declares the same map, so its loader adopts the pin.
func BypassMapSpec() *ebpf.MapSpec {
	return &ebpf.MapSpec{
		Name:       MapBypass,
		Type:       ebpf.LPMTrie,
		KeySize:    BypassKeySize,
		ValueSize:  BypassValueSize,
		MaxEntries: BypassMaxEntries,
		Flags:      uint32(1), // BPF_F_NO_PREALLOC, required for an LPM trie
		Pinning:    ebpf.PinByName,
	}
}

func encodeBypassKey(k BypassKey) [BypassKeySize]byte {
	var out [BypassKeySize]byte
	p := k.Prefix.Masked()
	bits := p.Bits()
	if p.Addr().Is4() {
		bits += 96
	}
	binary.NativeEndian.PutUint32(out[0:], uint32(bypassKeyPrefixLen+bits))
	binary.NativeEndian.PutUint32(out[4:], k.Binding)
	binary.NativeEndian.PutUint16(out[8:], k.Port)
	a := p.Addr().As16()
	copy(out[10:26], a[:])
	return out
}

func decodeBypassKey(b []byte) (BypassKey, error) {
	if len(b) != BypassKeySize {
		return BypassKey{}, fmt.Errorf("bypass key is %d bytes, want %d", len(b), BypassKeySize)
	}
	bits := int(binary.NativeEndian.Uint32(b)) - bypassKeyPrefixLen
	if bits < 0 || bits > 128 {
		return BypassKey{}, fmt.Errorf("bypass key has prefix length %d", bits+bypassKeyPrefixLen)
	}
	addr := netip.AddrFrom16([16]byte(b[10:26]))
	k := BypassKey{Binding: binary.NativeEndian.Uint32(b[4:]), Port: binary.NativeEndian.Uint16(b[8:])}
	if addr.Is4In6() && bits >= 96 {
		k.Prefix = netip.PrefixFrom(addr.Unmap(), bits-96)
	} else {
		k.Prefix = netip.PrefixFrom(addr, bits)
	}
	return k, nil
}

func encodeBypassValue(v BypassValue) [BypassValueSize]byte {
	var out [BypassValueSize]byte
	binary.NativeEndian.PutUint64(out[0:], v.Expiry)
	out[8] = uint8(v.Source)
	return out
}

func decodeBypassValue(b []byte) (BypassValue, error) {
	if len(b) != BypassValueSize {
		return BypassValue{}, fmt.Errorf("bypass value is %d bytes, want %d", len(b), BypassValueSize)
	}
	return BypassValue{Expiry: binary.NativeEndian.Uint64(b), Source: BypassSource(b[8])}, nil
}

// BypassMaps is what the bypass writer needs from the pinned map.
type BypassMaps interface {
	BypassEntries() (map[BypassKey]BypassValue, error)
	SetBypass(BypassKey, BypassValue) error
	DeleteBypass(BypassKey) error
}
