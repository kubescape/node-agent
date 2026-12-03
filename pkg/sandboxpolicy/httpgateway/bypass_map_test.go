// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// TestBypassLayoutKnownBytes pins the bypass map's encoding to bytes written out by hand.
func TestBypassLayoutKnownBytes(t *testing.T) {
	t.Parallel()
	u16 := func(v uint16) []byte { return binary.NativeEndian.AppendUint16(nil, v) }
	u32 := func(v uint32) []byte { return binary.NativeEndian.AppendUint32(nil, v) }
	u64 := func(v uint64) []byte { return binary.NativeEndian.AppendUint64(nil, v) }
	cat := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	mapped := func(a, b, c, d byte) []byte { return []byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, a, b, c, d} }

	v4 := encodeBypassKey(BypassKey{Binding: 7, Port: 5432, Prefix: netip.MustParsePrefix("10.0.0.0/8")})
	if want := cat(u32(48+96+8), u32(7), u16(5432), mapped(10, 0, 0, 0), []byte{0, 0}); !bytes.Equal(v4[:], want) {
		t.Errorf("IPv4 key % x, want % x", v4, want)
	}
	host := encodeBypassKey(BypassKey{Binding: 7, Prefix: netip.MustParsePrefix("203.0.113.9/32")})
	if want := cat(u32(176), u32(7), u16(0), mapped(203, 0, 113, 9), []byte{0, 0}); !bytes.Equal(host[:], want) {
		t.Errorf("host key % x, want % x", host, want)
	}
	v6 := encodeBypassKey(BypassKey{Binding: 1, Port: 22, Prefix: netip.MustParsePrefix("2001:db8::/32")})
	if want := cat(u32(48+32), u32(1), u16(22), []byte{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, []byte{0, 0}); !bytes.Equal(v6[:], want) {
		t.Errorf("IPv6 key % x, want % x", v6, want)
	}
	// Host bits never reach the key.
	if loose := encodeBypassKey(BypassKey{Binding: 7, Port: 5432, Prefix: netip.MustParsePrefix("10.9.9.9/8")}); loose != v4 {
		t.Errorf("key with host bits % x", loose)
	}
	for _, k := range []BypassKey{
		{Binding: 7, Port: 5432, Prefix: netip.MustParsePrefix("10.0.0.0/8")},
		{Binding: 1, Port: 22, Prefix: netip.MustParsePrefix("2001:db8::/32")},
		{Binding: 3, Prefix: netip.MustParsePrefix("192.0.2.1/32")},
	} {
		enc := encodeBypassKey(k)
		got, err := decodeBypassKey(enc[:])
		if err != nil || got != k {
			t.Errorf("decode(encode(%+v)) = %+v %v", k, got, err)
		}
	}
	if _, err := decodeBypassKey(cat(u32(20), make([]byte, 24))); err == nil {
		t.Error("a key shorter than its binding and port decoded")
	}
	if _, err := decodeBypassKey(make([]byte, 20)); err == nil {
		t.Error("a 20-byte key decoded")
	}

	val := encodeBypassValue(BypassValue{Expiry: 0x1122334455, Source: BypassFromName})
	if want := cat(u64(0x1122334455), []byte{3, 0, 0, 0, 0, 0, 0, 0}); !bytes.Equal(val[:], want) {
		t.Errorf("value % x, want % x", val, want)
	}
	if got, err := decodeBypassValue(val[:]); err != nil || got != (BypassValue{Expiry: 0x1122334455, Source: BypassFromName}) {
		t.Errorf("decode value %+v %v", got, err)
	}
}

// TestBypassMapSpecMatchesObject: once the redirect object declares the bypass map, it must be this one, or its loader cannot adopt the pin.
func TestBypassMapSpecMatchesObject(t *testing.T) {
	t.Parallel()
	want := BypassMapSpec()
	if want.KeySize != BypassKeySize || want.ValueSize != BypassValueSize {
		t.Fatalf("spec sizes %d/%d", want.KeySize, want.ValueSize)
	}
	spec, err := loadRedirect()
	if err != nil {
		t.Fatal(err)
	}
	got := spec.Maps[MapBypass]
	if got == nil {
		t.Skip("the redirect object does not declare the bypass map yet; the writer creates the pin")
	}
	if got.Type != want.Type || got.KeySize != want.KeySize || got.ValueSize != want.ValueSize || got.MaxEntries != want.MaxEntries || got.Flags != want.Flags {
		t.Errorf("object's bypass map %v differs from BypassMapSpec %v", got, want)
	}
}
