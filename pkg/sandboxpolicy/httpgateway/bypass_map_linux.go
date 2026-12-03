// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package httpgateway

import (
	"errors"
	"fmt"
	"os"

	"github.com/cilium/ebpf"
)

// BypassMap is the pinned bypass map.
type BypassMap struct {
	m *ebpf.Map
}

var _ BypassMaps = (*BypassMap)(nil)

// OpenBypassMap creates the pinned bypass map under dir, or reopens the one an earlier process or the redirect pinned there.
func OpenBypassMap(dir string) (*BypassMap, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("httpgateway: pin directory: %w", err)
	}
	m, err := ebpf.NewMapWithOptions(BypassMapSpec(), ebpf.MapOptions{PinPath: dir})
	if err != nil {
		return nil, fmt.Errorf("httpgateway: open the bypass map: %w", err)
	}
	return &BypassMap{m: m}, nil
}

// SetBypass writes one entry.
func (b *BypassMap) SetBypass(k BypassKey, v BypassValue) error {
	return b.m.Put(encodeBypassKey(k), encodeBypassValue(v))
}

// DeleteBypass removes one entry; a missing one is not an error.
func (b *BypassMap) DeleteBypass(k BypassKey) error {
	err := b.m.Delete(encodeBypassKey(k))
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return nil
	}
	return err
}

// BypassEntries returns every entry.
func (b *BypassMap) BypassEntries() (map[BypassKey]BypassValue, error) {
	out := map[BypassKey]BypassValue{}
	var key [BypassKeySize]byte
	var value [BypassValueSize]byte
	it := b.m.Iterate()
	for it.Next(&key, &value) {
		k, err := decodeBypassKey(key[:])
		if err != nil {
			return nil, err
		}
		v, err := decodeBypassValue(value[:])
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, it.Err()
}

// Close releases the handle; the pin stays.
func (b *BypassMap) Close() error { return b.m.Close() }
