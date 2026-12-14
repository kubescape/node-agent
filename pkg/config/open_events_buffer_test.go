package config

import (
	"os"
	"testing"
)

func TestValidateOpenEventsBufferBytes(t *testing.T) {
	page := uint32(os.Getpagesize())
	tests := []struct {
		name    string
		n       uint32
		wantErr bool
	}{
		{"zero keeps the gadget default", 0, false},
		{"one page", page, false},
		{"256 KiB", 256 * 1024, false},
		{"8 MiB", 8 * 1024 * 1024, false},
		{"below one page", page / 2, true},
		{"not a power of two", 3 * 1024 * 1024, true},
		{"one byte", 1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateOpenEventsBufferBytes(tt.n)
			if (err != nil) != tt.wantErr {
				t.Errorf("validateOpenEventsBufferBytes(%d) error = %v, wantErr %v", tt.n, err, tt.wantErr)
			}
		})
	}
}
