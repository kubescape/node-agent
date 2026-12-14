package config

import (
	"os"
	"testing"

	"github.com/spf13/viper"
)

func TestValidateOpenEventsBufferBytes(t *testing.T) {
	page := int64(os.Getpagesize())
	tests := []struct {
		name    string
		n       int64
		wantErr bool
	}{
		{"zero keeps the gadget default", 0, false},
		{"one page", page, false},
		{"256 KiB", 256 * 1024, false},
		{"8 MiB", 8 * 1024 * 1024, false},
		{"below one page", page / 2, true},
		{"not a power of two", 3 * 1024 * 1024, true},
		{"one byte", 1, true},
		{"2 GiB, the largest power of two in a u32", 1 << 31, false},
		{"4 GiB does not fit the gadget parameter", 1 << 32, true},
		{"negative", -4096, true},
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

func TestLoadConfig_OpenEventsBufferBytes(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		env     string
		want    int64
		wantErr bool
	}{
		{"absent keeps the gadget default", `{}`, "", 0, false},
		{"set in config.json", `{"openEventsBufferBytes": 8388608}`, "", 8 * 1024 * 1024, false},
		{"set only in the environment", `{}`, "8388608", 8 * 1024 * 1024, false},
		{"not a power of two is refused", `{"openEventsBufferBytes": 3000000}`, "", 0, true},
		{"4 GiB + 4 KiB is refused, not wrapped to 4 KiB", `{"openEventsBufferBytes": 4294971392}`, "", 0, true},
		{"4 GiB is refused, not wrapped to 0", `{"openEventsBufferBytes": 4294967296}`, "", 0, true},
		{"negative is refused", `{"openEventsBufferBytes": -4096}`, "", 0, true},
		{"a fraction below 1 is refused, not truncated to the default", `{"openEventsBufferBytes": -0.5}`, "", 0, true},
		{"a fraction is refused, not truncated", `{"openEventsBufferBytes": 8388608.5}`, "", 0, true},
		{"a whole number written as a float is accepted", `{"openEventsBufferBytes": 8388608.0}`, "", 8 * 1024 * 1024, false},
		{"a fraction in the environment is refused", `{}`, "8388608.5", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			viper.Reset()
			if tt.env != "" {
				t.Setenv("OPENEVENTSBUFFERBYTES", tt.env)
			}
			dir := t.TempDir()
			if err := os.WriteFile(dir+"/config.json", []byte(tt.json), 0644); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfigOptional(dir, false)
			if (err != nil) != tt.wantErr {
				t.Fatalf("LoadConfigOptional error = %v, wantErr %v", err, tt.wantErr)
			}
			if err == nil && cfg.OpenEventsBufferBytes != tt.want {
				t.Errorf("OpenEventsBufferBytes = %d, want %d", cfg.OpenEventsBufferBytes, tt.want)
			}
		})
	}
}
