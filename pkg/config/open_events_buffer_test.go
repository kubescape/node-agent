package config

import (
	"os"
	"testing"

	"github.com/spf13/viper"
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

func TestLoadConfig_OpenEventsBufferBytes(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		env     string
		want    uint32
		wantErr bool
	}{
		{"absent keeps the gadget default", `{}`, "", 0, false},
		{"set in config.json", `{"openEventsBufferBytes": 8388608}`, "", 8 * 1024 * 1024, false},
		{"set only in the environment", `{}`, "8388608", 8 * 1024 * 1024, false},
		{"not a power of two is refused", `{"openEventsBufferBytes": 3000000}`, "", 0, true},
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
