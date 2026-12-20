package httphelpers

import (
	"net/http"
	"testing"

	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
)

// mockHttpRawEvent sets buf_len independently of the buffer length.
type mockHttpRawEvent struct {
	utils.StructEvent
	bufLen uint16
}

func (m *mockHttpRawEvent) GetBufLen() uint16 { return m.bufLen }

// makeBPFBuffer simulates a 16 KiB BPF ring-buffer slot: the data, then
// uninitialised memory (0xFF bytes, no null terminator).
func makeBPFBuffer(data string) []byte {
	buf := make([]byte, 16*1024)
	for i := range buf {
		buf[i] = 0xFF
	}
	copy(buf, data)
	return buf
}

// TestMovedHelpersMatch holds the input cases of the tracers package tests
// for GetValidBuf, with the results the functions gave there, plus cases for
// ExtractConsistentHeaders. The tracers package keeps wrappers that call
// these functions.
func TestMovedHelpersMatch(t *testing.T) {
	httpData := "POST /api HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello"
	previousEvent := "GET /old HTTP/1.1\r\nHost: old.com\r\n\r\n"
	full := makeBPFBuffer(httpData)

	bufCases := []struct {
		name  string
		event utils.HttpRawEvent
		want  []byte
	}{
		{"uses buf_len when set", &utils.StructEvent{Buf: []byte(httpData)}, []byte(httpData)},
		{"buf_len truncates garbage from ring buffer", &utils.StructEvent{Buf: makeBPFBuffer(httpData + previousEvent)[:len(httpData)]}, []byte(httpData)},
		{"buf_len < len(buf) truncates correctly", &mockHttpRawEvent{StructEvent: utils.StructEvent{Buf: full}, bufLen: uint16(len(httpData))}, []byte(httpData)},
		{"buf_len=0 returns full buffer", &mockHttpRawEvent{StructEvent: utils.StructEvent{Buf: full}, bufLen: 0}, full},
		{"buf_len > len(buf) returns full buffer", &mockHttpRawEvent{StructEvent: utils.StructEvent{Buf: []byte(httpData)}, bufLen: uint16(len(httpData) + 100)}, []byte(httpData)},
		{"empty buffer", &mockHttpRawEvent{StructEvent: utils.StructEvent{Buf: []byte{}}, bufLen: 0}, []byte{}},
		{"buf_len equals buffer length", &mockHttpRawEvent{StructEvent: utils.StructEvent{Buf: []byte(httpData)}, bufLen: uint16(len(httpData))}, []byte(httpData)},
	}
	for _, tc := range bufCases {
		t.Run("GetValidBuf/"+tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, GetValidBuf(tc.event))
		})
	}

	headerCases := []struct {
		name string
		in   http.Header
		want map[string][]string
	}{
		{"nil headers", nil, map[string][]string{}},
		{"no consistent headers", http.Header{"Authorization": {"x"}, "Cookie": {"y"}}, map[string][]string{}},
		{
			"keeps only consistent headers",
			http.Header{
				"Host":                      {"example.com"},
				"Accept-Encoding":           {"gzip", "br"},
				"Accept-Language":           {"en"},
				"Connection":                {"keep-alive"},
				"Upgrade-Insecure-Requests": {"1"},
				"User-Agent":                {"curl"},
			},
			map[string][]string{
				"Host":                      {"example.com"},
				"Accept-Encoding":           {"gzip", "br"},
				"Accept-Language":           {"en"},
				"Connection":                {"keep-alive"},
				"Upgrade-Insecure-Requests": {"1"},
			},
		},
		{"empty value list is kept", http.Header{"Host": {}}, map[string][]string{"Host": {}}},
		{"non-canonical key is not matched", http.Header{"host": {"example.com"}}, map[string][]string{}},
	}
	for _, tc := range headerCases {
		t.Run("ExtractConsistentHeaders/"+tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, ExtractConsistentHeaders(tc.in))
		})
	}
}
