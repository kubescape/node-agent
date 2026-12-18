// Package httpbuf holds the HTTP capture helpers that do not depend on the
// eBPF tracers, so that packages built on every platform can use them.
package httpbuf

import (
	"fmt"
	"net/http"

	"github.com/kubescape/node-agent/pkg/utils"
)

var ConsistentHeaders = []string{
	"Accept-Encoding",
	"Accept-Language",
	"Connection",
	"Host",
	"Upgrade-Insecure-Requests",
}

func ExtractConsistentHeaders(headers http.Header) map[string][]string {
	result := make(map[string][]string)
	for _, header := range ConsistentHeaders {
		if value, ok := headers[header]; ok {
			switch typedValue := any(value).(type) {
			case []string:
				result[header] = typedValue
			case string:
				result[header] = []string{typedValue}
			default:
				result[header] = []string{fmt.Sprint(typedValue)}
			}
		}
	}
	return result
}

// GetValidBuf returns only the valid portion of the BPF event buffer.
// It uses buf_len set by the gadget to determine the actual data length.
func GetValidBuf(event utils.HttpRawEvent) []byte {
	buf := event.GetBuf()
	if n := event.GetBufLen(); n > 0 && int(n) <= len(buf) {
		return buf[:n]
	}
	return buf
}
