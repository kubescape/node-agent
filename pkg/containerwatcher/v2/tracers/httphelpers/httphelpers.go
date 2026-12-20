// Package httphelpers holds the HTTP tracer helpers that the profile recorder
// and the rule adapters use, without the tracers package (and the gadgets it
// imports). Package tracers re-exports each name.
package httphelpers

import (
	"fmt"
	"net/http"

	"github.com/kubescape/node-agent/pkg/utils"
)

// ConsistentHeaders are the request headers kept in a recorded HTTP endpoint.
var ConsistentHeaders = []string{
	"Accept-Encoding",
	"Accept-Language",
	"Connection",
	"Host",
	"Upgrade-Insecure-Requests",
}

// ExtractConsistentHeaders returns the ConsistentHeaders present in headers.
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

// GetValidBuf returns the captured bytes of an HTTP event: the buffer cut to
// its recorded length when that length is set and in range, else the whole
// buffer.
func GetValidBuf(event utils.HttpRawEvent) []byte {
	buf := event.GetBuf()
	if n := event.GetBufLen(); n > 0 && int(n) <= len(buf) {
		return buf[:n]
	}
	return buf
}
