//go:build !linux

package filetree

import "time"

func birthTime(string, uint64) time.Time {
	return time.Time{}
}
