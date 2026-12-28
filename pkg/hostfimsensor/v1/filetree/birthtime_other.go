//go:build !linux

package filetree

import (
	"os"
	"time"
)

func birthTime(*os.File) time.Time {
	return time.Time{}
}
