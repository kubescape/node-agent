//go:build !linux

package processtreecreator

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Zero means "unknown" to the delayed-deletion guard and switches it off, so the
// clock of a platform without CLOCK_BOOTTIME must never report it.
func TestReadBootTimeNs_IsNotZeroOffLinux(t *testing.T) {
	require.NotZero(t, readBootTimeNs())
}
