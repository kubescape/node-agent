package containerwatcher

import (
	"net"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// openConnections opens an IPv4 and an IPv6 listener with n connections each
// and returns the ports of the listeners. Hosts without IPv6 get IPv4 only.
func openConnections(tb testing.TB, n int) []uint16 {
	tb.Helper()
	var ports []uint16
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := net.Listen("tcp", addr)
		if err != nil && strings.HasPrefix(addr, "[") {
			tb.Logf("no IPv6 listener: %v", err)
			continue
		}
		require.NoError(tb, err)
		tb.Cleanup(func() { _ = l.Close() })
		for range n {
			client, err := net.Dial("tcp", l.Addr().String())
			require.NoError(tb, err)
			tb.Cleanup(func() { _ = client.Close() })
			server, err := l.Accept()
			require.NoError(tb, err)
			tb.Cleanup(func() { _ = server.Close() })
		}
		ports = append(ports, uint16(l.Addr().(*net.TCPAddr).Port))
	}
	return ports
}

// parseListeningPorts stops at the first row that is not a listener. This
// checks on the running kernel that no listener comes after such a row.
func TestProcNetTCP_ListenersComeFirst(t *testing.T) {
	want := openConnections(t, 50)

	for _, path := range []string{"/proc/self/net/tcp", "/proc/self/net/tcp6"} {
		table, err := os.ReadFile(path)
		if os.IsNotExist(err) {
			continue
		}
		require.NoError(t, err)
		other := ""
		for _, row := range strings.Split(string(table), "\n")[1:] {
			fields := strings.Fields(row)
			if len(fields) < 4 {
				continue
			}
			if fields[3] != "0A" {
				other = row
				continue
			}
			require.Empty(t, other, "%s: a listener comes after a row in another state", path)
		}
	}

	ports, err := listeningTCPPorts(uint32(os.Getpid()))
	require.NoError(t, err)
	for _, port := range want {
		require.Contains(t, ports, port)
	}
}

func BenchmarkListeningTCPPorts(b *testing.B) {
	openConnections(b, 1000)
	pid := uint32(os.Getpid())
	for b.Loop() {
		if _, err := listeningTCPPorts(pid); err != nil {
			b.Fatal(err)
		}
	}
}
