package containerwatcher

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/utils"
	"golang.org/x/sync/singleflight"
)

const (
	listenerSnapshotTTL = 5 * time.Second
	negativeSnapshotTTL = 500 * time.Millisecond
	errorSnapshotTTL    = 500 * time.Millisecond
)

type containerEntry struct {
	pid        uint32
	ports      map[uint16]struct{}
	err        error
	at         time.Time
	generation uint64
	inFlight   int
	forgotten  bool
}

type listenerCache struct {
	mu          sync.Mutex
	byContainer map[string]*containerEntry
	genSeq      uint64
	sf          singleflight.Group
	now         func() time.Time
	read        func(pid uint32) (map[uint16]struct{}, error)
	onQuery     func()
}

func newListenerCache() *listenerCache {
	return &listenerCache{
		byContainer: map[string]*containerEntry{},
		genSeq:      1,
		now:         time.Now,
		read:        listeningTCPPorts,
	}
}

func (c *listenerCache) listening(containerID string, pid uint32, port uint16) (bool, bool) {
	if c.onQuery != nil {
		c.onQuery()
	}
	now := c.now()

	c.mu.Lock()
	if c.byContainer == nil {
		c.byContainer = map[string]*containerEntry{}
	}
	entry := c.byContainer[containerID]
	if entry != nil && (entry.forgotten || entry.pid != pid) {
		entry.forgotten = true
		c.genSeq++
		entry.generation = c.genSeq
		if entry.inFlight == 0 {
			delete(c.byContainer, containerID)
		}
		entry = nil
	}
	if entry != nil {
		age := now.Sub(entry.at)
		if entry.err != nil {
			if age <= errorSnapshotTTL {
				c.mu.Unlock()
				return false, false
			}
		} else if age <= listenerSnapshotTTL {
			if _, listening := entry.ports[port]; listening {
				c.mu.Unlock()
				return true, true
			}
			// If the snapshot is fresh, a negative verdict is valid and
			// avoids hammering procfs during scan bursts.
			if age <= negativeSnapshotTTL {
				c.mu.Unlock()
				return false, true
			}
		}
	}

	if entry == nil {
		c.genSeq++
		entry = &containerEntry{pid: pid, generation: c.genSeq}
		c.byContainer[containerID] = entry
	}
	entry.inFlight++
	gen := entry.generation
	c.mu.Unlock()

	// Snapshot is missing, expired, PID changed, or a stale negative/error verdict:
	// read procfs outside the mutex, coalescing concurrent reads per container, PID, and generation.
	flightKey := fmt.Sprintf("%s:%d:%d", containerID, pid, gen)
	res, err, _ := c.sf.Do(flightKey, func() (any, error) {
		// A caller can miss the cache, then reach singleflight after another
		// refresh finishes. Recheck before starting a second procfs read.
		c.mu.Lock()
		if !entry.forgotten && entry.generation == gen {
			age := c.now().Sub(entry.at)
			freshError := entry.err != nil && age <= errorSnapshotTTL
			// The flight is shared across ports, so reuse must also be safe
			// for callers whose port is absent from this snapshot.
			freshPorts := entry.err == nil && age <= negativeSnapshotTTL
			if freshError || freshPorts {
				ports, err := entry.ports, entry.err
				c.mu.Unlock()
				return ports, err
			}
		}
		c.mu.Unlock()

		ports, err := c.read(pid)
		// Publish before singleflight releases waiters or permits a new flight.
		c.mu.Lock()
		if !entry.forgotten && entry.generation == gen && entry.pid == pid {
			entry.ports = ports
			entry.err = err
			entry.at = c.now()
		}
		c.mu.Unlock()
		return ports, err
	})

	var ports map[uint16]struct{}
	if err == nil {
		if p, ok := res.(map[uint16]struct{}); ok {
			ports = p
		}
	}

	c.mu.Lock()
	entry.inFlight--
	if entry.forgotten && entry.inFlight == 0 {
		if c.byContainer[containerID] == entry {
			delete(c.byContainer, containerID)
		}
	}
	c.mu.Unlock()

	if err != nil || ports == nil {
		// When procfs cannot be read, return unknown so the event is kept.
		return false, false
	}

	_, listening := ports[port]
	return listening, true
}

func (c *listenerCache) forget(containerID string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.byContainer == nil {
		return
	}
	entry, ok := c.byContainer[containerID]
	if !ok {
		return
	}
	entry.forgotten = true
	c.genSeq++
	entry.generation = c.genSeq
	if entry.inFlight == 0 {
		delete(c.byContainer, containerID)
	}
}

func listeningTCPPorts(pid uint32) (map[uint16]struct{}, error) {
	ports := map[uint16]struct{}{}
	var firstErr error
	opened := 0
	for _, path := range []string{fmt.Sprintf("/proc/%d/net/tcp", pid), fmt.Sprintf("/proc/%d/net/tcp6", pid)} {
		f, err := os.Open(path)
		if err != nil {
			if strings.HasSuffix(path, "tcp6") && os.IsNotExist(err) {
				continue
			}
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		opened++
		scanErr := parseListeningPorts(f, ports)
		f.Close()
		if scanErr != nil && firstErr == nil {
			firstErr = scanErr
		}
	}
	if opened == 0 || firstErr != nil {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("no tcp procfs tables could be opened for pid %d", pid)
	}
	return ports, nil
}

// parseListeningPorts adds the ports of the sockets in state LISTEN (0A) to
// ports. The kernel lists all of them before the sockets in any other state
// (tcp_seq_start in net/ipv4/tcp_ipv4.c), so it stops at the first row in
// another state. The kernel builds the rows as they are read, so the cost does
// not grow with the number of connections. Without a row in another state, the
// kernel still searches the connection table of the whole node.
func parseListeningPorts(r io.Reader, ports map[uint16]struct{}) error {
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 4 || fields[3] == "st" { // "st": the header
			continue
		}
		if fields[3] != "0A" {
			return nil
		}
		i := strings.LastIndexByte(fields[1], ':')
		if i < 0 {
			continue
		}
		p, err := strconv.ParseUint(fields[1][i+1:], 16, 16)
		if err != nil {
			continue
		}
		ports[uint16(p)] = struct{}{}
	}
	return sc.Err()
}

// unsolicitedIngress reports an incoming TCP packet without a process (a packet
// without a socket record) to a port the container does not listen on. The
// gadgets send such packets only from a network namespace that holds a nested
// container (docs/features/nested-containers.md).
func (ehf *EventHandlerFactory) unsolicitedIngress(enrichedEvent *events.EnrichedEvent, container *containercollection.Container) bool {
	if ehf.listeners == nil || enrichedEvent.Event.GetEventType() != utils.NetworkEventType {
		return false
	}
	ne, ok := enrichedEvent.Event.(utils.NetworkEvent)
	if !ok || ne.GetPktType() != utils.HostPktType || ne.GetProto() != "TCP" || ne.GetPID() != 0 {
		return false
	}
	pid := container.ContainerPid()
	if pid == 0 {
		return false
	}
	containerID := container.Runtime.ContainerID
	if containerID == "" {
		return false
	}
	listening, known := ehf.listeners.listening(containerID, pid, ne.GetDstPort())
	return known && !listening
}
