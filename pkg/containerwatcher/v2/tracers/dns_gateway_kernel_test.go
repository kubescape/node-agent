package tracers

import (
	"context"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	containercollection "github.com/inspektor-gadget/inspektor-gadget/pkg/container-collection"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadgets"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/socketenricher"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/params"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
	orasoci "oras.land/oras-go/v2/content/oci"
)

const probeName = "gw-probe.test."

// fakeKubeManager does what the kube manager does to trace_dns in its PreStart: it turns the
// mount namespace filter on and attaches the gadget to a container, here this process.
func fakeKubeManager() operators.DataOperator {
	return simple.New("fakeKubeManager", simple.OnPreStart(func(gadgetCtx operators.GadgetContext) error {
		gadgetCtx.SetVar(gadgets.FilterByMntNsName, true)
		inst, _ := gadgetCtx.GetVar("ebpfInstance")
		attacher, ok := inst.(interface {
			AttachContainer(*containercollection.Container) error
		})
		if !ok {
			return nil
		}
		c := &containercollection.Container{}
		c.Runtime.ContainerID, c.Runtime.ContainerPID = "probe", uint32(os.Getpid())
		return attacher.AttachContainer(c)
	}), simple.WithPriority(-1))
}

// newSocketEnricher sets the enricher up as the container watcher does.
func newSocketEnricher(t *testing.T) *socketenricher.SocketEnricher {
	t.Helper()
	descs := params.ParamDescs{{Key: "socket-enricher-fields", TypeHint: params.TypeString}}
	p := descs.ToParams()
	require.NoError(t, p.Get("socket-enricher-fields").Set("cwd=512,exepath=512"))
	e := &socketenricher.SocketEnricher{}
	require.NoError(t, e.Init(p))
	t.Cleanup(func() { _ = e.Close() })
	return e
}

// serveProbeDNS answers A queries for probeName on 127.0.0.77:53 (not .53: systemd-resolved holds it) with 192.0.2.7.
func serveProbeDNS(t *testing.T) {
	t.Helper()
	conn, err := net.ListenPacket("udp4", "127.0.0.77:53")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var msg dnsmessage.Message
			if msg.Unpack(buf[:n]) != nil || len(msg.Questions) == 0 {
				continue
			}
			msg.Response = true
			msg.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: msg.Questions[0].Name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET, TTL: 60},
				Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}}}
			if out, err := msg.Pack(); err == nil {
				_, _ = conn.WriteTo(out, addr)
			}
		}
	}()
}

// probe asks for probeName every 200 ms until the hook sees an answer for it or wait ends.
func probe(t *testing.T, seen *atomic.Bool, wait time.Duration) bool {
	t.Helper()
	q := dnsmessage.Message{Header: dnsmessage.Header{ID: 0x4242, RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(probeName), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	out, err := q.Pack()
	require.NoError(t, err)
	deadline := time.Now().Add(wait)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("udp4", "127.0.0.77:53"); err == nil {
			_, _ = c.Write(out)
			_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = c.Read(make([]byte, 512))
			_ = c.Close()
		}
		if seen.Load() {
			return true
		}
		time.Sleep(200 * time.Millisecond)
	}
	return seen.Load()
}

// runGatewayGadget starts trace_dns as node-agent's gateway tracer does, with ops in place of its
// operators, and reports whether an answer from a socket that is not in gadget_sockets reaches the hook.
func runGatewayGadget(t *testing.T, store *orasoci.ReadOnlyStore, keep func(operators.DataOperator) bool) bool {
	t.Helper()
	var seen atomic.Bool
	hook := &dnscache.Hook{}
	hook.Set(func(a dnscache.Answer) {
		if !a.IsQuery && strings.EqualFold(a.Name, probeName) {
			seen.Store(true)
		}
	})
	dt := NewDNSGatewayTracer(fakeKubeManager(), local.New(), store, newSocketEnricher(t), hook)
	var ops []operators.DataOperator
	for _, op := range dt.dataOperators() {
		if keep(op) {
			ops = append(ops, op)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	gadgetCtx := gadgetcontext.New(ctx, dnsImageName, gadgetcontext.WithDataOperators(ops...),
		gadgetcontext.WithName(dnsGatewayTraceName), gadgetcontext.WithOrasReadonlyTarget(store))
	rt := local.New()
	require.NoError(t, rt.Init(nil))
	done := make(chan error, 1)
	go func() { done <- rt.RunGadget(gadgetCtx, nil, map[string]string{}) }()
	got := probe(t, &seen, 15*time.Second)
	gadgetCtx.Cancel()
	select {
	case err := <-done:
		if err != nil && ctx.Err() == nil && !strings.Contains(err.Error(), "context canceled") {
			t.Logf("gadget: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Log("gadget did not stop within 10 s")
	}
	return got
}

// The review's gap: prove the gateway tracer's operator clears gadget_filter_by_mntns in the loaded
// program. The probe's mount namespace is in no filter map, as for a packet whose socket fell out of
// gadget_sockets: with the filter on the gadget drops it, with it off the answer reaches the feed.
func TestDNSGatewayTracerFilterOffReachesTheLoadedProgram(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to load the gadget")
	}
	store, err := orasoci.NewFromTar(context.Background(), "../../../../tracers.tar")
	require.NoError(t, err)
	serveProbeDNS(t)

	all := func(operators.DataOperator) bool { return true }
	require.True(t, runGatewayGadget(t, store, all), "with the gateway tracer's operators, an answer from a socket outside gadget_sockets never reached the hook")

	withoutFilterOff := func(op operators.DataOperator) bool { return op.Name() != "dnsGatewayNoMntnsFilter" }
	require.False(t, runGatewayGadget(t, store, withoutFilterOff), "with the mount namespace filter left on, the answer still arrived: the test cannot tell the two apart")
}
