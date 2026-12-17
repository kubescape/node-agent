package tracers

import (
	"context"
	"net/netip"
	"testing"
	"time"

	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadgets"
	iglogger "github.com/inspektor-gadget/inspektor-gadget/pkg/logger"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/socketenricher"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/node-agent/pkg/utils/datasourceevent"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/dns/dnsmessage"
)

func TestAnswerAddressesLowestTTL(t *testing.T) {
	name := dnsmessage.MustNewName("api.anthropic.com.")
	answers := []dnsmessage.Resource{
		{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeCNAME, TTL: 5}, Body: &dnsmessage.CNAMEResource{CNAME: name}},
		{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeA, TTL: 300}, Body: &dnsmessage.AResource{A: [4]byte{1, 2, 3, 4}}},
		{Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeAAAA, TTL: 60}, Body: &dnsmessage.AAAAResource{AAAA: [16]byte{0x20, 0x01, 15: 1}}},
	}
	addresses, ttl := answerAddresses(answers)
	assert.Equal(t, []string{"1.2.3.4", "2001::1"}, addresses)
	assert.Equal(t, uint32(60), ttl, "lowest A/AAAA TTL; the CNAME's 5 does not count")

	addresses, ttl = answerAddresses(answers[:1])
	assert.Empty(t, addresses)
	assert.Zero(t, ttl)
}

// dnsPacket is a datasource packet with the fields the answer hook and the queue read.
type dnsPacket struct {
	ds                                                                 datasource.DataSource
	data                                                               datasource.Data
	qr, name, num, addrs, ttl, id, pkt, netns, sport, dport, nsv, nsv4 datasource.FieldAccessor
	f                                                                  dnsFields
}

func newDNSPacket(t *testing.T) *dnsPacket {
	t.Helper()
	ds, err := datasource.New(datasource.TypeSingle, "dns")
	require.NoError(t, err)
	p := &dnsPacket{ds: ds}
	for _, f := range []struct {
		acc  *datasource.FieldAccessor
		name string
		kind api.Kind
	}{{&p.qr, "qr_raw", api.Kind_Bool}, {&p.name, "name", api.Kind_String}, {&p.num, "num_answers", api.Kind_Int32}, {&p.addrs, "addresses", api.Kind_String},
		{&p.ttl, dnsAnswerTTLField, api.Kind_Uint32}, {&p.id, dnsIDRawField, api.Kind_Uint16}, {&p.pkt, "pkt_type_raw", api.Kind_Uint8},
		{&p.netns, "netns_id", api.Kind_Uint64}, {&p.sport, "src.port", api.Kind_Uint16}, {&p.dport, "dst.port", api.Kind_Uint16},
		{&p.nsv, "nameserver.version", api.Kind_Uint8}, {&p.nsv4, "nameserver.addr_raw.v4", api.Kind_Uint32}} {
		*f.acc, err = ds.AddField(f.name, f.kind)
		require.NoError(t, err)
	}
	for _, name := range []string{"rcode", "qtype"} {
		_, err = ds.AddField(name, api.Kind_String)
		require.NoError(t, err)
	}
	p.f = lookupDNSFields(ds)
	p.data, err = ds.NewPacketSingle()
	require.NoError(t, err)
	t.Cleanup(func() { ds.Release(p.data) })
	return p
}

func (p *dnsPacket) set(t *testing.T, response bool, name string, num int32, addrs string, ttl uint32) *datasourceevent.DatasourceEvent {
	t.Helper()
	require.NoError(t, p.qr.PutBool(p.data, response))
	require.NoError(t, p.name.PutString(p.data, name))
	require.NoError(t, p.num.PutInt32(p.data, num))
	require.NoError(t, p.addrs.PutString(p.data, addrs))
	require.NoError(t, p.ttl.PutUint32(p.data, ttl))
	pkt := uint8(0) // a response is received
	if !response {
		pkt = 4 // a query is sent (PACKET_OUTGOING)
	}
	require.NoError(t, p.pkt.PutUint8(p.data, pkt))
	require.NoError(t, p.id.PutUint16(p.data, 0x7777))
	require.NoError(t, p.sport.PutUint16(p.data, 40001))
	require.NoError(t, p.dport.PutUint16(p.data, 53))
	if response {
		require.NoError(t, p.sport.PutUint16(p.data, 53))
		require.NoError(t, p.dport.PutUint16(p.data, 40001))
	}
	require.NoError(t, p.netns.PutUint64(p.data, 4026532001))
	require.NoError(t, p.nsv.PutUint8(p.data, 4))
	require.NoError(t, p.nsv4.PutUint32(p.data, 0x0a00600a)) // 10.96.0.10, as the gadget stores it
	return &datasourceevent.DatasourceEvent{Datasource: p.ds, Data: p.data, EventType: utils.DnsEventType}
}

func TestDNSAnswerHook(t *testing.T) {
	p := newDNSPacket(t)
	var hook dnscache.Hook
	var got []dnscache.Answer
	hook.Set(func(a dnscache.Answer) { got = append(got, a) })
	dt := NewDNSGatewayTracer(nil, nil, nil, nil, &hook)

	dt.deliverAnswer(p.set(t, true, "api.anthropic.com.", 2, "1.2.3.4,2001::1", 42), p.f)
	dt.deliverAnswer(p.set(t, true, "api.anthropic.com.", 1, "", 0), p.f) // a CNAME-only answer
	dt.deliverAnswer(p.set(t, true, "nothing.example.", 0, "", 0), p.f)
	dt.deliverAnswer(p.set(t, false, "api.anthropic.com.", 0, "", 0), p.f)

	server := netip.MustParseAddr("10.96.0.10")
	require.Len(t, got, 2, "the response with addresses and the query reach the hook")
	assert.Equal(t, dnscache.Answer{Name: "api.anthropic.com.", Addrs: []netip.Addr{netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("2001::1")},
		TTL: 42 * time.Second, HasTTL: true, NetNS: 4026532001, Inbound: true, ID: 0x7777, LocalPort: 40001, Server: server}, got[0])
	assert.Equal(t, dnscache.Answer{IsQuery: true, Name: "api.anthropic.com.", NetNS: 4026532001, ID: 0x7777, LocalPort: 40001, Server: server}, got[1],
		"a query: its own source port, the server it was sent to")

	got = nil
	only := dnsFields{name: p.f.name, qr: p.f.qr, numAnswers: p.f.numAnswers, addresses: p.f.addresses}
	dt.deliverAnswer(p.set(t, true, "api.anthropic.com.", 1, "1.2.3.4", 42), only)
	require.Len(t, got, 1)
	assert.Equal(t, dnscache.Answer{Name: "api.anthropic.com.", Addrs: []netip.Addr{netip.MustParseAddr("1.2.3.4")}}, got[0], "no other fields: the rest unknown")
}

// Another datasource with "name" at another offset, read through the shared accessor cache first,
// must not change what the hook reads.
func TestDNSAnswerHookIgnoresTheSharedAccessorCache(t *testing.T) {
	other, err := datasource.New(datasource.TypeSingle, "dns")
	require.NoError(t, err)
	for _, pad := range []string{"padding1", "padding2", "padding3"} {
		_, err = other.AddField(pad, api.Kind_String)
		require.NoError(t, err)
	}
	otherName, err := other.AddField("name", api.Kind_String)
	require.NoError(t, err)
	od, err := other.NewPacketSingle()
	require.NoError(t, err)
	defer other.Release(od)
	require.NoError(t, otherName.PutString(od, "other.example."))
	for _, et := range []utils.EventType{utils.DnsEventType, utils.DnsGatewayEventType} {
		_ = (&datasourceevent.DatasourceEvent{Datasource: other, Data: od, EventType: et}).GetDNSName()
	}

	p := newDNSPacket(t)
	var hook dnscache.Hook
	var got []dnscache.Answer
	hook.Set(func(a dnscache.Answer) { got = append(got, a) })
	dt := NewDNSGatewayTracer(nil, nil, nil, nil, &hook)
	view := p.set(t, true, "api.anthropic.com.", 1, "1.2.3.4", 42)
	view.EventType = utils.DnsGatewayEventType
	dt.deliverAnswer(view, p.f)
	require.Len(t, got, 1)
	assert.Equal(t, "api.anthropic.com.", got[0].Name)
}

func TestDNSTracerIsTheRuntimeOneOnly(t *testing.T) {
	dt := &DNSTracer{}
	cfg := config.Config{EnableSandboxPolicy: true}
	cfg.SandboxPolicyGateway.Enabled = true
	assert.False(t, dt.IsEnabled(cfg), "the gateway alone does not start the runtime DNS tracer")
	cfg.EnableNetworkTracing = true
	assert.True(t, dt.IsEnabled(cfg))
	assert.Empty(t, dnsTracerOptions(config.Config{EnableNetworkTracing: true}))
	assert.Len(t, dnsTracerOptions(config.Config{EnableRuntimeDetection: true}), 1)
}

func TestDNSGatewayTracerEnabled(t *testing.T) {
	dt := &DNSGatewayTracer{}
	cfg := config.Config{EnableSandboxPolicy: true, EnableNetworkTracing: true}
	assert.False(t, dt.IsEnabled(cfg))
	cfg.SandboxPolicyGateway.Enabled = true
	assert.True(t, dt.IsEnabled(cfg), "the gateway's DNS feed has its own tracer")
	cfg.DDns = true
	assert.False(t, dt.IsEnabled(cfg))
	assert.Equal(t, utils.DnsGatewayEventType, dt.GetEventType(), "its own key, so it does not replace the runtime DNS tracer")
}

// The socket-map fill the review reproduced hides packets only while the mount namespace filter is on.
func TestDNSGatewayTracerTurnsOffTheMntnsFilter(t *testing.T) {
	gadgetCtx := gadgetcontext.New(context.Background(), dnsImageName)
	gadgetCtx.SetVar(gadgets.FilterByMntNsName, true) // what the kube manager's PreStart does
	instance, err := noMntnsFilter().InstantiateDataOperator(gadgetCtx, nil)
	require.NoError(t, err)
	require.NoError(t, instance.(operators.PreStart).PreStart(gadgetCtx))
	v, _ := gadgetCtx.GetVar(gadgets.FilterByMntNsName)
	assert.Equal(t, false, v)
	assert.Greater(t, noMntnsFilter().Priority(), -1, "runs after the kube manager (priority -1)")

	enricher := &socketenricher.SocketEnricher{}
	dt := NewDNSGatewayTracer(nil, nil, nil, enricher, &dnscache.Hook{})
	var names []string
	for _, op := range dt.dataOperators() {
		if op != nil {
			names = append(names, op.Name())
		}
	}
	assert.Contains(t, names, "dnsGatewayNoMntnsFilter")
	assert.Contains(t, dt.dataOperators(), operators.DataOperator(enricher), "the gadget needs the enricher's BTF to load")
	for _, op := range NewDNSGatewayTracer(nil, nil, nil, nil, &dnscache.Hook{}).dataOperators() {
		_, isEnricher := op.(*socketenricher.SocketEnricher)
		assert.False(t, isEnricher, "a nil enricher is left out")
	}

	cfg := config.Config{EnableSandboxPolicy: true}
	assert.False(t, NeedsSocketEnricher(cfg))
	cfg.SandboxPolicyGateway.Enabled = true
	assert.True(t, NeedsSocketEnricher(cfg), "gateway only: trace_dns still needs the enricher to load")
}

func TestLostCountingLogger(t *testing.T) {
	hook := &dnscache.Hook{}
	l := lostCountingLogger{Logger: iglogger.DefaultLogger(), answers: hook}
	l.Warnf("reading event: lost %d samples", uint64(7))
	l.Warnf("something else %d", uint64(3))
	assert.Equal(t, uint64(7), hook.TakeLost())
	assert.Zero(t, hook.TakeLost())
}

// With the feature off nothing of the gateway's DNS tracer exists: no tracer, no second gadget, no extra fields.
func TestGatewayTracerNotCreatedWhenOff(t *testing.T) {
	hook := &dnscache.Hook{}
	off := config.Config{EnableNetworkTracing: true, EnableRuntimeDetection: true}
	assert.Nil(t, gatewayTracer(off, nil, nil, nil, nil, hook), "gateway off")
	sandboxOnly := config.Config{EnableSandboxPolicy: true}
	assert.Nil(t, gatewayTracer(sandboxOnly, nil, nil, nil, nil, hook), "sandbox policy on, gateway off")
	on := config.Config{EnableSandboxPolicy: true}
	on.SandboxPolicyGateway.Enabled = true
	assert.Nil(t, gatewayTracer(on, nil, nil, nil, nil, nil), "no hook")
	assert.NotNil(t, gatewayTracer(on, nil, nil, nil, nil, hook), "gateway on")
	assert.False(t, NeedsSocketEnricher(config.Config{EnableSandboxPolicy: true}), "no enricher for the gateway when it is off")
}
