package tracers

import (
	"net/netip"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
	"github.com/kubescape/node-agent/pkg/utils"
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

// dnsPacket is a datasource packet with the fields the answer hook reads.
type dnsPacket struct {
	ds                        datasource.DataSource
	data                      datasource.Data
	qr, name, num, addrs, ttl datasource.FieldAccessor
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
	}{{&p.qr, "qr_raw", api.Kind_Bool}, {&p.name, "name", api.Kind_String}, {&p.num, "num_answers", api.Kind_Int32}, {&p.addrs, "addresses", api.Kind_String}, {&p.ttl, dnsAnswerTTLField, api.Kind_Uint32}} {
		*f.acc, err = ds.AddField(f.name, f.kind)
		require.NoError(t, err)
	}
	p.data, err = ds.NewPacketSingle()
	require.NoError(t, err)
	t.Cleanup(func() { ds.Release(p.data) })
	return p
}

func (p *dnsPacket) set(t *testing.T, response bool, name string, num int32, addrs string, ttl uint32) *utils.DatasourceEvent {
	t.Helper()
	require.NoError(t, p.qr.PutBool(p.data, response))
	require.NoError(t, p.name.PutString(p.data, name))
	require.NoError(t, p.num.PutInt32(p.data, num))
	require.NoError(t, p.addrs.PutString(p.data, addrs))
	require.NoError(t, p.ttl.PutUint32(p.data, ttl))
	return &utils.DatasourceEvent{Datasource: p.ds, Data: p.data, EventType: utils.DnsEventType}
}

func TestDNSAnswerHook(t *testing.T) {
	p := newDNSPacket(t)
	var hook dnscache.Hook
	var got []dnscache.Answer
	hook.Set(func(a dnscache.Answer) { got = append(got, a) })
	dt := NewDNSTracer(nil, nil, nil, nil, nil, nil, WithDNSAnswerHook(&hook, true))

	dt.deliverAnswer(p.set(t, true, "api.anthropic.com.", 2, "1.2.3.4,2001::1", 42), p.ttl)
	dt.deliverAnswer(p.set(t, false, "api.anthropic.com.", 0, "", 0), p.ttl)
	dt.deliverAnswer(p.set(t, true, "api.anthropic.com.", 1, "", 0), p.ttl) // a CNAME-only answer
	dt.deliverAnswer(p.set(t, true, "nothing.example.", 0, "", 0), p.ttl)

	require.Len(t, got, 1, "only the response with addresses reaches the hook")
	assert.Equal(t, dnscache.Answer{Name: "api.anthropic.com.", Addrs: []netip.Addr{netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("2001::1")}, TTL: 42 * time.Second, HasTTL: true}, got[0])

	got = nil
	dt.deliverAnswer(p.set(t, true, "api.anthropic.com.", 1, "1.2.3.4", 42), nil)
	require.Len(t, got, 1)
	assert.False(t, got[0].HasTTL, "no answer_ttl field: the TTL is unknown")
}

func TestDNSTracerEnabledForGateway(t *testing.T) {
	dt := &DNSTracer{}
	cfg := config.Config{EnableSandboxPolicy: true}
	assert.False(t, dt.IsEnabled(cfg))
	cfg.SandboxPolicyGateway.Enabled = true
	assert.True(t, dt.IsEnabled(cfg), "the gateway's DNS feed needs the tracer")
	cfg.DDns = true
	assert.False(t, dt.IsEnabled(cfg))

	queued := NewDNSTracer(nil, nil, nil, nil, nil, nil, WithDNSAnswerHook(&dnscache.Hook{}, true))
	hookOnly := NewDNSTracer(nil, nil, nil, nil, nil, nil, WithDNSAnswerHook(&dnscache.Hook{}, false))
	assert.False(t, queued.noQueue)
	assert.True(t, hookOnly.noQueue)
}
