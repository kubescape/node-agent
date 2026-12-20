package tracers

import (
	"context"
	"encoding/binary"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/cenkalti/backoff"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	gadgetcontext "github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-context"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadgets"
	iglogger "github.com/inspektor-gadget/inspektor-gadget/pkg/logger"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	ocihandler "github.com/inspektor-gadget/inspektor-gadget/pkg/operators/oci-handler"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/socketenricher"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerwatcher"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy/dnscache"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/node-agent/pkg/utils/datasourceevent"
	orasoci "oras.land/oras-go/v2/content/oci"
)

const dnsGatewayTraceName = "trace_dns_gateway"

var _ containerwatcher.TracerInterface = (*DNSGatewayTracer)(nil)

// DNSGatewayTracer runs a trace_dns instance of its own for the sandbox gateway's DNS feed.
// It attaches to every container's network namespace through the kube manager but does not
// filter by mount namespace: that filter drops packets whose socket is missing from the
// socket enricher's node-wide map, which any pod can fill to hide other pods' DNS. Packets
// are attributed by network namespace only. The enricher still runs: the gadget needs its BTF to load.
type DNSGatewayTracer struct {
	answers        *dnscache.Hook
	kubeManager    operators.DataOperator
	socketEnricher *socketenricher.SocketEnricher
	ociStore       *orasoci.ReadOnlyStore
	runtime        runtime.Runtime

	mu        sync.Mutex
	gadgetCtx *gadgetcontext.GadgetContext
	cancel    context.CancelFunc
}

// gatewayTracer returns the gateway's DNS tracer, or nil when the feature is off: then nothing of it is created.
func gatewayTracer(cfg config.Config, kubeManager operators.DataOperator, runtime runtime.Runtime, ociStore *orasoci.ReadOnlyStore,
	socketEnricher *socketenricher.SocketEnricher, answers *dnscache.Hook) *DNSGatewayTracer {
	if answers == nil || !gatewayNeedsDNS(cfg) || cfg.DDns {
		return nil
	}
	return NewDNSGatewayTracer(kubeManager, runtime, ociStore, socketEnricher, answers)
}

// NewDNSGatewayTracer returns the gateway's DNS tracer, which hands every query and answer to answers.
func NewDNSGatewayTracer(kubeManager operators.DataOperator, runtime runtime.Runtime, ociStore *orasoci.ReadOnlyStore, socketEnricher *socketenricher.SocketEnricher, answers *dnscache.Hook) *DNSGatewayTracer {
	return &DNSGatewayTracer{answers: answers, kubeManager: kubeManager, socketEnricher: socketEnricher, ociStore: ociStore, runtime: runtime}
}

// noMntnsFilter clears the mount namespace filter the kube manager turns on in its PreStart, before the eBPF operator applies it.
func noMntnsFilter() operators.DataOperator {
	return simple.New("dnsGatewayNoMntnsFilter",
		simple.OnPreStart(func(gadgetCtx operators.GadgetContext) error {
			gadgetCtx.SetVar(gadgets.FilterByMntNsName, false)
			return nil
		}), simple.WithPriority(1))
}

// lostCountingLogger passes the gadget's log through and counts the samples it reports lost.
type lostCountingLogger struct {
	iglogger.Logger
	answers *dnscache.Hook
}

func (l lostCountingLogger) Warnf(format string, params ...any) {
	if format == "reading event: lost %d samples" && len(params) == 1 {
		if n, ok := params[0].(uint64); ok {
			l.answers.ReportLost(n)
		}
	}
	l.Logger.Warnf(format, params...)
}

func (dt *DNSGatewayTracer) dataOperators() []operators.DataOperator {
	ops := []operators.DataOperator{dt.kubeManager, ocihandler.OciHandler}
	if dt.socketEnricher != nil {
		ops = append(ops, dt.socketEnricher)
	}
	return append(ops, noMntnsFilter(), newGatewayDnsOperator(), dt.eventOperator())
}

func (dt *DNSGatewayTracer) newGadgetContext(ctx context.Context) *gadgetcontext.GadgetContext {
	gadgetCtx := gadgetcontext.New(ctx, dnsImageName,
		gadgetcontext.WithDataOperators(dt.dataOperators()...),
		gadgetcontext.WithName(dnsGatewayTraceName),
		gadgetcontext.WithOrasReadonlyTarget(dt.ociStore),
		gadgetcontext.WithLogger(lostCountingLogger{Logger: iglogger.DefaultLogger(), answers: dt.answers}),
	)
	dt.mu.Lock()
	dt.gadgetCtx = gadgetCtx
	dt.mu.Unlock()
	return gadgetCtx
}

// Start runs the gadget, retrying a failed start like the DNS tracer does.
func (dt *DNSGatewayTracer) Start(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	dt.mu.Lock()
	dt.cancel = cancel
	dt.mu.Unlock()
	go func() {
		attempt := 0
		bo := backoff.WithContext(backoff.WithMaxRetries(backoff.NewExponentialBackOff(), dnsStartMaxRetries-1), ctx)
		err := backoff.RetryNotify(func() error {
			attempt++
			return dt.runtime.RunGadget(dt.newGadgetContext(ctx), nil, map[string]string{})
		}, bo, func(err error, next time.Duration) {
			logger.L().Warning("Error running gadget, retrying", helpers.String("gadget", dnsGatewayTraceName), helpers.Int("attempt", attempt), helpers.Error(err))
		})
		if err != nil {
			logger.L().Error("Error running gadget", helpers.String("gadget", dnsGatewayTraceName), helpers.Int("attempts", attempt), helpers.Error(err))
		}
	}()
	return nil
}

// Stop stops the retry loop and the running gadget.
func (dt *DNSGatewayTracer) Stop() error {
	dt.mu.Lock()
	cancel, gadgetCtx := dt.cancel, dt.gadgetCtx
	dt.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if gadgetCtx != nil {
		gadgetCtx.Cancel()
	}
	return nil
}

func (dt *DNSGatewayTracer) GetName() string { return dnsGatewayTraceName }

func (dt *DNSGatewayTracer) GetEventType() utils.EventType { return utils.DnsGatewayEventType }

// IsEnabled reports whether the sandbox gateway's DNS feed is on.
func (dt *DNSGatewayTracer) IsEnabled(cfg config.Config) bool {
	return gatewayNeedsDNS(cfg) && !cfg.DDns
}

func (dt *DNSGatewayTracer) eventOperator() operators.DataOperator {
	return simple.New(string(utils.DnsGatewayEventType),
		simple.OnInit(func(gadgetCtx operators.GadgetContext) error {
			for _, d := range gadgetCtx.GetDataSources() {
				f := lookupDNSFields(d)
				if err := d.Subscribe(func(_ datasource.DataSource, data datasource.Data) error {
					dt.deliverAnswer(&datasourceevent.DatasourceEvent{Datasource: d, Data: data, EventType: utils.DnsGatewayEventType}, f)
					return nil
				}, opPriority); err != nil {
					return err
				}
			}
			return nil
		}), simple.WithPriority(opPriority),
	)
}

// deliverAnswer hands a query or a response with addresses to the hook.
func (dt *DNSGatewayTracer) deliverAnswer(view *datasourceevent.DatasourceEvent, f dnsFields) {
	if !dt.answers.Active() {
		return
	}
	if a, ok := dnsAnswer(view, f); ok {
		dt.answers.Deliver(a)
	}
}

// NeedsSocketEnricher reports whether a DNS or network tracer needs the socket enricher; the gateway's trace_dns needs its BTF to load.
func NeedsSocketEnricher(cfg config.Config) bool {
	return cfg.EnableNetworkTracing || cfg.EnableRuntimeDetection || gatewayNeedsDNS(cfg)
}

// gatewayNeedsDNS reports whether the sandbox gateway's DNS feed is on.
func gatewayNeedsDNS(cfg config.Config) bool {
	return cfg.EnableSandboxPolicy && cfg.SandboxPolicyGateway.Enabled
}

// dnsFields are the accessors the answer hook reads; a nil one reads as unknown.
// The hook reads its own accessors: the shared accessor cache of datasourceevent.DatasourceEvent is keyed
// by event type, so another datasource's layout could be read through it.
type dnsFields struct {
	name, qr, numAnswers, addresses                                  datasource.FieldAccessor
	ttl, id, pktType, netns, srcPort, dstPort, nsVersion, nsV4, nsV6 datasource.FieldAccessor
}

func lookupDNSFields(d datasource.DataSource) dnsFields {
	return dnsFields{name: d.GetField("name"), qr: d.GetField("qr_raw"), numAnswers: d.GetField("num_answers"), addresses: d.GetField("addresses"),
		ttl: d.GetField(dnsAnswerTTLField), id: d.GetField(dnsIDRawField), pktType: d.GetField("pkt_type_raw"), netns: d.GetField("netns_id"),
		srcPort: d.GetField("src.port"), dstPort: d.GetField("dst.port"),
		nsVersion: d.GetField("nameserver.version"), nsV4: d.GetField("nameserver.addr_raw.v4"), nsV6: d.GetField("nameserver.addr_raw.v6")}
}

// pktTypeHost is the kernel's PACKET_HOST: a packet received by this host.
const pktTypeHost = 0

// dnsAnswer reads a query, or a response with A or AAAA records, and where it was seen.
func dnsAnswer(e *datasourceevent.DatasourceEvent, f dnsFields) (dnscache.Answer, bool) {
	if f.name == nil || f.qr == nil {
		return dnscache.Answer{}, false
	}
	name, _ := f.name.String(e.Data)
	response, _ := f.qr.Bool(e.Data)
	a := dnscache.Answer{Name: name, IsQuery: !response}
	if a.Name == "" {
		return dnscache.Answer{}, false
	}
	if !a.IsQuery {
		var listed string
		if f.addresses != nil {
			listed, _ = f.addresses.String(e.Data)
		}
		for _, s := range strings.Split(listed, ",") {
			if addr, err := netip.ParseAddr(s); err == nil {
				a.Addrs = append(a.Addrs, addr)
			}
		}
		var answers int32
		if f.numAnswers != nil {
			answers, _ = f.numAnswers.Int32(e.Data)
		}
		if answers == 0 || len(a.Addrs) == 0 {
			return dnscache.Answer{}, false
		}
		if f.ttl != nil {
			if v, err := f.ttl.Uint32(e.Data); err == nil {
				a.TTL, a.HasTTL = time.Duration(v)*time.Second, true
			}
		}
	}
	if v, ok := readUint(f.id, e.Data); ok {
		a.ID = uint16(v)
	}
	if v, ok := readUint(f.pktType, e.Data); ok {
		a.Inbound = v == pktTypeHost
	}
	if v, ok := readUint(f.netns, e.Data); ok {
		a.NetNS = v
	}
	// The namespace's own port: the source of what it sends, the destination of what it receives.
	port := f.dstPort
	if !a.Inbound {
		port = f.srcPort
	}
	if v, ok := readUint(port, e.Data); ok {
		a.LocalPort = uint16(v)
	}
	if version, ok := readUint(f.nsVersion, e.Data); ok {
		switch {
		case version == 4:
			if v, ok := readUint(f.nsV4, e.Data); ok {
				var b [4]byte
				binary.LittleEndian.PutUint32(b[:], uint32(v))
				a.Server = netip.AddrFrom4(b)
			}
		case version == 6 && f.nsV6 != nil:
			if v, err := f.nsV6.Bytes(e.Data); err == nil && len(v) == 16 {
				a.Server = netip.AddrFrom16([16]byte(v)).Unmap()
			}
		}
	}
	return a, true
}

// readUint reads an unsigned integer field of any width.
func readUint(acc datasource.FieldAccessor, data datasource.Data) (uint64, bool) {
	if acc == nil {
		return 0, false
	}
	switch acc.Type() {
	case api.Kind_Uint8:
		v, err := acc.Uint8(data)
		return uint64(v), err == nil
	case api.Kind_Uint16:
		v, err := acc.Uint16(data)
		return uint64(v), err == nil
	case api.Kind_Uint32:
		v, err := acc.Uint32(data)
		return uint64(v), err == nil
	case api.Kind_Uint64:
		v, err := acc.Uint64(data)
		return v, err == nil
	}
	return 0, false
}
