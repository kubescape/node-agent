package igbackend

import (
	"context"
	"fmt"
	netpolicy "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/policy"
	"net/netip"
	"strings"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/operators/simple"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/protocols"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/ebpf/gadgets/common/enforcement"
	netruntime "github.com/kubescape/node-agent/pkg/ebpf/gadgets/enforce_network/runtime"
	"github.com/kubescape/node-agent/pkg/sandboxpolicy"
	"oras.land/oras-go/v2"
)

// NewNativeNetworkEngine uses an already initialized runtime, like
// NewNativePrivilegeEngine. Each Start is one node-wide instance. Network
// verdicts are logged and reported, like privilege verdicts.
func NewNativeNetworkEngine(rt runtime.Runtime, kube operators.DataOperator, store oras.ReadOnlyTarget, image string, report SectionReporter) (NetworkEngine, error) {
	engine, err := newNativeNodeEngine(rt, kube, store, image, sandboxpolicy.SectionNetwork, report)
	if err != nil {
		return nil, err
	}
	engine.canary = newSectionCanary(sandboxpolicy.SectionNetwork, netruntime.Programs)
	return &nativeNetworkEngine{engine}, nil
}

type nativeNetworkEngine struct{ nativeNodeEngine }

func (e *nativeNetworkEngine) Start(ctx context.Context, id string, config netruntime.Config) (NodeInstance, error) {
	instance := &nativeNodeInstance{manager: e.manager, id: id, section: "network", revision: config.Policy.Generation, faults: true}
	instance.remember(config.Policy.Generation, config.Policy.RuleNames, config.Policy.Origins, config.Policy.DefaultOrigins, config.Policy.ListenDefaultOrigins, 0)
	events := simple.New("sandbox-network-verdict", simple.WithPriority(100), simple.OnInit(func(gc operators.GadgetContext) error {
		ds := gc.GetDataSources()["verdict"]
		if ds == nil {
			return fmt.Errorf("missing network verdict datasource")
		}
		var err error
		instance.gc, instance.pinPrefix = gc, netruntime.MapPrefix
		instance.bindings, err = netruntime.GetBindings(gc)
		if err != nil {
			return err
		}
		publish, err := netruntime.GetPublisher(gc)
		if err != nil {
			return err
		}
		instance.publish = func(slot uint32, compiled any) error {
			c, ok := compiled.(netpolicy.Compiled)
			if !ok {
				return fmt.Errorf("a network publication holds a compiled network policy")
			}
			instance.remember(c.Generation, c.RuleNames, c.Origins, c.DefaultOrigins, c.ListenDefaultOrigins, slot)
			if err := publish(slot, c); err != nil {
				instance.forgetTable(c.Generation)
				return err
			}
			instance.published(slot, c.Generation)
			return nil
		}
		common, err := newVerdictFields(ds)
		if err != nil {
			return err
		}
		addr, port, version := ds.GetField("dst.addr_raw"), ds.GetField("dst.port"), ds.GetField("dst.version")
		proto, protoRaw := ds.GetField("dst.proto"), ds.GetField("dst.proto_raw")
		lAddr, lPort, lVersion := ds.GetField("local.addr_raw"), ds.GetField("local.port"), ds.GetField("local.version")
		lProto, lProtoRaw := ds.GetField("local.proto"), ds.GetField("local.proto_raw")
		return ds.Subscribe(func(ds datasource.DataSource, data datasource.Data) error {
			v, hook := common.read(data, sandboxpolicy.SectionNetwork, instance.ids)
			t := destination(data, addr, port, version, proto, protoRaw)
			t.Hook = enumName(hook, "NET_HOOK_")
			if listenHooks[t.Hook] {
				l := destination(data, lAddr, lPort, lVersion, lProto, lProtoRaw)
				t = sandboxpolicy.NetworkTarget{Hook: t.Hook, LocalAddr: l.Addr, LocalPort: l.Port, Proto: l.Proto, Version: l.Version}
			}
			if t.Hook == hookFault {
				// No destination: the event's port and protocol are zero.
				t = sandboxpolicy.NetworkTarget{Hook: hookFault, Fault: asFault(&v, 0, true)} // structural only
			}
			if origins, ok := instance.defaultOrigins(v, listenHooks[t.Hook]); ok {
				v.Origins = origins
			}
			logger.L().Info("sandbox network verdict",
				helpers.String("rule", v.Rule), helpers.String("origin", strings.Join(v.Origins, ",")),
				helpers.String("mode", string(v.Mode)), helpers.String("wouldDeny", fmt.Sprint(v.WouldDeny)), helpers.String("reason", v.Reason),
				helpers.Int("slot", int(v.Slot)), helpers.Int("pid", int(v.PID)), helpers.String("cgroup", fmt.Sprint(v.CgroupID)),
				helpers.String("generation", fmt.Sprint(v.Generation)), helpers.String("comm", v.Comm), helpers.String("hook", t.Hook),
				helpers.String("dst", t.Addr), helpers.Int("port", int(t.Port)),
				helpers.String("local", t.LocalAddr), helpers.Int("localPort", int(t.LocalPort)), helpers.String("proto", t.Proto))
			if e.report != nil {
				e.report(sandboxpolicy.NewNetworkVerdictEvent(v, sandboxpolicy.Binding{}, t))
			}
			return nil // Reporting never changes enforcement.
		}, 100)
	}))
	if err := e.start(ctx, id, nil, []operators.DataOperator{netruntime.New(), events}, netruntime.WithConfig(config)); err != nil {
		return nil, enforcement.AsAttachCapacity(err, netruntime.Programs)
	}
	e.proveHooks(instance)
	return instance, nil
}

// listenHooks are the hooks whose verdict carries the local address.
var listenHooks = map[string]bool{"socket_bind": true, "socket_listen": true, "socket_accept": true}

// destination decodes an endpoint (dst or local) of a verdict. A field the gadget does
// not have stays empty; Addr is "" when the address is unknown.
func destination(data datasource.Data, addr, port, version, proto, protoRaw datasource.FieldAccessor) sandboxpolicy.NetworkTarget {
	var t sandboxpolicy.NetworkTarget
	if port != nil {
		t.Port, _ = port.Uint16(data)
	}
	if proto != nil {
		t.Proto, _ = proto.String(data)
	}
	// Without IG's formatter the name field is empty: name the number. An
	// unknown number stays empty.
	if t.Proto == "" && protoRaw != nil {
		if n, err := protoRaw.Uint16(data); err == nil {
			t.Proto, _ = protocols.GetProtocolNameByNumber(int(n))
		}
	}
	if addr == nil || version == nil {
		return t
	}
	raw := addr.Get(data)
	t.Version, _ = version.Uint8(data)
	switch {
	case t.Version == 4 && len(raw) >= 4:
		t.Addr = netip.AddrFrom4([4]byte(raw[:4])).String()
	case t.Version == 6 && len(raw) >= 16:
		t.Addr = netip.AddrFrom16([16]byte(raw[:16])).String()
	}
	return t
}
