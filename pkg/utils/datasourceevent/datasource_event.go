// Package datasourceevent holds DatasourceEvent, the event type the tracers
// build from an Inspektor Gadget datasource record. It is not in package utils,
// so utils does not import the Inspektor Gadget datasource, gadgets and
// gadget-service packages.
package datasourceevent

import (
	"errors"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadgets"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/utils/syscalls"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/consts"
)

var (
	// fieldCaches maps an EventType to a *sync.Map of fieldName ->
	// datasource.FieldAccessor, and backs getFieldAccessor.
	//
	// Note the key: accessors are cached per *event type*, so two datasources
	// sharing an event type share one cache and can be handed each other's
	// accessors. A FieldAccessor decodes at a fixed offset in the layout of the
	// datasource that produced it, so that is safe only while one tracer is
	// registered per event type -- which is what RegisterTracer's map assignment
	// enforces today. Reads that must not depend on that invariant should use
	// localFieldAccessor; see accessorCaches below.
	fieldCaches = sync.Map{}

	// accessorCaches maps a datasource.DataSource to a *sync.Map of
	// fieldName -> datasource.FieldAccessor, storing nil for fields the
	// datasource does not expose.
	//
	// Keyed by datasource instance rather than by EventType (as fieldCaches is)
	// because a FieldAccessor is only valid against the datasource that produced
	// it: it decodes at a fixed offset in that datasource's layout. An
	// EventType-keyed cache serves accessors across datasources sharing an event
	// type, so reading through one would decode another datasource's data at the
	// wrong offset -- returning garbage, or panicking inside Inspektor Gadget's
	// fieldAccessor.Get. Checking presence first is not sufficient protection,
	// because it only rules out the case where this datasource lacks the field;
	// when two datasources both expose it, presence passes and the cached
	// accessor still belongs to the other one.
	//
	// Misses are cached too. Fields that are absent by design (tty_major on an
	// older gadget) are looked up on every single event, and caching spares each
	// one an RLock and a map lookup. It also keeps the cost flat if the IG
	// replace directive in go.mod is ever retargeted at a version whose GetField
	// falls back to a case-insensitive scan over all fields on a miss, as
	// upstream's does.
	//
	// Bounded by the number of tracers (~19), all long-lived.
	accessorCaches = sync.Map{}
)

type DatasourceEvent struct {
	Data            datasource.Data
	Datasource      datasource.DataSource
	Direction       consts.NetworkDirection
	EventType       utils.EventType
	FullPathTracing bool
	Internal        bool
	// RuleOnly marks an event that only the rule manager may consume; see
	// RuleOnlyEvent. Set by the DNS tracer on forwarded queries and error
	// responses.
	RuleOnly bool
	Request  *http.Request
	Response *http.Response
	Syscall  string
	extra    any
}

var _ utils.BpfEvent = (*DatasourceEvent)(nil)
var _ utils.CapabilitiesEvent = (*DatasourceEvent)(nil)
var _ utils.DNSEvent = (*DatasourceEvent)(nil)
var _ utils.ExecEvent = (*DatasourceEvent)(nil)
var _ utils.ExitEvent = (*DatasourceEvent)(nil)
var _ utils.ForkEvent = (*DatasourceEvent)(nil)
var _ utils.HttpEvent = (*DatasourceEvent)(nil)
var _ utils.HttpRawEvent = (*DatasourceEvent)(nil)
var _ utils.IOUring = (*DatasourceEvent)(nil)
var _ utils.KmodEvent = (*DatasourceEvent)(nil)
var _ utils.LinkEvent = (*DatasourceEvent)(nil)
var _ utils.NetworkEvent = (*DatasourceEvent)(nil)
var _ utils.OpenEvent = (*DatasourceEvent)(nil)
var _ utils.SshEvent = (*DatasourceEvent)(nil)
var _ utils.SyscallEvent = (*DatasourceEvent)(nil)
var _ utils.UnshareEvent = (*DatasourceEvent)(nil)

var errFieldNotFound = errors.New("field not found")

type nullFieldAccessor struct{}

func (n *nullFieldAccessor) Name() string                                 { return "" }
func (n *nullFieldAccessor) FullName() string                             { return "" }
func (n *nullFieldAccessor) Size() uint32                                 { return 0 }
func (n *nullFieldAccessor) Get(data datasource.Data) []byte              { return nil }
func (n *nullFieldAccessor) Set(data datasource.Data, value []byte) error { return nil }
func (n *nullFieldAccessor) IsRequested() bool                            { return false }
func (n *nullFieldAccessor) AddSubField(name string, kind api.Kind, opts ...datasource.FieldOption) (datasource.FieldAccessor, error) {
	return nil, errFieldNotFound
}
func (n *nullFieldAccessor) GetSubFieldsWithTag(tag ...string) []datasource.FieldAccessor { return nil }
func (n *nullFieldAccessor) Parent() datasource.FieldAccessor                             { return nil }
func (n *nullFieldAccessor) SubFields() []datasource.FieldAccessor                        { return nil }
func (n *nullFieldAccessor) SetHidden(hidden bool, recurse bool)                          {}
func (n *nullFieldAccessor) Type() api.Kind                                               { return api.Kind_Invalid }
func (n *nullFieldAccessor) Flags() uint32                                                { return 0 }
func (n *nullFieldAccessor) Tags() []string                                               { return nil }
func (n *nullFieldAccessor) AddTags(tags ...string)                                       {}
func (n *nullFieldAccessor) HasAllTagsOf(tags ...string) bool                             { return false }
func (n *nullFieldAccessor) HasAnyTagsOf(tags ...string) bool                             { return false }
func (n *nullFieldAccessor) Annotations() map[string]string                               { return nil }
func (n *nullFieldAccessor) AddAnnotation(key, value string)                              {}
func (n *nullFieldAccessor) RemoveReference(recurse bool)                                 {}
func (n *nullFieldAccessor) Rename(string) error                                          { return errFieldNotFound }

func (n *nullFieldAccessor) Uint8(datasource.Data) (uint8, error)     { return 0, errFieldNotFound }
func (n *nullFieldAccessor) Uint16(datasource.Data) (uint16, error)   { return 0, errFieldNotFound }
func (n *nullFieldAccessor) Uint32(datasource.Data) (uint32, error)   { return 0, errFieldNotFound }
func (n *nullFieldAccessor) Uint64(datasource.Data) (uint64, error)   { return 0, errFieldNotFound }
func (n *nullFieldAccessor) Int8(datasource.Data) (int8, error)       { return 0, errFieldNotFound }
func (n *nullFieldAccessor) Int16(datasource.Data) (int16, error)     { return 0, errFieldNotFound }
func (n *nullFieldAccessor) Int32(datasource.Data) (int32, error)     { return 0, errFieldNotFound }
func (n *nullFieldAccessor) Int64(datasource.Data) (int64, error)     { return 0, errFieldNotFound }
func (n *nullFieldAccessor) Float32(datasource.Data) (float32, error) { return 0, errFieldNotFound }
func (n *nullFieldAccessor) Float64(datasource.Data) (float64, error) { return 0, errFieldNotFound }
func (n *nullFieldAccessor) String(datasource.Data) (string, error)   { return "", errFieldNotFound }
func (n *nullFieldAccessor) Bytes(datasource.Data) ([]byte, error)    { return nil, errFieldNotFound }
func (n *nullFieldAccessor) Bool(datasource.Data) (bool, error)       { return false, errFieldNotFound }

func (n *nullFieldAccessor) Uint8Array(datasource.Data) ([]uint8, error) {
	return nil, errFieldNotFound
}
func (n *nullFieldAccessor) Uint16Array(datasource.Data) ([]uint16, error) {
	return nil, errFieldNotFound
}
func (n *nullFieldAccessor) Uint32Array(datasource.Data) ([]uint32, error) {
	return nil, errFieldNotFound
}
func (n *nullFieldAccessor) Uint64Array(datasource.Data) ([]uint64, error) {
	return nil, errFieldNotFound
}
func (n *nullFieldAccessor) Int8Array(datasource.Data) ([]int8, error) { return nil, errFieldNotFound }
func (n *nullFieldAccessor) Int16Array(datasource.Data) ([]int16, error) {
	return nil, errFieldNotFound
}
func (n *nullFieldAccessor) Int32Array(datasource.Data) ([]int32, error) {
	return nil, errFieldNotFound
}
func (n *nullFieldAccessor) Int64Array(datasource.Data) ([]int64, error) {
	return nil, errFieldNotFound
}
func (n *nullFieldAccessor) Float32Array(datasource.Data) ([]float32, error) {
	return nil, errFieldNotFound
}
func (n *nullFieldAccessor) Float64Array(datasource.Data) ([]float64, error) {
	return nil, errFieldNotFound
}

func (n *nullFieldAccessor) PutUint8(datasource.Data, uint8) error     { return errFieldNotFound }
func (n *nullFieldAccessor) PutUint16(datasource.Data, uint16) error   { return errFieldNotFound }
func (n *nullFieldAccessor) PutUint32(datasource.Data, uint32) error   { return errFieldNotFound }
func (n *nullFieldAccessor) PutUint64(datasource.Data, uint64) error   { return errFieldNotFound }
func (n *nullFieldAccessor) PutInt8(datasource.Data, int8) error       { return errFieldNotFound }
func (n *nullFieldAccessor) PutInt16(datasource.Data, int16) error     { return errFieldNotFound }
func (n *nullFieldAccessor) PutInt32(datasource.Data, int32) error     { return errFieldNotFound }
func (n *nullFieldAccessor) PutInt64(datasource.Data, int64) error     { return errFieldNotFound }
func (n *nullFieldAccessor) PutFloat32(datasource.Data, float32) error { return errFieldNotFound }
func (n *nullFieldAccessor) PutFloat64(datasource.Data, float64) error { return errFieldNotFound }
func (n *nullFieldAccessor) PutString(datasource.Data, string) error   { return errFieldNotFound }
func (n *nullFieldAccessor) PutBytes(datasource.Data, []byte) error    { return errFieldNotFound }
func (n *nullFieldAccessor) PutBool(datasource.Data, bool) error       { return errFieldNotFound }

var missingFieldAccessor datasource.FieldAccessor = &nullFieldAccessor{}

func (e *DatasourceEvent) getFieldAccessor(fieldName string) datasource.FieldAccessor {
	if e == nil {
		return missingFieldAccessor
	}

	cacheVal, ok := fieldCaches.Load(e.EventType)
	if !ok {
		cacheVal, _ = fieldCaches.LoadOrStore(e.EventType, &sync.Map{})
	}

	m, ok := cacheVal.(*sync.Map)
	if !ok {
		return missingFieldAccessor
	}

	accessor, ok := m.Load(fieldName)
	if !ok {
		if e.Datasource == nil {
			return missingFieldAccessor
		}
		field := e.Datasource.GetField(fieldName)
		if field == nil {
			logger.L().Warning("field not found", helpers.String("field", fieldName), helpers.String("eventType", string(e.EventType)))
			// Don't cache nil results - another data source may have this field
			return missingFieldAccessor
		}
		accessor, _ = m.LoadOrStore(fieldName, field)
	}

	// Handle case where field doesn't exist
	if accessor == nil {
		return missingFieldAccessor
	}

	res, ok := accessor.(datasource.FieldAccessor)
	if !ok {
		return missingFieldAccessor
	}

	return res
}

// FieldPresent reports whether the underlying datasource exposes the named
// field. name is a datasource field name (snake_case), not a CEL field name.
//
// This is how "the gadget running on this agent does not emit this signal" is
// distinguished from "the signal's value is zero". It never logs: an absent
// field is an expected, per-event condition.
func (e *DatasourceEvent) FieldPresent(name string) bool {
	return e.localFieldAccessor(name) != nil
}

// localFieldAccessor returns the accessor for name on *this event's* datasource,
// or nil when that datasource does not expose the field. Unlike
// getFieldAccessor it never returns an accessor belonging to a different
// datasource, and it never logs -- an absent field is an expected, per-event
// condition. See accessorCaches for why the distinction matters.
func (e *DatasourceEvent) localFieldAccessor(name string) datasource.FieldAccessor {
	if e == nil || e.Datasource == nil {
		return nil
	}

	cacheVal, ok := accessorCaches.Load(e.Datasource)
	if !ok {
		cacheVal, _ = accessorCaches.LoadOrStore(e.Datasource, &sync.Map{})
	}

	m, ok := cacheVal.(*sync.Map)
	if !ok {
		return nil
	}

	if cached, ok := m.Load(name); ok {
		accessor, _ := cached.(datasource.FieldAccessor)
		return accessor
	}

	// GetField returns nil for an absent field; storing that nil caches the miss.
	field := e.Datasource.GetField(name)
	m.Store(name, field)
	return field
}

func (e *DatasourceEvent) GetAddresses() []string {
	addresses, _ := e.getFieldAccessor("addresses").String(e.Data)
	if addresses == "" {
		return nil
	}
	return strings.Split(addresses, ",")
}

func (e *DatasourceEvent) GetArgs() []string {
	args, _ := e.getFieldAccessor("args").String(e.Data)
	return utils.SplitExecArgs(args)
}

func (e *DatasourceEvent) GetAttrSize() uint32 {
	attrSize, _ := e.getFieldAccessor("attr_size").Uint32(e.Data)
	return attrSize
}

func (e *DatasourceEvent) GetBuf() []byte {
	buf, _ := e.getFieldAccessor("buf").Bytes(e.Data)
	return buf
}

func (e *DatasourceEvent) GetBufLen() uint16 {
	bufLen, err := e.getFieldAccessor("buf_len").Uint16(e.Data)
	if err != nil {
		return 0
	}
	return bufLen
}

func (e *DatasourceEvent) GetCapability() string {
	capability, _ := e.getFieldAccessor("cap").String(e.Data)
	return capability
}

func (e *DatasourceEvent) GetCmd() uint32 {
	cmd, _ := e.getFieldAccessor("cmd").Uint32(e.Data)
	return cmd
}

func (e *DatasourceEvent) GetComm() string {
	switch e.EventType {
	case utils.SyscallEventType:
		// FIXME this is a temporary workaround until the gadget has proc enrichment
		container := e.GetContainer()
		return container
	default:
		commValue, _ := e.getFieldAccessor("proc.comm").String(e.Data)
		return commValue
	}
}

func (e *DatasourceEvent) GetContainer() string {
	containerName, _ := e.getFieldAccessor("k8s.containerName").String(e.Data)
	return containerName
}

func (e *DatasourceEvent) GetContainerID() string {
	containerId, _ := e.getFieldAccessor("runtime.containerId").String(e.Data)
	return containerId
}

func (e *DatasourceEvent) GetContainerImage() string {
	containerImageName, _ := e.getFieldAccessor("runtime.containerImageName").String(e.Data)
	return containerImageName
}

func (e *DatasourceEvent) GetContainerImageDigest() string {
	containerImageDigest, _ := e.getFieldAccessor("runtime.containerImageDigest").String(e.Data)
	return containerImageDigest
}

func (e *DatasourceEvent) GetCwd() string {
	cwd, _ := e.getFieldAccessor("cwd").String(e.Data)
	return cwd
}

func (e *DatasourceEvent) GetDirection() consts.NetworkDirection {
	if e.Direction == "" && e.EventType == utils.NetworkEventType {
		return utils.DirectionFromPktType(e.GetPktType())
	}
	return e.Direction
}

func (e *DatasourceEvent) GetDNSName() string {
	dnsName, _ := e.getFieldAccessor("name").String(e.Data)
	return dnsName
}

func (e *DatasourceEvent) GetDstEndpoint() types.L4Endpoint {
	kind, _ := e.getFieldAccessor("endpoint.k8s.kind").String(e.Data)
	name, _ := e.getFieldAccessor("endpoint.k8s.name").String(e.Data)
	namespace, _ := e.getFieldAccessor("endpoint.k8s.namespace").String(e.Data)
	podLabels, _ := e.getFieldAccessor("endpoint.k8s.labels").String(e.Data)
	version, _ := e.getFieldAccessor("endpoint.version").Uint8(e.Data)
	var addr string
	if version == 6 {
		raw, _ := e.getFieldAccessor("endpoint.addr_raw.v6").Bytes(e.Data)
		addr = utils.RawIPv6ToString(raw)
	} else {
		raw, _ := e.getFieldAccessor("endpoint.addr_raw.v4").Uint32(e.Data)
		addr = utils.RawIPv4ToString(raw)
	}
	port, _ := e.getFieldAccessor("endpoint.port").Uint16(e.Data)
	proto, _ := e.getFieldAccessor("endpoint.proto_raw").Uint16(e.Data)
	return types.L4Endpoint{
		Addr:      addr,
		Version:   version,
		Namespace: namespace,
		Name:      name,
		Kind:      types.EndpointKind(kind),
		PodLabels: utils.ParseStringToMap(podLabels),
		Port:      port,
		Proto:     proto,
	}
}

func (e *DatasourceEvent) GetDstIP() string {
	version, _ := e.getFieldAccessor("dst.version").Uint8(e.Data)
	switch version {
	case 4:
		daddr, _ := e.getFieldAccessor("dst.addr_raw.v4").Uint32(e.Data)
		return utils.RawIPv4ToString(daddr)
	case 6:
		daddr, _ := e.getFieldAccessor("dst.addr_raw.v6").Bytes(e.Data)
		return utils.RawIPv6ToString(daddr)
	}
	return ""
}

func (e *DatasourceEvent) GetDstPort() uint16 {
	switch e.EventType {
	case utils.NetworkEventType:
		port, _ := e.getFieldAccessor("endpoint.port").Uint16(e.Data)
		return port
	case utils.DnsEventType, utils.HTTPEventType, utils.SSHEventType:
		port, _ := e.getFieldAccessor("dst.port").Uint16(e.Data)
		return port
	default:
		logger.L().Warning("GetDstPort not implemented for event type", helpers.String("eventType", string(e.EventType)))
		return 0
	}
}

func (e *DatasourceEvent) GetEcsAvailabilityZone() string {
	availabilityZone, _ := e.getFieldAccessor("ecs.availabilityZone").String(e.Data)
	return availabilityZone
}

func (e *DatasourceEvent) GetEcsClusterARN() string {
	clusterARN, _ := e.getFieldAccessor("ecs.clusterARN").String(e.Data)
	return clusterARN
}

func (e *DatasourceEvent) GetEcsClusterName() string {
	clusterName, _ := e.getFieldAccessor("ecs.clusterName").String(e.Data)
	return clusterName
}

func (e *DatasourceEvent) GetEcsContainerARN() string {
	containerARN, _ := e.getFieldAccessor("ecs.containerARN").String(e.Data)
	return containerARN
}

func (e *DatasourceEvent) GetEcsContainerInstance() string {
	containerInstance, _ := e.getFieldAccessor("ecs.containerInstance").String(e.Data)
	return containerInstance
}

func (e *DatasourceEvent) GetEcsContainerName() string {
	containerName, _ := e.getFieldAccessor("ecs.containerName").String(e.Data)
	return containerName
}

func (e *DatasourceEvent) GetEcsLaunchType() string {
	launchType, _ := e.getFieldAccessor("ecs.launchType").String(e.Data)
	return launchType
}

func (e *DatasourceEvent) GetEcsServiceName() string {
	serviceName, _ := e.getFieldAccessor("ecs.serviceName").String(e.Data)
	return serviceName
}

func (e *DatasourceEvent) GetEcsTaskARN() string {
	taskARN, _ := e.getFieldAccessor("ecs.taskARN").String(e.Data)
	return taskARN
}

func (e *DatasourceEvent) GetEcsTaskDefinitionARN() string {
	taskDefARN, _ := e.getFieldAccessor("ecs.taskDefinitionARN").String(e.Data)
	return taskDefARN
}

func (e *DatasourceEvent) GetEcsTaskFamily() string {
	taskFamily, _ := e.getFieldAccessor("ecs.taskFamily").String(e.Data)
	return taskFamily
}

func (e *DatasourceEvent) GetError() int64 {
	errVal, _ := e.getFieldAccessor("error_raw").Int32(e.Data)
	return int64(errVal)
}

// GetEventType returns the event type the tracer set.
func (e *DatasourceEvent) GetEventType() utils.EventType {
	return e.EventType
}

func (e *DatasourceEvent) GetExePath() string {
	if e.EventType == utils.OpenEventType {
		// trace_open images built before the field existed lack it: report
		// "" (unknown) without logging, like GetNsPID.
		acc := e.localFieldAccessor("exepath")
		if acc == nil {
			return ""
		}
		exepath, _ := acc.String(e.Data)
		return utils.NormalizePath(exepath)
	}
	exepath, _ := e.getFieldAccessor("exepath").String(e.Data)
	return utils.NormalizePath(exepath)
}

// GetFile returns the file the kernel executed (d_path of bprm->file): the
// symlink-resolved path of the binary or, for a shebang script, the script.
func (e *DatasourceEvent) GetFile() string {
	file, _ := e.getFieldAccessor("file").String(e.Data)
	return utils.NormalizePath(file)
}

func (e *DatasourceEvent) GetParentExePath() string {
	exepath, _ := e.getFieldAccessor("parent_exepath").String(e.Data)
	return utils.NormalizePath(exepath)
}

func (e *DatasourceEvent) GetExitCode() uint32 {
	exitCode, _ := e.getFieldAccessor("exit_code").Uint32(e.Data)
	return exitCode
}

func (e *DatasourceEvent) GetExtra() any {
	return e.extra
}

func (e *DatasourceEvent) GetFlags() []string {
	switch e.EventType {
	case utils.IoUringEventType:
		flags, _ := e.getFieldAccessor("flags").Uint32(e.Data)
		if flags == 0 {
			return nil
		}
		return []string{strconv.FormatUint(uint64(flags), 10)}
	default:
		flags, _ := e.getFieldAccessor("flags_raw").Int32(e.Data)
		return utils.DecodeOpenFlags(flags)
	}
}

func (e *DatasourceEvent) GetFlagsRaw() uint32 {
	switch e.EventType {
	case utils.IoUringEventType:
		flags, _ := e.getFieldAccessor("flags").Uint32(e.Data)
		return flags
	default:
		flags, _ := e.getFieldAccessor("flags_raw").Int32(e.Data)
		return uint32(flags)
	}
}

func (e *DatasourceEvent) GetFullPath() string {
	fpath, _ := e.getFieldAccessor("fpath").String(e.Data)
	// For successful opens (GetError() == 0), the gadget-resolved fpath is post-resolution
	// (following symlinks to their canonical targets). Prefer it whenever it is a valid full path.
	if utils.IsResolvedFullPath(fpath) && e.GetError() == 0 {
		return utils.NormalizePath(fpath)
	}

	raw, _ := e.getFieldAccessor("fname").String(e.Data)
	if utils.IsResolvedFullPath(raw) || e.EventType != utils.OpenEventType {
		return utils.NormalizePath(raw)
	}

	// Relative/empty open the gadget could not walk (failed openat has no fd
	// to resolve in-kernel): resolve in userspace via procfs so profile AND
	// rule evaluation see the true absolute path. If procfs resolution fails,
	// fall back to normalizing the raw argument as a best effort.
	// Use the syscall thread ID (proc.tid) rather than thread-group PID since
	// fd tables and cwd can be unshared per task and the leader may have exited.
	tid := uint32(e.getTid())
	if tid == 0 {
		tid = e.GetPID()
	}
	fd, _ := e.getFieldAccessor("fd").Uint32(e.Data)
	dirfd := utils.AT_FDCWD
	if acc := e.localFieldAccessor("dfd"); acc != nil {
		if d, err := acc.Int32(e.Data); err == nil {
			dirfd = d
		}
	} else if acc := e.localFieldAccessor("dirfd"); acc != nil {
		if d, err := acc.Int32(e.Data); err == nil {
			dirfd = d
		}
	}
	if resolved := utils.ResolveOpenPathProc(tid, fd, e.GetError() == 0, raw, dirfd); resolved != "" {
		return utils.NormalizePath(resolved)
	}
	// When dirfd is AT_FDCWD, cwd is guaranteed to be a directory; if procfs resolution
	// was unavailable (e.g. short-lived process exited), a gadget-resolved absolute fpath is safe.
	if dirfd == utils.AT_FDCWD && utils.IsResolvedFullPath(fpath) {
		return utils.NormalizePath(fpath)
	}
	return utils.NormalizePath(raw)
}

func (e *DatasourceEvent) GetGid() *uint32 {
	switch e.EventType {
	case utils.SyscallEventType:
		// FIXME this is a temporary workaround until the gadget has proc enrichment
		return nil
	default:
		gid, _ := e.getFieldAccessor("proc.creds.gid").Uint32(e.Data)
		return &gid
	}
}

// GetGroupDead reports whether the exit gadget saw the last live thread of the
// group exit. A gadget without the field reports false, so callers keep the
// process's state rather than retiring it while other threads may still run.
func (e *DatasourceEvent) GetGroupDead() bool {
	accessor := e.localFieldAccessor("exit_group_dead")
	if accessor == nil {
		return false
	}
	groupDead, _ := accessor.Bool(e.Data)
	return groupDead
}

// GetHasTTY reports whether the process has a controlling terminal.
//
// It prefers the device number, which is unambiguous, and falls back to the
// raw per-driver index, where 0 means both /dev/pts/0 and "no terminal" -- so on
// a gadget that emits only the index this under-reports rather than
// over-reports. The preference order is what lets the field become accurate with
// no code change once the gadget emits tty_major.
//
// Reads go through localFieldAccessor, not getFieldAccessor, so an accessor from
// another datasource sharing this EventType can never decode this event's data.
func (e *DatasourceEvent) GetHasTTY() bool {
	if accessor := e.localFieldAccessor("tty_major"); accessor != nil {
		major, _ := accessor.Uint32(e.Data)
		return major != 0
	}
	if accessor := e.localFieldAccessor("tty"); accessor != nil {
		idx, _ := accessor.Int32(e.Data)
		return idx != 0
	}
	return false
}

func (e *DatasourceEvent) GetHostNetwork() bool {
	hostNetwork, _ := e.getFieldAccessor("k8s.hostnetwork").Bool(e.Data)
	return hostNetwork
}

func (e *DatasourceEvent) GetIdentifier() string {
	identifier, _ := e.getFieldAccessor("identifier").String(e.Data)
	return identifier
}

func (e *DatasourceEvent) GetInternal() bool {
	return e.Internal
}

func (e *DatasourceEvent) GetModule() string {
	module, _ := e.getFieldAccessor("module").String(e.Data)
	return module
}

func (e *DatasourceEvent) GetMountNsID() uint64 {
	switch e.EventType {
	case utils.SyscallEventType:
		// FIXME this is a temporary workaround until the gadget has proc enrichment
		return 0
	default:
		mountNsID, _ := e.getFieldAccessor("proc.mntns_id").Uint64(e.Data)
		return mountNsID
	}
}

func (e *DatasourceEvent) GetNamespace() string {
	namespace, _ := e.getFieldAccessor("k8s.namespace").String(e.Data)
	return namespace
}

func (e *DatasourceEvent) GetNewPath() string {
	newPath, _ := e.getFieldAccessor("newpath").String(e.Data)
	return utils.NormalizePath(newPath)
}

func (e *DatasourceEvent) GetNumAnswers() int {
	numAnswers, _ := e.getFieldAccessor("num_answers").Int32(e.Data)
	return int(numAnswers)
}

func (e *DatasourceEvent) GetOldPath() string {
	oldPath, _ := e.getFieldAccessor("oldpath").String(e.Data)
	return utils.NormalizePath(oldPath)
}

// GetNsPID returns the namespaced thread group ID that trace_open records at
// event time. It is 0 for other event types and for a gadget image without
// the field, so a rule never mistakes missing data for the process's own PID.
func (e *DatasourceEvent) GetNsPID() uint32 {
	if e.EventType != utils.OpenEventType {
		return 0
	}
	acc := e.localFieldAccessor("nspid")
	if acc == nil {
		return 0
	}
	nsPid, _ := acc.Uint32(e.Data)
	return nsPid
}

func (e *DatasourceEvent) GetOpcode() int {
	opcode, _ := e.getFieldAccessor("opcode").Int32(e.Data)
	return int(opcode)
}

func (e *DatasourceEvent) GetOtherIp() string {
	switch e.EventType {
	case utils.HTTPEventType:
		if e.Direction == consts.Inbound {
			return e.GetSrcIP()
		}
		return e.GetDstIP()
	default:
		logger.L().Warning("GetOtherIp not implemented for event type", helpers.String("eventType", string(e.EventType)))
		return ""
	}
}

func (e *DatasourceEvent) GetPath() string {
	if e.FullPathTracing {
		return e.GetFullPath()
	}
	path, _ := e.getFieldAccessor("fname").String(e.Data)
	return utils.NormalizePath(path)
}

func (e *DatasourceEvent) GetPcomm() string {
	switch e.EventType {
	case utils.SyscallEventType:
		// FIXME this is a temporary workaround until the gadget has proc enrichment
		return ""
	default:
		pcomm, _ := e.getFieldAccessor("proc.parent.comm").String(e.Data)
		return pcomm
	}
}

func (e *DatasourceEvent) GetPID() uint32 {
	switch e.EventType {
	case utils.ForkEventType:
		childPid, _ := e.getFieldAccessor("child_pid").Uint32(e.Data)
		return childPid
	case utils.ExitEventType:
		exitPid, _ := e.getFieldAccessor("exit_pid").Uint32(e.Data)
		return exitPid
	case utils.SyscallEventType:
		// FIXME this is a temporary workaround until the gadget has proc enrichment
		return 0
	default:
		pidValue, _ := e.getFieldAccessor("proc.pid").Uint32(e.Data)
		return pidValue
	}
}

// GetPID64 is a special implementation for stack trace events.
func (e *DatasourceEvent) GetPID64() uint64 {
	switch e.EventType {
	case utils.ExecveEventType:
		return (uint64(e.GetPpid()) << 32) | e.getPtid()
	case utils.OpenEventType, utils.ExitEventType, utils.ForkEventType, utils.HardlinkEventType, utils.SymlinkEventType:
		return (uint64(e.GetPID()) << 32) | e.getTid()
	default:
		logger.L().Warning("GetPID64 not implemented for event type", helpers.String("eventType", string(e.EventType)))
		return 0
	}
}

func (e *DatasourceEvent) getPtid() uint64 {
	switch e.EventType {
	case utils.SyscallEventType:
		// FIXME this is a temporary workaround until the gadget has proc enrichment
		return 0
	default:
		ptid, _ := e.getFieldAccessor("proc.parent.tid").Uint32(e.Data)
		return uint64(ptid)
	}
}

func (e *DatasourceEvent) GetPktType() string {
	egress, _ := e.getFieldAccessor("egress").Uint8(e.Data)
	if egress == 1 {
		return utils.OutgoingPktType
	}
	return utils.HostPktType
}

func (e *DatasourceEvent) GetPod() string {
	podName, _ := e.getFieldAccessor("k8s.podName").String(e.Data)
	return podName
}

func (e *DatasourceEvent) GetPodHostIP() string {
	hostIP, _ := e.getFieldAccessor("k8s.hostIP").String(e.Data)
	return hostIP
}

func (e *DatasourceEvent) GetPodLabels() map[string]string {
	podLabels, _ := e.getFieldAccessor("k8s.podLabels").String(e.Data)
	return utils.ParseStringToMap(podLabels)
}

func (e *DatasourceEvent) GetPpid() uint32 {
	switch e.EventType {
	case utils.ForkEventType:
		parentPid, _ := e.getFieldAccessor("parent_pid").Uint32(e.Data)
		return parentPid
	case utils.ExitEventType:
		exitPpid, _ := e.getFieldAccessor("exit_ppid").Uint32(e.Data)
		return exitPpid
	case utils.SyscallEventType:
		// FIXME this is a temporary workaround until the gadget has proc enrichment
		return 0
	default:
		ppid, _ := e.getFieldAccessor("proc.parent.pid").Uint32(e.Data)
		return ppid
	}
}

func (e *DatasourceEvent) GetProto() string {
	switch e.EventType {
	case utils.DnsEventType:
		protoNum, _ := e.getFieldAccessor("dst.proto_raw").Uint16(e.Data)
		return utils.ProtoNumToString(protoNum)
	case utils.NetworkEventType:
		protoNum, _ := e.getFieldAccessor("endpoint.proto_raw").Uint16(e.Data)
		return utils.ProtoNumToString(protoNum)
	default:
		logger.L().Warning("GetProto not implemented for event type", helpers.String("eventType", string(e.EventType)))
		return ""
	}
}

func (e *DatasourceEvent) GetPupperLayer() bool {
	pupperLayer, _ := e.getFieldAccessor("pupper_layer").Bool(e.Data)
	return pupperLayer
}

// GetQr returns Q or R for a DNS event and "" for any other event type, so a
// rule that reads event.qr on a non-DNS event gets the documented empty value
// instead of a spurious Q.
func (e *DatasourceEvent) GetQr() utils.DNSPktType {
	if e.EventType != utils.DnsEventType {
		return ""
	}
	isResponse, _ := e.getFieldAccessor("qr_raw").Bool(e.Data)
	if isResponse {
		return utils.DNSPktTypeResponse
	}
	return utils.DNSPktTypeQuery
}

// GetQtype returns the DNS question type name. Non-DNS events return "" without
// touching the datasource, so a rule that reads event.qtype on another event
// type does not log a missing-field warning.
func (e *DatasourceEvent) GetQtype() string {
	if e.EventType != utils.DnsEventType {
		return ""
	}
	qtype, _ := e.getFieldAccessor("qtype").String(e.Data)
	return qtype
}

// GetRcode returns the DNS response code name for a response and "" for a
// query. The gadget operator only writes rcode on responses, and packet buffers
// are pooled, so the field must not be read on a query.
func (e *DatasourceEvent) GetRcode() string {
	if e.EventType != utils.DnsEventType || e.GetQr() != utils.DNSPktTypeResponse {
		return ""
	}
	rcode, _ := e.getFieldAccessor("rcode").String(e.Data)
	return rcode
}

// IsRuleOnly implements RuleOnlyEvent.
func (e *DatasourceEvent) IsRuleOnly() bool {
	return e.RuleOnly
}

func (e *DatasourceEvent) GetRequest() *http.Request {
	return e.Request
}

func (e *DatasourceEvent) GetResponse() *http.Response {
	return e.Response
}

func (e *DatasourceEvent) GetSignal() uint32 {
	signal, _ := e.getFieldAccessor("exit_signal").Uint32(e.Data)
	return signal
}

func (e *DatasourceEvent) GetSocketInode() uint64 {
	socketInode, _ := e.getFieldAccessor("socket_inode").Uint64(e.Data)
	return socketInode
}

func (e *DatasourceEvent) GetSockFd() uint32 {
	sockFd, _ := e.getFieldAccessor("sock_fd").Uint32(e.Data)
	return sockFd
}

func (e *DatasourceEvent) GetSrcIP() string {
	version, _ := e.getFieldAccessor("src.version").Uint8(e.Data)
	switch version {
	case 4:
		addr, _ := e.getFieldAccessor("src.addr_raw.v4").Uint32(e.Data)
		return utils.RawIPv4ToString(addr)
	case 6:
		addr, _ := e.getFieldAccessor("src.addr_raw.v6").Bytes(e.Data)
		return utils.RawIPv6ToString(addr)
	}
	return ""
}

func (e *DatasourceEvent) GetSrcPort() uint16 {
	port, _ := e.getFieldAccessor("src.port").Uint16(e.Data)
	return port
}

func (e *DatasourceEvent) GetSyscall() string {
	switch e.EventType {
	case utils.CapabilitiesEventType:
		syscallRaw, _ := e.getFieldAccessor("syscall_raw").Uint16(e.Data)
		return syscalls.SyscallGetName(syscallRaw)
	case utils.HTTPEventType:
		syscall, _ := e.getFieldAccessor("syscall").Bytes(e.Data)
		return gadgets.FromCString(syscall)
	case utils.SyscallEventType:
		return e.Syscall
	case utils.KmodEventType:
		syscall, _ := e.getFieldAccessor("syscall").String(e.Data)
		return syscall
	default:
		logger.L().Warning("GetSyscall not implemented for event type", helpers.String("eventType", string(e.EventType)))
		return ""
	}
}

func (e *DatasourceEvent) GetSyscalls() []byte {
	syscallsBuffer, _ := e.getFieldAccessor("syscalls").Bytes(e.Data)
	return syscallsBuffer
}

// GetTTY returns the index of the controlling terminal within its own driver.
// It does not uniquely identify a device: the index is only unique per driver,
// so /dev/pts/0 and /dev/tty0 are both 0. A nonzero value does mean a terminal
// is present; only 0 is ambiguous, meaning either /dev/pts/0 or no terminal at
// all. Prefer GetTTYMajor/GetTTYMinor.
func (e *DatasourceEvent) GetTTY() int32 {
	accessor := e.localFieldAccessor("tty")
	if accessor == nil {
		return 0
	}
	tty, _ := accessor.Int32(e.Data)
	return tty
}

// GetTTYMajor returns the major number of the controlling terminal's device,
// or 0 when the process has no controlling terminal or the running gadget does
// not emit it. Use FieldPresent("tty_major") to tell those apart.
func (e *DatasourceEvent) GetTTYMajor() uint32 {
	accessor := e.localFieldAccessor("tty_major")
	if accessor == nil {
		return 0
	}
	major, _ := accessor.Uint32(e.Data)
	return major
}

// GetTTYMinor returns the minor number of the controlling terminal's device,
// or 0 when the process has no controlling terminal or the running gadget does
// not emit it.
func (e *DatasourceEvent) GetTTYMinor() uint32 {
	accessor := e.localFieldAccessor("tty_minor")
	if accessor == nil {
		return 0
	}
	minor, _ := accessor.Uint32(e.Data)
	return minor
}

func (e *DatasourceEvent) getTid() uint64 {
	switch e.EventType {
	case utils.ExitEventType:
		tid, _ := e.getFieldAccessor("exit_tid").Uint32(e.Data)
		return uint64(tid)
	case utils.SyscallEventType:
		// FIXME this is a temporary workaround until the gadget has proc enrichment
		return 0
	default:
		tid, _ := e.getFieldAccessor("proc.tid").Uint32(e.Data)
		return uint64(tid)
	}
}

func (e *DatasourceEvent) GetTimestamp() types.Time {
	switch e.EventType {
	case utils.SyscallEventType:
		return types.Time(time.Now().UnixNano())
	default:
		timeStampRaw, _ := e.getFieldAccessor("timestamp_raw").Uint64(e.Data)
		return gadgets.WallTimeFromBootTime(timeStampRaw)
	}
}

// GetType returns the HTTP event's data type (request or response).
func (e *DatasourceEvent) GetType() utils.HTTPDataType {
	t, _ := e.getFieldAccessor("type").Uint8(e.Data)
	return utils.HTTPDataType(t)
}

func (e *DatasourceEvent) GetUid() *uint32 {
	switch e.EventType {
	case utils.SyscallEventType:
		// FIXME this is a temporary workaround until the gadget has proc enrichment
		return nil
	default:
		uid, _ := e.getFieldAccessor("proc.creds.uid").Uint32(e.Data)
		return &uid
	}
}

func (e *DatasourceEvent) GetUpperLayer() bool {
	upperLayer, _ := e.getFieldAccessor("upper_layer").Bool(e.Data)
	return upperLayer
}

func (e *DatasourceEvent) HasDroppedEvents() bool {
	return e.LostSampleCount() > 0
}

// LostSampleCount returns the number of samples lost between this event and
// the previous one, as reported by inspektor-gadget.
func (e *DatasourceEvent) LostSampleCount() uint64 {
	return e.Data.LostSampleCount()
}

func (e *DatasourceEvent) IsDir() bool {
	raw, _ := e.getFieldAccessor("mode_raw").Uint32(e.Data)
	fileMode := os.FileMode(raw)
	return fileMode.IsDir()
}

// MakeHttpEvent returns a copy of the event, with its own copy of the data,
// carrying the parsed request and direction.
func (e *DatasourceEvent) MakeHttpEvent(request *http.Request, direction consts.NetworkDirection) utils.HttpEvent {
	return &DatasourceEvent{
		Data:       e.Datasource.DeepCopy(e.Data),
		Datasource: e.Datasource,
		Direction:  direction,
		EventType:  e.EventType,
		Internal:   func() bool { ip := net.ParseIP(e.GetOtherIp()); return ip != nil && ip.IsPrivate() }(),
		Request:    request,
		Response:   e.Response,
		Syscall:    e.Syscall,
		extra:      e.extra,
	}
}

func (e *DatasourceEvent) Release() {
	e.Datasource.Release(e.Data)
}

func (e *DatasourceEvent) SetExtra(extra any) {
	e.extra = extra
}

func (e *DatasourceEvent) SetResponse(response *http.Response) {
	e.Response = response
}
