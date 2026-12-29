package utils

import (
	"net"
	"net/http"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/types"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/storage/pkg/apis/softwarecomposition/consts"
)

type StructEvent struct {
	Addresses            []string                `json:"addresses,omitempty" yaml:"addresses,omitempty"`
	Args                 []string                `json:"args,omitempty" yaml:"args,omitempty"`
	AttrSize             uint32                  `json:"attrSize,omitempty" yaml:"attrSize,omitempty"`
	Buf                  []byte                  `json:"buf,omitempty" yaml:"buf,omitempty"`
	CapName              string                  `json:"capName,omitempty" yaml:"capName,omitempty"`
	Cmd                  uint32                  `json:"cmd,omitempty" yaml:"cmd,omitempty"`
	Comm                 string                  `json:"comm,omitempty" yaml:"comm,omitempty"`
	Container            string                  `json:"container,omitempty" yaml:"container,omitempty"`
	ContainerID          string                  `json:"containerId,omitempty" yaml:"containerId,omitempty"`
	ContainerImage       string                  `json:"containerImage,omitempty" yaml:"containerImage,omitempty"`
	ContainerImageDigest string                  `json:"containerImageDigest,omitempty" yaml:"containerImageDigest,omitempty"`
	Cwd                  string                  `json:"cwd,omitempty" yaml:"cwd,omitempty"`
	DNSName              string                  `json:"dnsName,omitempty" yaml:"dnsName,omitempty"`
	Dir                  bool                    `json:"dir,omitempty" yaml:"dir,omitempty"`
	Direction            consts.NetworkDirection `json:"direction,omitempty" yaml:"direction,omitempty"`
	DstEndpoint          types.L3Endpoint        `json:"dstEndpoint" yaml:"dstEndpoint,omitempty"`
	DstIP                string                  `json:"dstIP,omitempty" yaml:"dstIP,omitempty"`
	DstPort              uint16                  `json:"dstPort,omitempty" yaml:"dstPort,omitempty"`
	Error                int64                   `json:"error,omitempty" yaml:"error,omitempty"`
	EventType            EventType               `json:"eventType,omitempty" yaml:"eventType,omitempty"`
	ExePath              string                  `json:"exePath,omitempty" yaml:"exePath,omitempty"`
	ExitCode             uint32                  `json:"exitCode,omitempty" yaml:"exitCode,omitempty"`
	Extra                any                     `json:"extra,omitempty" yaml:"extra,omitempty"`
	File                 string                  `json:"file,omitempty" yaml:"file,omitempty"`
	Flags                []string                `json:"flags,omitempty" yaml:"flags,omitempty"`
	FlagsRaw             uint32                  `json:"flagsRaw,omitempty" yaml:"flagsRaw,omitempty"`
	FullPath             string                  `json:"fullPath,omitempty" yaml:"fullPath,omitempty"`
	FullPathTracing      bool                    `json:"fullPathTracing,omitempty" yaml:"fullPathTracing,omitempty"`
	Gid                  uint32                  `json:"gid,omitempty" yaml:"gid,omitempty"`
	GroupDead            bool                    `json:"groupDead,omitempty" yaml:"groupDead,omitempty"`
	HostNetwork          bool                    `json:"hostNetwork,omitempty" yaml:"hostNetwork,omitempty"`
	ID                   string                  `json:"id,omitempty" yaml:"id,omitempty"`
	Identifier           string                  `json:"identifier,omitempty" yaml:"identifier,omitempty"`
	Internal             bool                    `json:"internal,omitempty" yaml:"internal,omitempty"`
	Module               string                  `json:"module,omitempty" yaml:"module,omitempty"`
	MountNsID            uint64                  `json:"mountNsID,omitempty" yaml:"mountNsID,omitempty"`
	Namespace            string                  `json:"namespace,omitempty" yaml:"namespace,omitempty"`
	NewPath              string                  `json:"newPath,omitempty" yaml:"newPath,omitempty"`
	NsPid                uint32                  `json:"nsPid,omitempty" yaml:"nsPid,omitempty"`
	NumAnswers           int                     `json:"numAnswers,omitempty" yaml:"numAnswers,omitempty"`
	OldPath              string                  `json:"oldPath,omitempty" yaml:"oldPath,omitempty"`
	Opcode               int                     `json:"opcode,omitempty" yaml:"opcode,omitempty"`
	PID64                uint64                  `json:"pid64,omitempty" yaml:"pid64,omitempty"`
	Path                 string                  `json:"path,omitempty" yaml:"path,omitempty"`
	Pcomm                string                  `json:"pcomm,omitempty" yaml:"pcomm,omitempty"`
	Pid                  uint32                  `json:"pid,omitempty" yaml:"pid,omitempty"`
	PktType              string                  `json:"pktType,omitempty" yaml:"pktType,omitempty"`
	Pod                  string                  `json:"pod,omitempty" yaml:"pod,omitempty"`
	PodHostIP            string                  `json:"podHostIP,omitempty" yaml:"podHostIP,omitempty"`
	PodLabels            map[string]string       `json:"podLabels,omitempty" yaml:"podLabels,omitempty"`
	ParentExePath        string                  `json:"parentExePath,omitempty" yaml:"parentExePath,omitempty"`
	Ppid                 uint32                  `json:"ppid,omitempty" yaml:"ppid,omitempty"`
	Proto                string                  `json:"proto,omitempty" yaml:"proto,omitempty"`
	Ptid                 uint64                  `json:"ptid,omitempty" yaml:"ptid,omitempty"`
	PtraceRequest        int                     `json:"ptraceRequest,omitempty" yaml:"ptraceRequest,omitempty"`
	PupperLayer          bool                    `json:"pupperLayer,omitempty" yaml:"pupperLayer,omitempty"`
	Qr                   DNSPktType              `json:"qr,omitempty" yaml:"qr,omitempty"`
	Qtype                string                  `json:"qtype,omitempty" yaml:"qtype,omitempty"`
	Rcode                string                  `json:"rcode,omitempty" yaml:"rcode,omitempty"`
	Request              *http.Request           `json:"request,omitempty" yaml:"request,omitempty"`
	// RuleOnly mirrors DatasourceEvent.RuleOnly for synthetic events (rule
	// library tests build dnsQuery events with it). Not serialized.
	RuleOnly bool `json:"-" yaml:"-"`
	// NativePaths marks an event whose paths are absolute native paths of a
	// non-Linux host: the path getters return them as they are, without
	// NormalizePath.
	NativePaths bool           `json:"nativePaths,omitempty" yaml:"nativePaths,omitempty"`
	Response    *http.Response `json:"response,omitempty" yaml:"response,omitempty"`
	Signal      uint32         `json:"signal,omitempty" yaml:"signal,omitempty"`
	SockFd      uint32         `json:"sockFd,omitempty" yaml:"sockFd,omitempty"`
	SocketInode uint64         `json:"socketInode,omitempty" yaml:"socketInode,omitempty"`
	SrcIP       string         `json:"srcIP,omitempty" yaml:"srcIP,omitempty"`
	SrcPort     uint16         `json:"srcPort,omitempty" yaml:"srcPort,omitempty"`
	StatusCode  int            `json:"statusCode,omitempty" yaml:"statusCode,omitempty"`
	Syscall     string         `json:"syscall,omitempty" yaml:"syscall,omitempty"`
	Syscalls    []byte         `json:"syscalls,omitempty" yaml:"syscalls,omitempty"`
	Tid         uint64         `json:"tid,omitempty" yaml:"tid,omitempty"`
	Timestamp   int64          `json:"timestamp,omitempty" yaml:"timestamp,omitempty"`
	TTY         *int32         `json:"tty,omitempty" yaml:"tty,omitempty"`
	TTYMajor    *uint32        `json:"ttyMajor,omitempty" yaml:"ttyMajor,omitempty"`
	TTYMinor    *uint32        `json:"ttyMinor,omitempty" yaml:"ttyMinor,omitempty"`
	Type        HTTPDataType   `json:"type,omitempty" yaml:"type,omitempty"`
	Uid         uint32         `json:"uid,omitempty" yaml:"uid,omitempty"`
	UpperLayer  bool           `json:"upperLayer,omitempty" yaml:"upperLayer,omitempty"`
	UserData    int            `json:"userData,omitempty" yaml:"userData,omitempty"`
}

var _ BpfEvent = (*StructEvent)(nil)
var _ CapabilitiesEvent = (*StructEvent)(nil)
var _ DNSEvent = (*StructEvent)(nil)
var _ ExecEvent = (*StructEvent)(nil)
var _ ExitEvent = (*StructEvent)(nil)
var _ ForkEvent = (*StructEvent)(nil)
var _ HttpEvent = (*StructEvent)(nil)
var _ HttpRawEvent = (*StructEvent)(nil)
var _ IOUring = (*StructEvent)(nil)
var _ KmodEvent = (*StructEvent)(nil)
var _ LinkEvent = (*StructEvent)(nil)
var _ NetworkEvent = (*StructEvent)(nil)
var _ OpenEvent = (*StructEvent)(nil)
var _ SshEvent = (*StructEvent)(nil)
var _ SyscallEvent = (*StructEvent)(nil)
var _ UnshareEvent = (*StructEvent)(nil)

// FieldPresent reports whether this event carries the named field, using
// datasource field names (snake_case) to match the DatasourceEvent
// implementation. A nil pointer means "not measured".
//
// Only names with a wired CEL presence tester are meaningful here; everything
// else reports false. If a presence tester is ever added for another field,
// this switch must be extended in the same change.
func (e *StructEvent) FieldPresent(name string) bool {
	switch name {
	case "tty":
		return e.TTY != nil
	case "tty_major":
		return e.TTYMajor != nil
	case "tty_minor":
		return e.TTYMinor != nil
	case "file":
		return e.File != ""
	default:
		return false
	}
}

func (e *StructEvent) GetAddresses() []string {
	return e.Addresses
}

func (e *StructEvent) GetArgs() []string {
	return e.Args
}

func (e *StructEvent) GetAttrSize() uint32 {
	return e.AttrSize
}

func (e *StructEvent) GetBuf() []byte {
	return e.Buf
}

func (e *StructEvent) GetBufLen() uint16 {
	return uint16(len(e.Buf))
}

func (e *StructEvent) GetCapability() string {
	return e.CapName
}

func (e *StructEvent) GetCmd() uint32 {
	return e.Cmd
}

func (e *StructEvent) GetComm() string {
	return e.Comm
}

func (e *StructEvent) GetContainer() string {
	return e.Container
}

func (e *StructEvent) GetContainerID() string {
	return e.ContainerID
}

func (e *StructEvent) GetContainerImage() string {
	return e.ContainerImage
}

func (e *StructEvent) GetContainerImageDigest() string {
	return e.ContainerImageDigest
}

func (e *StructEvent) GetCwd() string {
	return e.Cwd
}

func (e *StructEvent) GetDirection() consts.NetworkDirection {
	if e.Direction == "" && e.EventType == NetworkEventType {
		return DirectionFromPktType(e.GetPktType())
	}
	return e.Direction
}

func (e *StructEvent) GetDNSName() string {
	return e.DNSName
}

func (e *StructEvent) GetDstEndpoint() types.L4Endpoint {
	return types.L4Endpoint{
		L3Endpoint: e.DstEndpoint,
	}
}

func (e *StructEvent) GetDstIP() string {
	return e.DstIP
}

func (e *StructEvent) GetDstPort() uint16 {
	return e.DstPort
}

func (e *StructEvent) GetEcsAvailabilityZone() string {
	return ""
}

func (e *StructEvent) GetEcsClusterARN() string {
	return ""
}

func (e *StructEvent) GetEcsClusterName() string {
	return ""
}

func (e *StructEvent) GetEcsContainerARN() string {
	return ""
}

func (e *StructEvent) GetEcsContainerInstance() string {
	return ""
}

func (e *StructEvent) GetEcsContainerName() string {
	return ""
}

func (e *StructEvent) GetEcsLaunchType() string {
	return ""
}

func (e *StructEvent) GetEcsServiceName() string {
	return ""
}

func (e *StructEvent) GetEcsTaskARN() string {
	return ""
}

func (e *StructEvent) GetEcsTaskDefinitionARN() string {
	return ""
}

func (e *StructEvent) GetEcsTaskFamily() string {
	return ""
}

func (e *StructEvent) GetError() int64 {
	return e.Error
}

func (e *StructEvent) GetEventType() EventType {
	return e.EventType
}

func (e *StructEvent) GetExePath() string {
	return e.normalizePath(e.ExePath)
}

func (e *StructEvent) GetFile() string {
	return e.normalizePath(e.File)
}

func (e *StructEvent) GetParentExePath() string {
	return e.normalizePath(e.ParentExePath)
}

func (e *StructEvent) GetExitCode() uint32 {
	return e.ExitCode
}

func (e *StructEvent) GetExtra() any {
	return e.Extra
}

func (e *StructEvent) GetFlags() []string {
	return e.Flags
}

func (e *StructEvent) GetFlagsRaw() uint32 {
	return e.FlagsRaw
}

func (e *StructEvent) GetFullPath() string {
	return e.normalizePath(e.FullPath)
}

func (e *StructEvent) GetGid() *uint32 {
	return &e.Gid
}

func (e *StructEvent) GetGroupDead() bool {
	return e.GroupDead
}

// GetHasTTY reports whether the process has a controlling terminal, preferring
// the device major and falling back to the driver-local index.
func (e *StructEvent) GetHasTTY() bool {
	if e.TTYMajor != nil {
		return *e.TTYMajor != 0
	}
	if e.TTY != nil {
		return *e.TTY != 0
	}
	return false
}

func (e *StructEvent) GetHostNetwork() bool {
	return e.HostNetwork
}

func (e *StructEvent) GetIdentifier() string {
	return e.Identifier
}

func (e *StructEvent) GetInternal() bool {
	return e.Internal
}

func (e *StructEvent) GetModule() string {
	return e.Module
}

func (e *StructEvent) GetMountNsID() uint64 {
	return e.MountNsID
}

func (e *StructEvent) GetNamespace() string {
	return e.Namespace
}

func (e *StructEvent) GetNewPath() string {
	return e.normalizePath(e.NewPath)
}

func (e *StructEvent) GetNumAnswers() int {
	return e.NumAnswers
}

func (e *StructEvent) GetOldPath() string {
	return e.normalizePath(e.OldPath)
}

func (e *StructEvent) GetNsPID() uint32 {
	return e.NsPid
}

func (e *StructEvent) GetOpcode() int {
	return e.Opcode
}

func (e *StructEvent) GetOtherIp() string {
	switch e.EventType {
	case HTTPEventType:
		if e.Direction == consts.Inbound {
			return e.GetSrcIP()
		}
		return e.GetDstIP()
	default:
		logger.L().Warning("GetOtherIp not implemented for event type", helpers.String("eventType", string(e.EventType)))
		return ""
	}
}

func (e *StructEvent) GetPath() string {
	if e.FullPathTracing {
		return e.GetFullPath()
	}
	return e.normalizePath(e.Path)
}

func (e *StructEvent) GetPcomm() string {
	return e.Pcomm
}

func (e *StructEvent) GetPID() uint32 {
	return e.Pid
}

// GetPID64 is a special implementation for stack trace events.
func (e *StructEvent) GetPID64() uint64 {
	return e.PID64
}

func (e *StructEvent) GetPktType() string {
	return e.PktType
}

func (e *StructEvent) GetPod() string {
	return e.Pod
}

func (e *StructEvent) GetPodHostIP() string {
	return e.PodHostIP
}

func (e *StructEvent) GetPodLabels() map[string]string {
	return e.PodLabels
}

func (e *StructEvent) GetPpid() uint32 {
	return e.Ppid
}

func (e *StructEvent) GetProto() string {
	return e.Proto
}

func (e *StructEvent) GetPtid() uint64 {
	return e.Ptid
}

func (e *StructEvent) GetPupperLayer() bool {
	return e.PupperLayer
}

func (e *StructEvent) GetQr() DNSPktType {
	return e.Qr
}

func (e *StructEvent) GetQtype() string {
	return e.Qtype
}

// GetRcode mirrors DatasourceEvent: a query never carries a response code.
func (e *StructEvent) GetRcode() string {
	if e.Qr != DNSPktTypeResponse {
		return ""
	}
	return e.Rcode
}

// IsRuleOnly implements RuleOnlyEvent.
func (e *StructEvent) IsRuleOnly() bool {
	return e.RuleOnly
}

func (e *StructEvent) GetRequest() *http.Request {
	return e.Request
}

func (e *StructEvent) GetResponse() *http.Response {
	return e.Response
}

func (e *StructEvent) GetSignal() uint32 {
	return e.Signal
}

func (e *StructEvent) GetSocketInode() uint64 {
	return e.SocketInode
}

func (e *StructEvent) GetSockFd() uint32 {
	return e.SockFd
}

func (e *StructEvent) GetSrcIP() string {
	return e.SrcIP
}

func (e *StructEvent) GetSrcPort() uint16 {
	return e.SrcPort
}

func (e *StructEvent) GetSyscall() string {
	return e.Syscall
}

func (e *StructEvent) GetSyscalls() []byte {
	return e.Syscalls
}

func (e *StructEvent) GetTTY() int32 {
	if e.TTY == nil {
		return 0
	}
	return *e.TTY
}

func (e *StructEvent) GetTTYMajor() uint32 {
	if e.TTYMajor == nil {
		return 0
	}
	return *e.TTYMajor
}

func (e *StructEvent) GetTTYMinor() uint32 {
	if e.TTYMinor == nil {
		return 0
	}
	return *e.TTYMinor
}

func (e *StructEvent) GetTid() uint64 {
	return e.Tid
}

func (e *StructEvent) GetTimestamp() types.Time {
	switch e.EventType {
	case SyscallEventType:
		return types.Time(time.Now().UnixNano())
	default:
		return types.Time(e.Timestamp)
	}
}

func (e *StructEvent) GetType() HTTPDataType {
	return e.Type
}

func (e *StructEvent) GetUid() *uint32 {
	return &e.Uid
}

func (e *StructEvent) GetUpperLayer() bool {
	return e.UpperLayer
}

func (e *StructEvent) HasDroppedEvents() bool {
	return false
}

func (e *StructEvent) IsDir() bool {
	return e.Dir
}

func (e *StructEvent) MakeHttpEvent(request *http.Request, direction consts.NetworkDirection) HttpEvent {
	event := *e
	event.Request = request
	event.Direction = direction
	event.Internal = func() bool { ip := net.ParseIP(e.GetOtherIp()); return ip != nil && ip.IsPrivate() }()
	return &event
}

func (e *StructEvent) Release() {}

func (e *StructEvent) SetExtra(extra any) {
	e.Extra = extra
}

func (e *StructEvent) SetResponse(response *http.Response) {
	e.Response = response
}

// normalizePath applies NormalizePath unless the event carries native paths.
func (e *StructEvent) normalizePath(p string) string {
	if e.NativePaths {
		return p
	}
	return NormalizePath(p)
}
