package plan

import (
	"errors"
	"fmt"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/detection"
	"github.com/kubescape/node-agent/pkg/utils"
	"gopkg.in/yaml.v3"
)

const examples = `
- name: ssh_burst
  type: threshold
  eventType: ssh
  scope: container
  when:
    - {field: event.dstPort, op: "==", value: 22}
  groupBy: event.srcIp
  threshold: 10
  window: 1m
- name: writable_paths
  type: distinct
  eventType: open
  scope: container
  when:
    - {field: event.flags, op: in, value: [O_WRONLY, O_RDWR]}
  groupBy: event.pid
  distinctBy: event.path
  threshold: 100
  window: 1m
- name: token_clis
  type: distinct
  eventType: exec
  scope: container
  when:
    - {field: event.comm, op: in, value: [aws, gcloud, az]}
    - {field: event.args, op: in, value: [get-session-token, print-access-token, get-access-token]}
  groupBy: event.containerId
  distinctBy: event.comm
  threshold: 2
  window: 5m
`

func declarations(t testing.TB) []Declaration {
	t.Helper()
	var defs []Declaration
	decoder := yaml.NewDecoder(strings.NewReader(examples))
	decoder.KnownFields(true)
	if err := decoder.Decode(&defs); err != nil {
		t.Fatal(err)
	}
	return defs
}

func setup(t testing.TB, decls ...Declaration) (*detection.Engine, *Rule, *detection.Scope) {
	t.Helper()
	engine, err := detection.NewEngine(detection.Limits{
		Shards: 16, MaxThreshold: 128, MaxWindow: time.Hour, MaxKeyBytes: 256,
		MaxKeysPerRule: 256, MaxKeysPerScope: 256, MaxBytes: 1 << 20, IdleGrace: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	rule, err := ApplyRule(engine, "test", 1, decls)
	if err != nil {
		t.Fatal(err)
	}
	scope, err := engine.OpenScope("container:A")
	if err != nil {
		t.Fatal(err)
	}
	return engine, rule, scope
}

func check(t *testing.T, d *Detector, s *detection.Scope, e utils.K8sEvent, at time.Duration, count int64, crossed bool) {
	t.Helper()
	got, err := d.Observe(s, e, int64(at))
	want := detection.Result{CappedCount: count, Triggered: crossed}
	if err != nil || got != want {
		t.Fatalf("at %v got %+v and %v, want %+v", at, got, err, want)
	}
}

func TestWritablePaths(t *testing.T) {
	_, r, s := setup(t, declarations(t)...)
	d := r.Detector("writable_paths")
	if d.EventType() != utils.OpenEventType || d.Scope() != "container" || r.Detector("absent") != nil {
		t.Fatal("incorrect detector metadata")
	}
	e := &utils.StructEvent{EventType: utils.OpenEventType, Pid: 42, Flags: []string{"O_RDONLY", "O_CLOEXEC"}}
	for i := range 100 {
		e.Path = fmt.Sprintf("/data/%d", i)
		check(t, d, s, e, 0, 0, false)
	}
	if s.Keys() != 0 {
		t.Fatal("read-only events admitted a key")
	}
	for i := range 100 {
		e.Path = fmt.Sprintf("/data/%d", i)
		e.Flags = []string{"O_WRONLY"}
		check(t, d, s, e, time.Second, int64(i+1), i == 99)
		e.Flags = []string{"O_RDWR", "O_CLOEXEC"}
		check(t, d, s, e, 2*time.Second, int64(i+1), false)
	}
	e.Pid++
	check(t, d, s, e, 3*time.Second, 1, false)
}

func TestTokenCommands(t *testing.T) {
	engine, r, s := setup(t, declarations(t)...)
	d := r.Detector("token_clis")
	e := &utils.StructEvent{EventType: utils.ExecveEventType, Comm: "aws", ContainerID: "A", Pid: 10}
	for _, args := range [][]string{nil, {}, {"--option=get-session-token"}, {"GET-SESSION-TOKEN"}, {"aws get-session-token"}, {"prefix\u00a0get-session-token"}} {
		e.Args = args
		check(t, d, s, e, 0, 0, false)
	}
	e.Args = []string{"aws", "sts", "get-session-token"}
	check(t, d, s, e, 0, 1, false)
	e.Pid++
	check(t, d, s, e, 4*time.Minute, 1, false)
	e.Comm = "gcloud"
	e.Args = []string{"gcloud", "version"}
	check(t, d, s, e, 5*time.Minute, 0, false)
	e.Args = []string{"auth", "print-access-token"}
	other, err := engine.OpenScope("container:B")
	if err != nil {
		t.Fatal(err)
	}
	e.ContainerID = "B"
	check(t, d, other, e, 6*time.Minute, 1, false)
	e.ContainerID = "A"
	check(t, d, s, e, 6*time.Minute, 2, true)
	check(t, d, s, e, 6*time.Minute, 2, false)
}

func TestSSHObservations(t *testing.T) {
	_, r, s := setup(t, declarations(t)...)
	d := r.Detector("ssh_burst")
	e := &utils.StructEvent{EventType: utils.SSHEventType, SrcIP: "192.0.2.1", DstPort: 2222}
	check(t, d, s, e, 0, 0, false)
	e.DstPort = 22
	for i := range 11 {
		check(t, d, s, e, time.Duration(i)*time.Second, min(int64(i)+1, 10), i == 9)
	}
	e.SrcIP = "192.0.2.2"
	check(t, d, s, e, 10*time.Second, 1, false)
	e.SrcIP = ""
	check(t, d, s, e, 11*time.Second, 0, false)
}

func TestOperatorsAndPresence(t *testing.T) {
	def := declarations(t)[2]
	def.Type, def.DistinctBy, def.GroupBy = detection.CountEvents, "", "event.pid"
	def.When = []Condition{
		{"event.pid", "in", []int{1, 2}},
		{"event.comm", "prefix", "az"},
		{"event.tty", "!=", int64(-1)},
		{"event.hasTty", "==", false},
		{"event.args", "in", []string{"x", "y"}},
	}
	_, r, s := setup(t, def)
	d := r.Detector(def.Name)
	e := &utils.StructEvent{EventType: def.EventType, Pid: 1, Comm: "az", Args: []string{"x", "y", "x"}}
	// A missing field must fail !=. An explicitly present zero is valid.
	check(t, d, s, e, 0, 0, false)
	e.TTY = new(int32(-1))
	check(t, d, s, e, 0, 0, false)
	e.TTY = new(int32(0))
	e.Comm = "xaz"
	check(t, d, s, e, 0, 0, false)
	e.Comm = "azure"
	e.Pid = 3
	check(t, d, s, e, 0, 0, false)
	e.Pid = 2
	check(t, d, s, e, 0, 1, false)
	check(t, d, s, e, 0, 2, true)
}

func TestNoFilterAndMissingKeys(t *testing.T) {
	def := declarations(t)[1]
	def.When = nil
	_, r, s := setup(t, def)
	d := r.Detector(def.Name)
	check(t, d, s, nil, 0, 0, false)
	e := &utils.StructEvent{EventType: utils.ExecveEventType, Pid: 1, Path: "/x"}
	check(t, d, s, e, 0, 0, false)
	e.EventType = def.EventType
	check(t, d, s, e, -1, 0, false)
	e.Path = ""
	check(t, d, s, e, 0, 0, false)
	e.Path = "/x"
	e.Pid = 0
	check(t, d, s, e, 0, 0, false)
	if s.Keys() != 0 {
		t.Fatal("admitted key on skipped observation")
	}
	e.Pid = 1
	check(t, d, s, e, 0, 1, false)
}

type spyEvent struct {
	*utils.StructEvent
	reads []string
}

func (e *spyEvent) GetArgs() []string      { e.reads = append(e.reads, "args"); return e.Args }
func (e *spyEvent) GetContainerID() string { e.reads = append(e.reads, "id"); return e.ContainerID }

func TestShortCircuitBeforeKeys(t *testing.T) {
	def := declarations(t)[2]
	_, r, s := setup(t, def)
	d := r.Detector(def.Name)
	e := &spyEvent{StructEvent: &utils.StructEvent{EventType: def.EventType, Comm: "unrelated"}}
	check(t, d, s, e, 0, 0, false)
	if len(e.reads) != 0 {
		t.Fatalf("reads after first miss: %v", e.reads)
	}
	e.Comm = "aws"
	check(t, d, s, e, 0, 0, false)
	if strings.Join(e.reads, ",") != "args" {
		t.Fatalf("read keys after miss: %v", e.reads)
	}
}

func TestInvalidPlans(t *testing.T) {
	defs := declarations(t)
	engine, r, s := setup(t, defs...)
	def := defs[1]
	for _, edit := range []func(*Declaration){
		func(d *Declaration) { d.Scope = "process" },
		func(d *Declaration) { d.EventType = "unknown" },
		func(d *Declaration) { d.Type = "unknown" },
		func(d *Declaration) { d.GroupBy = "event.flags" },
		func(d *Declaration) { d.GroupBy = "event.srcIp" },
		func(d *Declaration) { d.GroupBy = "string(event.pid)" },
		func(d *Declaration) { d.DistinctBy = "" },
		func(d *Declaration) { d.DistinctBy = "event.flags" },
		func(d *Declaration) { d.Type = detection.CountEvents },
		func(d *Declaration) { d.Window = 0 },
		func(d *Declaration) { d.Threshold = 129 },
	} {
		bad := def
		edit(&bad)
		if _, err := ApplyRule(engine, "test", 2, []Declaration{defs[0], bad}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	for _, c := range []Condition{
		{"event.args", "in", []string{"x"}},
		{"event.path.startsWith('/etc')", "==", true},
		{"event.path", "matches", "/etc"},
		{"event.path", "prefix", 32},
		{"event.pid", "prefix", "1"},
		{"event.pid", "==", nil},
		{"event.pid", "==", "42"},
		{"event.pid", "==", 42.0},
		{"event.pid", "==", int64(math.MaxUint32) + 1},
		{"event.pid", "in", []any{1, "two"}},
		{"event.flags", "in", []any{"O_RDWR", 3}},
		{"event.flags", "in", []string{}},
		{"event.flags", "in", "O_RDWR"},
		{"event.flags", "==", "O_RDWR"},
		{"event.flags", "!=", "O_RDONLY"},
		{"event.flags", "prefix", "O_"},
	} {
		bad := def
		bad.When = []Condition{c}
		if _, err := ApplyRule(engine, "test", 2, []Declaration{bad}); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
	for _, v := range []any{-1, 65536, uint64(math.MaxUint64)} {
		bad := defs[0]
		bad.When = []Condition{{"event.dstPort", "==", v}}
		if _, err := ApplyRule(engine, "test", 2, []Declaration{bad}); err == nil {
			t.Errorf("accepted port %v", v)
		}
	}
	var raw []Declaration
	if err := yaml.Unmarshal([]byte("- when: event.pid == 42"), &raw); err == nil {
		t.Error("accepted a CEL filter")
	}
	check(t, r.Detector(def.Name), s, &utils.StructEvent{EventType: def.EventType, Flags: []string{"O_RDWR"}, Pid: 1, Path: "/a"}, 0, 1, false)
}

func TestPlanRefresh(t *testing.T) {
	def := declarations(t)[1]
	def.Threshold = 2
	engine, r, s := setup(t, def)
	d := r.Detector(def.Name)
	e := &utils.StructEvent{EventType: def.EventType, Flags: []string{"O_RDWR"}, Pid: 1, Path: "/a"}
	check(t, d, s, e, 0, 1, false)
	same, err := ApplyRule(engine, "test", 1, []Declaration{def})
	if err != nil {
		t.Fatal(err)
	}
	def.When[0].Value.([]any)[1] = "O_RDONLY"
	check(t, same.Detector(def.Name), s, e, 1, 1, false)
	e.Path = "/b"
	check(t, d, s, e, 2, 2, true)
	next, err := ApplyRule(engine, "test", 2, []Declaration{def})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Observe(s, e, 3); !errors.Is(err, detection.ErrRetired) {
		t.Fatalf("stale worker: %v", err)
	}
	check(t, next.Detector(def.Name), s, e, 4, 0, false)
	e.Flags = []string{"O_RDONLY"}
	check(t, next.Detector(def.Name), s, e, 5, 1, false)
	next.Close()
	if s.Keys() != 0 {
		t.Fatal("leaked scope reservation")
	}
}

func TestPlanConcurrentUse(t *testing.T) {
	def := declarations(t)[1]
	_, r, s := setup(t, def)
	d := r.Detector(def.Name)
	e := &utils.StructEvent{EventType: def.EventType, Flags: []string{"O_RDWR"}, Pid: 1, Path: "/a"}
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			for range 100 {
				got, err := d.Observe(s, e, 42)
				if err != nil || got != (detection.Result{CappedCount: 1}) {
					t.Errorf("concurrent repeat: %+v, %v", got, err)
					return
				}
			}
		})
	}
	wg.Wait()
}

func TestTypedKeys(t *testing.T) {
	def := declarations(t)[2]
	def.When = []Condition{{"event.pid", "in", []uint64{1, 2}}}
	def.GroupBy, def.DistinctBy = "event.hasTty", "event.tty"
	_, r, s := setup(t, def)
	d := r.Detector(def.Name)
	e := &utils.StructEvent{EventType: def.EventType, Pid: 1}
	check(t, d, s, e, 0, 0, false)
	e.TTY = new(int32(0))
	check(t, d, s, e, 0, 1, false)
	e.TTY = new(int32(-1))
	check(t, d, s, e, 0, 1, false)
	e.TTY = new(int32(1))
	check(t, d, s, e, 0, 2, true)

	def.GroupBy, def.DistinctBy = "event.tty", "event.pid"
	_, r, s = setup(t, def)
	d = r.Detector(def.Name)
	check(t, d, s, e, 0, 1, false)
	e.Pid = 2
	check(t, d, s, e, 0, 2, true)
	e.TTY = new(int32(-1))
	check(t, d, s, e, 0, 1, false)

	def.GroupBy, def.DistinctBy = "event.pid", "event.hasTty"
	_, r, s = setup(t, def)
	d = r.Detector(def.Name)
	check(t, d, s, e, 0, 1, false)
	e.TTY = new(int32(0))
	check(t, d, s, e, 0, 2, true)
}

func TestMissingFieldsDoNotCompare(t *testing.T) {
	defs := declarations(t)
	defs[0].When = []Condition{{"event.dstPort", "!=", 22}}
	defs[0].GroupBy = "event.dstPort"
	defs[2].When = []Condition{{"event.comm", "in", []string{""}}}
	_, r, s := setup(t, defs...)
	check(t, r.Detector("ssh_burst"), s, &utils.DatasourceEvent{EventType: utils.SSHEventType}, 0, 0, false)
	check(t, r.Detector("token_clis"), s, &utils.StructEvent{EventType: utils.ExecveEventType, ContainerID: "A"}, 0, 0, false)
	// A declared SSH port with an explicit zero still participates.
	check(t, r.Detector("ssh_burst"), s, &utils.StructEvent{EventType: utils.SSHEventType, DstPort: 0}, 0, 1, false)
}

func TestPlanDriftRequiresNewGeneration(t *testing.T) {
	def := declarations(t)[1]
	engine, rule, scope := setup(t, def)
	d := rule.Detector(def.Name)
	e := &utils.StructEvent{EventType: def.EventType, Pid: 1, Path: "/a", Flags: []string{"O_RDWR"}}
	check(t, d, scope, e, 0, 1, false)
	for _, edit := range []func(*Declaration){
		func(d *Declaration) { d.Scope = "node" },
		func(d *Declaration) { d.When = nil },
		func(d *Declaration) { d.When = []Condition{{"event.flags", "in", []string{"O_RDONLY"}}} },
		func(d *Declaration) { d.GroupBy = "event.comm" },
		func(d *Declaration) { d.DistinctBy = "event.comm" },
	} {
		changed := def
		edit(&changed)
		if _, err := ApplyRule(engine, "test", 1, []Declaration{changed}); !errors.Is(err, detection.ErrGeneration) {
			t.Errorf("same generation accepted %+v: %v", changed, err)
		}
	}
	// The same decoded literals can arrive in a typed or untyped slice.
	def.When = []Condition{{"event.flags", "in", []string{"O_WRONLY", "O_RDWR"}}}
	refreshed, err := ApplyRule(engine, "test", 1, []Declaration{def})
	if err != nil {
		t.Fatal(err)
	}
	e.Path = "/b"
	check(t, refreshed.Detector(def.Name), scope, e, 1, 2, false)
	def.When = nil
	def.DistinctBy = "event.comm"
	if _, err := ApplyRule(engine, "test", 2, []Declaration{def}); err != nil {
		t.Fatal(err)
	}
	def.EventType = utils.ExecveEventType
	if _, err := ApplyRule(engine, "test", 2, []Declaration{def}); !errors.Is(err, detection.ErrGeneration) {
		t.Fatalf("changed event type: %v", err)
	}
}

func TestRejectUnknownOpenFlag(t *testing.T) {
	def := declarations(t)[1]
	engine, _, _ := setup(t, def)
	for _, typo := range []string{"O_WRITE", "o_rdwr"} {
		def.When = []Condition{{"event.flags", "in", []string{"O_RDWR", typo}}}
		if _, err := ApplyRule(engine, "test", 2, []Declaration{def}); err == nil || !strings.Contains(err.Error(), typo) {
			t.Errorf("unknown open flag %q: %v", typo, err)
		}
	}
}
