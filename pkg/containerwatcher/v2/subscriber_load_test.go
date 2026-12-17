//go:build subscriber_load

package containerwatcher

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"runtime/metrics"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/runtime/local"
	"github.com/kubescape/node-agent/pkg/config"
	"github.com/kubescape/node-agent/pkg/containerwatcher/v2/tracers"
	"github.com/kubescape/node-agent/pkg/ebpf/events"
	"github.com/kubescape/node-agent/pkg/processtree"
	"github.com/kubescape/node-agent/pkg/utils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	orasoci "oras.land/oras-go/v2/content/oci"
)

// Each histogram has a single writer. Memory use is independent of test
// duration. The last bucket denotes a lower bound for longer delays.
type loadHistogram struct {
	bins  [65536]uint64
	count atomic.Uint64
}

func (h *loadHistogram) record(d, step time.Duration) {
	h.bins[min(max(d/step, 0), time.Duration(len(h.bins)-1))]++
	h.count.Add(1)
}

func (h *loadHistogram) quantile(permille uint64, step time.Duration) int64 {
	target := (h.count.Load()*permille + 999) / 1000
	var total uint64
	for i, n := range h.bins {
		total += n
		if total >= target {
			return int64(i) * int64(step)
		}
	}
	panic("incomplete histogram")
}

func loadMutexWait() float64 {
	samples := []metrics.Sample{{Name: "/sync/mutex/wait/total:seconds"}}
	metrics.Read(samples)
	return samples[0].Value.Float64()
}

func loadUsage(t *testing.T) (time.Duration, int64) {
	t.Helper()
	var usage unix.Rusage
	require.NoError(t, unix.Getrusage(unix.RUSAGE_SELF, &usage))
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano()), usage.Maxrss
}

func runTraffic(t *testing.T, seconds, opens, execs int) time.Duration {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), time.Duration(seconds+10)*time.Second)
	defer cancel()
	start := time.Now()
	out, err := exec.CommandContext(ctx, "/openload", strconv.Itoa(seconds), strconv.Itoa(opens), strconv.Itoa(execs)).CombinedOutput()
	require.NoError(t, err, "%s", out)
	return time.Since(start)
}

func TestSubscriberLoad(t *testing.T) {
	cmdline, err := os.ReadFile("/proc/cmdline")
	require.NoError(t, err)
	require.Contains(t, strings.Fields(string(cmdline)), "subscriber_load=1", "run benchmark/subscriber-load/run.sh inside its disposable guest")
	mode := os.Getenv("LOAD_MODE")
	require.Contains(t, []string{"direct", "shared", "perTracer"}, mode)
	opens, err := strconv.Atoi(os.Getenv("LOAD_OPENS"))
	require.NoError(t, err)
	require.True(t, opens >= 1000 && opens <= 1000000 && opens%1000 == 0)
	seconds, err := strconv.Atoi(os.Getenv("LOAD_SECONDS"))
	require.NoError(t, err)
	require.True(t, seconds > 0 && seconds <= 300)
	const execs = 100
	const callbackStep, deliveryStep = 100 * time.Nanosecond, 100 * time.Microsecond
	store, err := orasoci.NewFromTar(t.Context(), "/tracers.tar")
	require.NoError(t, err)
	cw, _, reader := newDropAccountingWatcher(t, 100000)
	cw.ctx, cw.cancel = context.WithCancel(t.Context())
	defer cw.cancel()
	cw.cfg.EventBatchSize = 15000
	cw.eventEnricher = NewEventEnricher(processtree.NewProcessTreeManagerMock())
	cw.workerChan = make(chan *events.EnrichedEvent, 65536)
	cw.processingDone = make(chan struct{})
	go cw.eventProcessingLoop(cw.processingDone)
	cfg := config.SubscriberQueueConfig{Slots: 45000, MaxBytes: 96 << 20}
	if mode != "direct" {
		cfg.Mode = mode
	}
	h, err := tracers.NewSubscriberHandoff(cw.ctx, cfg, cw.orderedEventQueue.RecordSubscriberDrop)
	require.NoError(t, err)
	defer h.Close()

	var delivery, openCalls, execCalls loadHistogram
	var measuring atomic.Bool
	var warmOpen, warmExec, warmDelivered atomic.Uint64
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		for {
			select {
			case <-cw.ctx.Done():
				return
			case event := <-cw.workerChan:
				delay := time.Since(event.Timestamp)
				event.Event.Release()
				if measuring.Load() {
					delivery.record(delay, deliveryStep)
				} else {
					warmDelivered.Add(1)
				}
			}
		}
	}()
	// Match the watcher: one runtime, staggered gadget initialization.
	// IG's host setup and OCI handler share mutable process-global state.
	rt := local.New()
	require.NoError(t, rt.Init(nil))
	defer func() { require.NoError(t, rt.Close()) }()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 2)
	pending := 0
	stop := func() {
		cancel()
		for pending > 0 {
			pending--
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("stopping gadget: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Error("gadget did not stop")
			}
		}
	}
	defer stop()
	startGadget := func(kind utils.EventType, samples *loadHistogram, warm *atomic.Uint64, marker *atomic.Bool) {
		pending++
		go func() {
			done <- tracers.RunSubscriberLoadGadget(ctx, rt, store, kind, cw.orderedEventQueue, h, func(d time.Duration) {
				if measuring.Load() {
					samples.record(d, callbackStep)
				} else {
					warm.Add(1)
				}
			}, func() { marker.Store(true) })
		}()
		for range 10 {
			runTraffic(t, 1, 1000, 20)
			select {
			case err := <-done:
				pending--
				t.Fatalf("gadget exited during warmup: %v", err)
			default:
			}
			if warm.Load() > 0 {
				return
			}
		}
		t.Fatalf("no live %s events", kind)
	}
	var openMarker, execMarker atomic.Bool
	startGadget(utils.OpenEventType, &openCalls, &warmOpen, &openMarker)
	startGadget(utils.ExecveEventType, &execCalls, &warmExec, &execMarker)
	// All producers have exited. Each ring's marker follows its last warmup
	// event, so the callback counts are final once both markers arrive.
	markerCtx, cancelMarker := context.WithTimeout(t.Context(), 5*time.Second)
	markerOut, err := exec.CommandContext(markerCtx, "/loadmarker", "--marker").CombinedOutput()
	cancelMarker()
	require.NoError(t, err, "%s", markerOut)
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		assert.True(c, openMarker.Load(), "missing open warmup marker")
		assert.True(c, execMarker.Load(), "missing exec warmup marker")
		assert.Equal(c, warmOpen.Load()+warmExec.Load(), warmDelivered.Load(), "pending warmup deliveries")
	}, 3*time.Second, 10*time.Millisecond)
	require.Zero(t, cw.orderedEventQueue.DroppedTotal())
	require.Zero(t, cw.ebpfDropped.Load())

	runtime.GC()
	before := datasource.LostDataTotal()
	waitStart := loadMutexWait()
	cpuStart, _ := loadUsage(t)
	measuring.Store(true)
	elapsed := runTraffic(t, seconds, opens, execs)
	cpuEnd, rss := loadUsage(t)
	wait := loadMutexWait() - waitStart
	require.GreaterOrEqual(t, elapsed, time.Duration(seconds)*time.Second)
	require.Less(t, elapsed, time.Duration(seconds)*1050*time.Millisecond, "producer missed the target rate")
	// Wait through a loss poll and check for a completed drain. The final
	// kernel poll runs when both gadgets close.
	require.EventuallyWithT(t, func(c *assert.CollectT) {
		openCount, execCount, lost := openCalls.count.Load(), execCalls.count.Load(), datasource.LostDataTotal()-before
		assert.GreaterOrEqual(c, openCount+execCount+lost, uint64(seconds*(opens+execs)),
			"missing inputs, open=%d exec=%d lost=%d", openCount, execCount, lost)
	}, 5*time.Second, 20*time.Millisecond)
	seen := openCalls.count.Load() + execCalls.count.Load()
	require.Positive(t, openCalls.count.Load())
	require.Positive(t, execCalls.count.Load())
	require.Eventually(t, func() bool {
		return delivery.count.Load()+cw.orderedEventQueue.DroppedTotal()+cw.ebpfDropped.Load() == seen
	}, 5*time.Second, 10*time.Millisecond)
	// Measure the live pipeline after draining. A second collection ages
	// the idle sync.Pool entries out of the victim caches.
	var mem runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&mem)
	stop()
	require.Equal(t, seen, openCalls.count.Load()+execCalls.count.Load(), "late callback during shutdown")
	lost := datasource.LostDataTotal() - before
	require.Equal(t, uint64(seconds*(opens+execs)), seen+lost, "unexplained kernel-to-subscriber gap")
	h.Close()
	cw.cancel()
	cw.finishQueueAccounting()
	<-workerDone
	drops := droppedByReason(t, reader)
	var reported int64
	for _, count := range drops {
		reported += count
	}
	require.Equal(t, seen, delivery.count.Load()+uint64(reported))
	require.Positive(t, delivery.count.Load(), "no worker samples for the delivery percentile")
	result := map[string]any{
		"mode": mode, "opens_s": opens, "execs_s": execs, "seconds": seconds, "elapsed_ms": elapsed.Milliseconds(),
		"open_callbacks": openCalls.count.Load(), "exec_callbacks": execCalls.count.Load(), "kernel_lost": lost,
		"drops": drops, "delivered": delivery.count.Load(),
		"open_p99_ns": openCalls.quantile(990, callbackStep), "open_p999_ns": openCalls.quantile(999, callbackStep),
		"exec_p99_ns": execCalls.quantile(990, callbackStep), "exec_p999_ns": execCalls.quantile(999, callbackStep),
		"delivery_p99_ns": delivery.quantile(990, deliveryStep),
		"mutex_wait_s":    wait,
		"cpu_cores":       float64(cpuEnd-cpuStart) / float64(elapsed),
		"peak_rss_kib":    rss, "heap_after_gc_bytes": mem.HeapAlloc,
	}
	out, err := json.Marshal(result)
	require.NoError(t, err)
	fmt.Printf("LOAD_RESULT %s\n", out)
}
