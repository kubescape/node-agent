package queue

import (
	"context"
	"testing"
	"time"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
)

// FU-N3-1: node-agent may start before storage is ready. Until Ready is
// closed the queue makes no storage call (no retry budget spent) and keeps
// its items; once closed it processes them.
func TestFU31QueueHoldsUntilStorageReady(t *testing.T) {
	mockCreator := &MockProfileCreator{}
	ready := make(chan struct{})
	queueData, err := NewQueueData(context.Background(), mockCreator, QueueConfig{
		QueueName:       "test-queue",
		QueueDir:        t.TempDir(),
		MaxQueueSize:    5,
		RetryInterval:   10 * time.Millisecond,
		ItemsPerSegment: 10,
		Ready:           ready,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer queueData.Close()
	queueData.Start()
	if err := queueData.Enqueue(&v1beta1.ContainerProfile{Name: "p", Namespace: "default"}, "c"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond) // about 20 ticks
	if n := mockCreator.CallCount(); n != 0 || queueData.GetQueueSize() != 1 {
		t.Fatalf("before storage ready: %d storage calls, queue size %d; want 0 and 1", n, queueData.GetQueueSize())
	}
	close(ready)
	deadline := time.Now().Add(5 * time.Second)
	for len(mockCreator.CreatedProfiles()) != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("after storage ready: %d created, queue size %d", len(mockCreator.CreatedProfiles()), queueData.GetQueueSize())
		}
		time.Sleep(10 * time.Millisecond)
	}
}
