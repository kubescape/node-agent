package processtreecreator

import (
	"testing"

	"github.com/kubescape/node-agent/pkg/processtree/conversion"
	"github.com/stretchr/testify/require"
)

// A /proc scan names the parent it read. When the tree refuses that parent
// (it is not inside the container while the node is), the name must be refused
// with it, or the node reports one parent by id and another by name.
func TestProcfsKeepsParentNameWhenParentIsRefused(t *testing.T) {
	c, _, shim := newAncestryTestCreator(t)
	const parent, child, unknown = uint32(4000000100), uint32(4000000200), uint32(4000000300)
	for _, e := range []conversion.ProcessEvent{
		{PID: parent, PPID: shim, Comm: "run-helper.sh"},
		{PID: child, PPID: parent, Comm: "bash", Pcomm: "run-helper.sh"},
	} {
		e.Type, e.ContainerID = conversion.ProcfsEvent, ancestryContainerID
		c.FeedEvent(e)
	}

	c.FeedEvent(conversion.ProcessEvent{Type: conversion.ProcfsEvent, PID: child, PPID: unknown, Comm: "bash", Pcomm: "worker", ContainerID: ancestryContainerID})
	require.Equal(t, parent, c.processMap.Get(child).PPID, "a parent outside the container is refused")
	require.Equal(t, "run-helper.sh", c.processMap.Get(child).Pcomm, "the refused parent's name must not be applied")

	// An accepted parent brings its name.
	c.FeedEvent(conversion.ProcessEvent{Type: conversion.ProcfsEvent, PID: unknown, PPID: parent, Comm: "worker", Pcomm: "run-helper.sh", ContainerID: ancestryContainerID})
	c.FeedEvent(conversion.ProcessEvent{Type: conversion.ProcfsEvent, PID: child, PPID: unknown, Comm: "bash", Pcomm: "worker", ContainerID: ancestryContainerID})
	require.Equal(t, unknown, c.processMap.Get(child).PPID)
	require.Equal(t, "worker", c.processMap.Get(child).Pcomm)
}
