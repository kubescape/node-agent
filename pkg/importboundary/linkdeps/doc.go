// Package linkdeps has no code. Its test runs go list -deps on node-agent
// packages that use the Inspektor Gadget container types and checks that the
// whole build graph, other modules included, links neither IG's container
// collection nor the Kubernetes clientset nor the ECS SDK. The test in
// pkg/importboundary walks node-agent's own imports only; this one follows a
// dependency through other modules as well.
//
// It shells out to the go tool, so CI runs it without sudo, where the runner's
// module cache is found (.github/workflows/go-basic-tests.yaml).
package linkdeps
