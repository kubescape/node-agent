//go:build linux && subscriber_load

package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"strings"
	"time"

	"google.golang.org/grpc"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// The guest has no pods. The production host monitoring path creates the
// host pseudo-container from PID 1's mount namespace.
type emptyRuntime struct {
	cri.UnimplementedRuntimeServiceServer
}

func (emptyRuntime) Version(context.Context, *cri.VersionRequest) (*cri.VersionResponse, error) {
	return &cri.VersionResponse{Version: "0.1.0", RuntimeName: "containerd", RuntimeVersion: "1.7.0", RuntimeApiVersion: "v1"}, nil
}

func (emptyRuntime) ListContainers(context.Context, *cri.ListContainersRequest) (*cri.ListContainersResponse, error) {
	return &cri.ListContainersResponse{}, nil
}

func (emptyRuntime) ListPodSandbox(context.Context, *cri.ListPodSandboxRequest) (*cri.ListPodSandboxResponse, error) {
	return &cri.ListPodSandboxResponse{}, nil
}

// These two host rules exercise CEL without sending alerts. Both
// declare profileDependency=NotRequired because the guest has no profiles.
const loadRules = `{
  "apiVersion":"kubescape.io/v1", "kind":"RulesList", "metadata":{"resourceVersion":"1"},
  "items":[{
    "apiVersion":"kubescape.io/v1", "kind":"Rules",
    "metadata":{"name":"load","resourceVersion":"1"},
    "spec":{"rules":[
      {
        "id":"L0001", "name":"Open load", "enabled":true, "profileDependency":2, "tags":["context:host"],
        "expressions":{"ruleExpression":[{
          "eventType":"open",
          "expression":"event.comm == 'openload' && event.path.startsWith('/var/run/load/')"
        }]}
      },
      {
        "id":"L0002", "name":"Exec load", "enabled":true, "profileDependency":2, "tags":["context:host"],
        "expressions":{"ruleExpression":[{
          "eventType":"exec",
          "expression":"event.comm == 'execprobe' && event.args.exists(a, a == 'load-canary')"
        }]}
      }
    ]}
  }]
}`

func controlPlane(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Query().Get("watch") == "true" {
		w.WriteHeader(200)
		if r.URL.Path == "/apis/kubescape.io/v1/rules" {
			_, _ = fmt.Fprintln(w, `{"type":"ADDED","object":{"apiVersion":"kubescape.io/v1","kind":"Rules","metadata":{"name":"load","resourceVersion":"1"}}}`)
		}
		w.(http.Flusher).Flush()
		<-r.Context().Done()
		return
	}
	var body string
	switch r.URL.Path {
	case "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/namespaces/default/containerprofiles", "/apis/spdx.softwarecomposition.kubescape.io/v1beta1/containerprofiles":
		body = `{"kind":"ContainerProfileList","apiVersion":"spdx.softwarecomposition.kubescape.io/v1beta1","metadata":{"resourceVersion":"1"},"items":[]}`
	case "/api/v1/pods":
		body = `{"kind":"PodList","apiVersion":"v1","metadata":{"resourceVersion":"1"},"items":[]}`
	case "/api/v1/nodes/guest":
		body = `{"kind":"Node","apiVersion":"v1","metadata":{"name":"guest","uid":"node","resourceVersion":"1"},"status":{"nodeInfo":{"containerRuntimeVersion":"containerd://1.7.0","operatingSystem":"linux","architecture":"amd64"}}}`
	case "/api/v1/nodes/guest/proxy/configz":
		body = `{"kubeletconfig":{"containerRuntimeEndpoint":"unix:///run/containerd/containerd.sock"}}`
	case "/api/v1/namespaces/kube-system":
		body = `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"kube-system","uid":"cluster"}}`
	case "/apis/kubescape.io/v1/rules":
		body = loadRules
	default:
		if strings.Contains(r.URL.Path, "/pods/") || strings.Contains(r.URL.Path, "/containerprofiles/") {
			w.WriteHeader(http.StatusNotFound)
			body = `{"kind":"Status","apiVersion":"v1","status":"Failure","reason":"NotFound","code":404}`
		} else {
			body = `{"kind":"List","apiVersion":"v1","metadata":{"resourceVersion":"1"},"items":[]}`
		}
	}
	_, _ = fmt.Fprint(w, body)
}

func serveFixtures() {
	listener, err := net.Listen("unix", "/run/containerd/containerd.sock")
	if err != nil {
		log.Fatal(err)
	}
	server := grpc.NewServer()
	cri.RegisterRuntimeServiceServer(server, &emptyRuntime{})
	go func() { log.Fatal(server.Serve(listener)) }()
	api, err := net.Listen("tcp", "127.0.0.1:8081")
	if err != nil {
		log.Fatal(err)
	}
	handler := &http.Server{Handler: http.HandlerFunc(controlPlane), ReadHeaderTimeout: 5 * time.Second}
	go func() { log.Fatal(handler.Serve(api)) }()
}
