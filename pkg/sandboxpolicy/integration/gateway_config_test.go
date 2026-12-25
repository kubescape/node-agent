// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package integration

import (
	"reflect"
	"testing"
	"time"

	"github.com/kubescape/node-agent/pkg/config"
)

// Every gateway key reaches the service's options: setting any one of them changes the result.
func TestGatewayOptionsFromConfigCarriesEveryKey(t *testing.T) {
	// Normalize folds the deprecated key into ProxyDeniedCIDRs before this runs.
	skip := map[string]bool{"ExemptCIDRs": true}
	base := GatewayOptionsFromConfig(config.SandboxPolicyGatewayConfig{}, nil)
	typ := reflect.TypeOf(config.SandboxPolicyGatewayConfig{})
	for i := range typ.NumField() {
		f := typ.Field(i)
		if !f.IsExported() || skip[f.Name] {
			continue
		}
		var g config.SandboxPolicyGatewayConfig
		v := reflect.ValueOf(&g).Elem().Field(i)
		switch {
		case f.Type == reflect.TypeOf(time.Duration(0)):
			v.SetInt(int64(time.Second))
		case f.Name == "ProxyPodSelector":
			v.SetString("app=gw")
		case f.Name == "ProxyAllowedDestinations":
			v.Set(reflect.ValueOf([]string{"10.0.0.1:443"}))
		case v.Kind() == reflect.Bool:
			v.SetBool(true)
		case v.Kind() == reflect.Int:
			v.SetInt(65532)
		case v.Kind() == reflect.String:
			v.SetString("x")
		case v.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.String:
			v.Set(reflect.ValueOf([]string{"10.0.0.0/8"}))
		default:
			t.Fatalf("%s: no sample value for %s; add one", f.Name, f.Type)
		}
		if got := GatewayOptionsFromConfig(g, nil); reflect.DeepEqual(got, base) {
			t.Errorf("%s does not reach the gateway options", f.Name)
		}
	}
}
