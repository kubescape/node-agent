//go:build component

package tests

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/stretchr/testify/require"
)

// resolveEgressAddrs resolves domain on the test runner. A fixture that
// allows a live third-party domain must not pin its addresses: they change
// (fusioncore.ai moved from 162.0.217.171 to Cloudflare on 2026-12-07 and
// Test_28 failed). The profile lists the addresses resolved at test time.
func resolveEgressAddrs(t *testing.T, domain string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
	require.NoError(t, err, "resolve %s on the test runner", domain)
	require.NotEmpty(t, ips, "resolve %s on the test runner", domain)
	addrs := make([]string, 0, len(ips))
	for _, ip := range ips {
		addrs = append(addrs, ip.IP.String())
	}
	slices.Sort(addrs)
	addrs = slices.Compact(addrs)
	t.Logf("%s resolves to %v on the test runner", domain, addrs)
	return addrs
}

// withEgressAddrs returns a profile edit that replaces the egress entry for
// domain without an ipAddress (the fixture's template) by one entry per
// address, each a copy of the template with that address.
func withEgressAddrs(domain string, addrs []string) func(*v1beta1.ContainerProfile) error {
	return func(cp *v1beta1.ContainerProfile) error {
		fqdn := strings.TrimSuffix(domain, ".") + "."
		i := slices.IndexFunc(cp.Spec.Egress, func(n v1beta1.NetworkNeighbor) bool {
			return n.DNS == fqdn && n.IPAddress == ""
		})
		if i < 0 {
			return fmt.Errorf("no egress template for %s (an entry with dns %s and no ipAddress)", domain, fqdn)
		}
		if len(addrs) == 0 {
			return fmt.Errorf("no addresses for %s", domain)
		}
		tmpl := cp.Spec.Egress[i]
		entries := make([]v1beta1.NetworkNeighbor, 0, len(addrs))
		for j, addr := range addrs {
			e := *tmpl.DeepCopy()
			e.Identifier = fmt.Sprintf("%s-%d", tmpl.Identifier, j)
			e.IPAddress = addr
			entries = append(entries, e)
		}
		cp.Spec.Egress = slices.Replace(cp.Spec.Egress, i, i+1, entries...)
		return nil
	}
}

// nslookupAnswers returns the addresses of the answer section of BusyBox or
// bind nslookup output: the Address lines after the first Name line (the
// server's own Address line comes before it), in the current form
// ("Address: 1.2.3.4") and the old BusyBox one ("Address 1: 1.2.3.4 host").
func nslookupAnswers(out string) []string {
	var addrs []string
	answer := false
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		switch {
		case key == "Name":
			answer = true
		case answer && strings.HasPrefix(key, "Address"):
			if fields := strings.Fields(value); len(fields) > 0 {
				if ip := net.ParseIP(fields[0]); ip != nil {
					addrs = append(addrs, ip.String())
				}
			}
		}
	}
	return addrs
}

// clusterAnswerErr checks a pod's nslookup of a fixture domain: it needs an
// answer, and every answered address among allowed (resolved on the runner).
// A non-zero exit alone is no failure: BusyBox nslookup exits 1 when one of A
// or AAAA fails while the other answers.
func clusterAnswerErr(stdout string, execErr error, allowed []string) error {
	answers := nslookupAnswers(stdout)
	if len(answers) == 0 {
		return fmt.Errorf("no address in the pod's nslookup answer (exec error: %v): %q", execErr, stdout)
	}
	for _, addr := range answers {
		if !slices.Contains(allowed, addr) {
			return fmt.Errorf("cluster DNS answered %s, which the test runner did not resolve (%v)", addr, allowed)
		}
	}
	return nil
}

// The fixture edit and the nslookup parser that Test_28 relies on. They
// need no cluster.
func TestFixtureEgressAddrs(t *testing.T) {
	cp := &v1beta1.ContainerProfile{Spec: v1beta1.ContainerProfileSpec{Egress: []v1beta1.NetworkNeighbor{
		{Identifier: "other", DNS: "other.example.", IPAddress: "192.0.2.1"},
		{Identifier: "fc", Type: "external", DNS: "fusioncore.ai.", DNSNames: []string{"fusioncore.ai."}, Ports: []v1beta1.NetworkPort{{Name: "TCP-80"}}},
	}}}
	require.NoError(t, withEgressAddrs("fusioncore.ai", []string{"104.21.94.249", "2606:4700:3030::6815:5ef9"})(cp))
	require.Len(t, cp.Spec.Egress, 3)
	require.Equal(t, "other", cp.Spec.Egress[0].Identifier)
	for j, want := range []string{"104.21.94.249", "2606:4700:3030::6815:5ef9"} {
		e := cp.Spec.Egress[1+j]
		require.Equal(t, fmt.Sprintf("fc-%d", j), e.Identifier)
		require.Equal(t, want, e.IPAddress)
		require.Equal(t, "fusioncore.ai.", e.DNS)
		require.Equal(t, []string{"fusioncore.ai."}, e.DNSNames)
		require.Equal(t, "TCP-80", e.Ports[0].Name)
	}
	// The copies do not share slices.
	cp.Spec.Egress[1].DNSNames[0] = "changed."
	require.Equal(t, "fusioncore.ai.", cp.Spec.Egress[2].DNSNames[0])
	// No template (already filled in, or missing): an error, not a silent no-op.
	require.Error(t, withEgressAddrs("fusioncore.ai", []string{"192.0.2.2"})(cp))
	require.Error(t, withEgressAddrs("fusioncore.ai", nil)(&v1beta1.ContainerProfile{Spec: v1beta1.ContainerProfileSpec{Egress: []v1beta1.NetworkNeighbor{{DNS: "fusioncore.ai."}}}}))

	busybox := "Server:\t\t10.96.0.10\nAddress:\t10.96.0.10:53\n\nNon-authoritative answer:\nName:\tfusioncore.ai\nAddress: 104.21.94.249\nName:\tfusioncore.ai\nAddress: 172.67.142.39\n\nNon-authoritative answer:\nName:\tfusioncore.ai\nAddress: 2606:4700:3030::6815:5ef9\n"
	require.Equal(t, []string{"104.21.94.249", "172.67.142.39", "2606:4700:3030::6815:5ef9"}, nslookupAnswers(busybox))
	require.Empty(t, nslookupAnswers("Server:\t\t10.96.0.10\nAddress:\t10.96.0.10:53\n\n** server can't find fusioncore.ai: NXDOMAIN\n"))
	// The old BusyBox form.
	require.Equal(t, []string{"104.21.94.249", "2606:4700:3030::6815:5ef9"}, nslookupAnswers("Server:    10.96.0.10\nAddress 1: 10.96.0.10 kube-dns.kube-system.svc.cluster.local\n\nName:      fusioncore.ai\nAddress 1: 104.21.94.249\nAddress 2: 2606:4700:3030::6815:5ef9 fusioncore.ai\n"))
	// The cluster check: answers decide, not the exit status.
	allowed := []string{"104.21.94.249", "172.67.142.39"}
	exit1 := errors.New("command terminated with exit code 1")
	aOnly := "Server:\t\t10.96.0.10\nAddress:\t10.96.0.10:53\n\nNon-authoritative answer:\nName:\tfusioncore.ai\nAddress: 104.21.94.249\n\n** server can't find fusioncore.ai: SERVFAIL\n"
	require.NoError(t, clusterAnswerErr(aOnly, exit1, allowed), "exit 1 with answers")
	require.NoError(t, clusterAnswerErr("Name:\tfusioncore.ai\nAddress: 172.67.142.39\nName:\tfusioncore.ai\nAddress: 104.21.94.249\n", nil, allowed), "exit 0 with answers")
	require.ErrorContains(t, clusterAnswerErr("Server:\t\t10.96.0.10\nAddress:\t10.96.0.10:53\n\n** server can't find fusioncore.ai: SERVFAIL\n", exit1, allowed), "no address", "exit 1 without answers")
	require.ErrorContains(t, clusterAnswerErr(busybox, nil, allowed), "2606:4700:3030::6815:5ef9", "an answer the runner did not resolve")
	// A server line without a port is not an answer.
	require.Equal(t, []string{"192.0.2.7"}, nslookupAnswers("Server:  10.96.0.10\nAddress: 10.96.0.10\n\nName: fusioncore.ai\nAddress: 192.0.2.7\n"))
}
