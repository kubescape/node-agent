package tests

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// fusioncoreFixedIP is the only address of fusioncore.ai that Test_28's
// profile allows (resources/containerprofile-user-defined-network.yaml).
// fusioncore.ai is a live third-party domain whose addresses change (it
// moved to Cloudflare on 2026-12-07), so the allowed case does not use its
// public records: fusioncoreCorefileBlock makes cluster DNS answer this
// address. It is a Cloudflare anycast address that accepts TCP on port 80,
// so the curl makes a real connection to a listed destination.
const fusioncoreFixedIP = "1.0.0.1"

// fusioncoreCorefileBlock answers fusioncore.ai with fusioncoreFixedIP and
// no AAAA record (no IPv6 destination the profile does not list).
const fusioncoreCorefileBlock = `template IN A fusioncore.ai {
        answer "fusioncore.ai. 60 IN A ` + fusioncoreFixedIP + `"
    }
    template IN AAAA fusioncore.ai {
        rcode NOERROR
    }
    `

// corefileOverride inserts block before the Corefile's first "forward ."
// line, so it answers before the upstream does.
func corefileOverride(corefile, block string) (string, error) {
	if strings.Contains(corefile, block) {
		return "", fmt.Errorf("the Corefile already carries the override")
	}
	i := strings.Index(corefile, "forward .")
	if i < 0 {
		return "", fmt.Errorf("no \"forward .\" in the Corefile: %q", corefile)
	}
	return corefile[:i] + block + corefile[i:], nil
}

// corefileBackup returns corefile as the backup 28e/28f restore. It refuses
// a Corefile that still carries fusioncoreCorefileBlock: the allowed case's
// restore failed, and that block (no fallthrough) would answer fusioncore.ai
// before their poisoning template, so they would fail on a poisoning check
// for an unrelated reason, and restore the override afterwards.
func corefileBackup(corefile string) (string, error) {
	if strings.Contains(corefile, fusioncoreCorefileBlock) {
		return "", fmt.Errorf("the Corefile still carries the fusioncore.ai override: allowed_fusioncore_no_alert did not restore CoreDNS")
	}
	return corefile, nil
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

// The Corefile override and the nslookup parser that Test_28 relies on.
// They need no cluster, so this file has no build tag and runs with the unit
// tests.
func TestFixtureFusioncoreDNS(t *testing.T) {
	// The default Corefile of minikube and kind.
	corefile := ".:53 {\n    errors\n    health {\n       lameduck 5s\n    }\n    ready\n    kubernetes cluster.local in-addr.arpa ip6.arpa {\n       pods insecure\n       fallthrough in-addr.arpa ip6.arpa\n       ttl 30\n    }\n    prometheus :9153\n    forward . /etc/resolv.conf {\n       max_concurrent 1000\n    }\n    cache 30\n    loop\n    reload\n    loadbalance\n}\n"
	got, err := corefileOverride(corefile, fusioncoreCorefileBlock)
	require.NoError(t, err)
	require.Equal(t, 1, strings.Count(got, "forward ."))
	require.Less(t, strings.Index(got, "template IN A fusioncore.ai"), strings.Index(got, "forward ."))
	require.Contains(t, got, `answer "fusioncore.ai. 60 IN A 1.0.0.1"`)
	require.Contains(t, got, "template IN AAAA fusioncore.ai {\n        rcode NOERROR\n    }")
	require.Equal(t, corefile, strings.Replace(got, fusioncoreCorefileBlock, "", 1), "only the block is added")
	_, err = corefileOverride(got, fusioncoreCorefileBlock)
	require.Error(t, err, "applied twice")
	_, err = corefileOverride(".:53 {\n    errors\n}\n", fusioncoreCorefileBlock)
	require.Error(t, err, "no forward")

	// 28e/28f back up only a Corefile without the override.
	backup, err := corefileBackup(corefile)
	require.NoError(t, err)
	require.Equal(t, corefile, backup)
	_, err = corefileBackup(got)
	require.ErrorContains(t, err, "did not restore CoreDNS", "a left-over override")

	// CoreDNS 1.11 and 1.12 with this block, queried by the curl image's
	// BusyBox nslookup: the A answer only, exit status 0.
	overridden := "Server:\t\tcoredns\nAddress:\t172.19.0.2:53\n\n\nName:\tfusioncore.ai\nAddress: 1.0.0.1\n\n"
	require.Equal(t, []string{fusioncoreFixedIP}, nslookupAnswers(overridden))
	busybox := "Server:\t\t10.96.0.10\nAddress:\t10.96.0.10:53\n\nNon-authoritative answer:\nName:\tfusioncore.ai\nAddress: 104.21.94.249\nName:\tfusioncore.ai\nAddress: 172.67.142.39\n\nNon-authoritative answer:\nName:\tfusioncore.ai\nAddress: 2606:4700:3030::6815:5ef9\n"
	require.Equal(t, []string{"104.21.94.249", "172.67.142.39", "2606:4700:3030::6815:5ef9"}, nslookupAnswers(busybox))
	require.Equal(t, []string{"104.21.94.249", "2606:4700:3030::6815:5ef9"}, nslookupAnswers("Server:    10.96.0.10\nAddress 1: 10.96.0.10 kube-dns.kube-system.svc.cluster.local\n\nName:      fusioncore.ai\nAddress 1: 104.21.94.249\nAddress 2: 2606:4700:3030::6815:5ef9 fusioncore.ai\n"))
	require.Empty(t, nslookupAnswers("Server:\t\t10.96.0.10\nAddress:\t10.96.0.10:53\n\n** server can't find fusioncore.ai: NXDOMAIN\n"))
	// A server line without a port is not an answer.
	require.Equal(t, []string{"192.0.2.7"}, nslookupAnswers("Server:  10.96.0.10\nAddress: 10.96.0.10\n\nName: fusioncore.ai\nAddress: 192.0.2.7\n"))
}
