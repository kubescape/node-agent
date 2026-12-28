# malicious-app image

`quay.io/kubescape/node-agent:maliciousapp`

## Outside targets

The app connects to public mining pools to trigger the crypto mining rules
(`miningPools` in `malicious.go`). The rules need a DNS answer for a domain of
rule R1008 and an outgoing TCP packet to a port of rule R1009. The app tries
the pools in order and stops at the first one that accepts the connection, so
one pool that goes away does not break the test.

A change of `malicious.go` has an effect only after a new image is built and
pushed, and the tag in `tests/resources/malicious-job.yaml` is updated.
