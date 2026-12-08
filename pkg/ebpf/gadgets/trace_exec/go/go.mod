module main

go 1.26.6

require github.com/inspektor-gadget/inspektor-gadget v0.45.1-0.20251020222545-c91c23581ebf

// Same inspektor-gadget pin as the node-agent go.mod; keep them in sync.
replace github.com/inspektor-gadget/inspektor-gadget => github.com/kubescape/inspektor-gadget v0.0.0-20261208164037-303bbcaf5084
