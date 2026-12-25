package utils

// DNSPktType is the DNS packet type of a DNS event: a query or a response.
type DNSPktType string

// The DNS packet types.
const (
	DNSPktTypeQuery    DNSPktType = "Q"
	DNSPktTypeResponse DNSPktType = "R"
)
