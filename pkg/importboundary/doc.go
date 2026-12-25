// Package importboundary has no code. Its test pins which packages node-agent
// code may import on the paths that other agents reuse (the rule engine, the
// profile recorder and their configuration), so a heavy dependency such as
// client-go, the storage file registry or the Inspektor Gadget datasource
// does not come back through an import added later.
package importboundary
