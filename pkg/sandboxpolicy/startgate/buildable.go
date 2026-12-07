package startgate

// startGateBuildable is the start gate's build constant (design §9, owner
// decisions D2 and "Enablement"). S9 set it true in every build: the gate
// is in release builds, and the configuration key
// sandboxPolicyStartGateEnabled (default false) decides whether node-agent
// runs it. The constant stays as the compile-time switch: set false, NewPlugin
// and Run return ErrNotBuildable and nothing dials NRI, whatever the
// configuration says. scripts/check-startgate-release.sh checks that a
// release binary's marker matches it.
const startGateBuildable = true
