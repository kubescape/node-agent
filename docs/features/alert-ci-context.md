# CI job context on alerts

A rule failure can carry the CI job context of the alerting workload, and the HTTP exporter
copies it to the runtime alert it sends, as `RuntimeAlert.CI` (JSON `ci`, type
`armotypes.CIIdentity` from armoapi-go).

## Why

An alert raised inside a CI runner pod (for example a GitHub Actions runner managed by ARC) is
only useful to the receiver if it can tell which run and job it came from. The field is the
carrier for that context; this change adds only the carrier, not the code that fills it.

## Behavior

- `GenericRuleFailure.CI` is a `*armotypes.CIIdentity`, nil by default. `RuleFailure` has
  `GetCI()` and `SetCI()` for it.
- `HTTPExporter.createRuleAlert` sets `RuntimeAlert.CI` from `GetCI()`, unchanged.
- When no enricher sets it, the alert has no `ci` key at all (`omitempty`), so alerts from
  workloads that are not CI jobs are byte-for-byte as before.
- The value is what the agent saw on the node. The receiver must treat it as unverified.

## Tests

`pkg/exporters/http_exporter_ci_test.go` (`TestCreateRuleAlertCI`) checks both cases: with CI the
alert carries the same value and the JSON `ci` object matches it; without CI there is no `ci`
key. `pkg/rulemanager/types/failure_test.go` covers the getter and setter.
