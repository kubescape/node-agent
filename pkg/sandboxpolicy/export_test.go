// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

package sandboxpolicy

import api "github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"

// ExpandIdentityForTest is expandIdentity for the external kernel test: the
// expanded spec, the file rule names TranslateFile needs, and the identity
// notes.
func ExpandIdentityForTest(spec api.PolicySpec) (api.PolicySpec, IdentityFileRules, []string, error) {
	out, report, err := expandIdentity(spec)
	return out, IdentityFileRules{OtherProcess: report.OtherProcess, Provisioned: report.Provisioned}, report.Notes, err
}
