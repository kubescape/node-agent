// Copyright 2026 The Kubescape Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package httpgateway

import "os"

// socketAccess makes the lookup socket at path mode 0660, group gid (0: the group it was created with).
func socketAccess(path string, gid int) error {
	if gid != 0 {
		if err := os.Chown(path, -1, gid); err != nil {
			return err
		}
	}
	return os.Chmod(path, 0o660)
}
