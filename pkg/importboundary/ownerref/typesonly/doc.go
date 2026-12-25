// Package typesonly has no code. Its test links node-agent's pkg/utils and
// IG's containertypes but not IG's pkg/container-collection, as a program
// that reuses node-agent's light packages does, and checks that
// Container.GetOwnerReference then has no Kubernetes lookup registered. See
// docs/features/ig-container-types-imports.md.
package typesonly
