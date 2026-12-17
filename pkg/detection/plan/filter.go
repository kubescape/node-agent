package plan

import (
	"fmt"
	"math"
	"reflect"
	"strings"

	"github.com/kubescape/node-agent/pkg/detection"
)

type predicate func(event) bool

type field struct {
	compile func(Condition) (predicate, error)
	group   func(event) (detection.Group, bool)
	member  func(event) (uint64, bool)
}

// All reflection is confined to rule load. Accept native integer widths,
// preserving the range of the source field. Never coerce floats or strings.
func literal[T comparable](v any) (T, error) {
	if value, ok := v.(T); ok {
		return value, nil
	}
	var out T
	invalid := func() (T, error) {
		return out, fmt.Errorf("expected a %T literal in range, got %T", out, v)
	}
	// The registered numeric fields are at most 32 bits wide.
	src := reflect.ValueOf(v)
	var n int64
	switch {
	case src.CanInt():
		n = src.Int()
	case src.CanUint() && src.Uint() <= math.MaxInt64:
		n = int64(src.Uint())
	default:
		return invalid()
	}
	dst := reflect.ValueOf(&out).Elem()
	switch {
	case dst.CanInt() && !dst.OverflowInt(n):
		dst.SetInt(n)
	case dst.CanUint() && n >= 0 && !dst.OverflowUint(uint64(n)):
		dst.SetUint(uint64(n))
	default:
		return invalid()
	}
	return out, nil
}

func literals[T comparable](v any) ([]T, error) {
	list := reflect.ValueOf(v)
	if list.Kind() != reflect.Slice || list.Len() == 0 {
		return nil, fmt.Errorf("in requires a nonempty list")
	}
	out := make([]T, list.Len())
	for i := range out {
		value, err := literal[T](list.Index(i).Interface())
		if err != nil {
			return nil, fmt.Errorf("element %d: %w", i, err)
		}
		out[i] = value
	}
	return out, nil
}

func scalar[T comparable](read func(event) (T, bool), group func(T) detection.Group, member func(T) uint64) field {
	return field{
		group: func(e event) (detection.Group, bool) {
			value, ok := read(e)
			if !ok {
				return detection.Group{}, false
			}
			return group(value), true
		},
		member: func(e event) (uint64, bool) {
			value, ok := read(e)
			if !ok {
				return 0, false
			}
			return member(value), true
		},
		compile: func(c Condition) (predicate, error) {
			switch c.Op {
			case "==", "!=":
				want, err := literal[T](c.Value)
				if err != nil {
					return nil, err
				}
				equal := c.Op == "=="
				return func(e event) bool {
					v, ok := read(e)
					return ok && (v == want) == equal
				}, nil
			case "in":
				values, err := literals[T](c.Value)
				if err != nil {
					return nil, err
				}
				set := make(map[T]struct{}, len(values))
				for _, v := range values {
					set[v] = struct{}{}
				}
				return func(e event) bool {
					v, ok := read(e)
					if !ok {
						return false
					}
					_, found := set[v]
					return found
				}, nil
			case "prefix":
				str, ok := any(read).(func(event) (string, bool))
				if !ok {
					return nil, fmt.Errorf("prefix requires a string field")
				}
				prefix, err := literal[string](c.Value)
				if err != nil {
					return nil, err
				}
				return func(e event) bool {
					v, ok := str(e)
					return ok && strings.HasPrefix(v, prefix)
				}, nil
			default:
				return nil, fmt.Errorf("unsupported operator %q", c.Op)
			}
		},
	}
}

func stringList(build func([]string) (predicate, error)) field {
	return field{compile: func(c Condition) (predicate, error) {
		if c.Op != "in" {
			return nil, fmt.Errorf("list fields only support in")
		}
		values, err := literals[string](c.Value)
		if err != nil {
			return nil, err
		}
		return build(values)
	}}
}
