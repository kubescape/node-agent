package utils

import (
	"bytes"
	"fmt"
	"slices"

	igconsts "github.com/inspektor-gadget/inspektor-gadget/gadgets/trace_exec/consts"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
)

// CompileExecArgMatch checks for an exact argument without materializing argv
// on datasource events. Encode the literals once with the tracer's escaping
// rules. An escaped separator within one argument cannot create two matches.
func CompileExecArgMatch(values []string) func(ExecEvent) bool {
	encoded := make(map[string]struct{}, len(values))
	for _, v := range values {
		encoded[JoinExecArgs([]string{v})] = struct{}{}
	}
	decoded := stringSet(values)
	return func(e ExecEvent) bool {
		ds, ok := e.(*DatasourceEvent)
		if !ok {
			return decoded.containsAny(e.GetArgs())
		}
		field := ds.localFieldAccessor("args")
		if field == nil {
			return false
		}
		// Match the accessor's string semantics without copying the
		// complete argument buffer on every observation.
		args := field.Get(ds.Data)
		if field.Type() == api.Kind_CString {
			args, _, _ = bytes.Cut(args, []byte{0})
		}
		if len(args) == 0 {
			return false
		}
		for arg := range bytes.SplitSeq(args, []byte(igconsts.ArgsSeparator)) {
			if _, found := encoded[string(arg)]; found {
				return true
			}
		}
		return false
	}
}

// CompileOpenFlagMatch follows decodeOpenFlags without allocating its slice.
// An absent flags_raw must not be interpreted as the zero mode O_RDONLY.
func CompileOpenFlagMatch(values []string) (func(OpenEvent) bool, error) {
	names := stringSet(values)
	var modes [4]bool
	access := []string{"O_RDONLY", "O_WRONLY", "O_RDWR"}
	var mask int32
	for _, name := range values {
		if i := slices.Index(access, name); i >= 0 {
			modes[i] = true
			continue
		}
		var bit int32
		for _, flag := range flagMap {
			if name == flag.name {
				bit = flag.val
				break
			}
		}
		if bit == 0 {
			return nil, fmt.Errorf("unknown open flag %q", name)
		}
		// All flagMap values are single bits, checked by TestOpenFlagMatch.
		mask |= bit
	}
	return func(e OpenEvent) bool {
		ds, ok := e.(*DatasourceEvent)
		if !ok {
			return names.containsAny(e.GetFlags())
		}
		field := ds.localFieldAccessor("flags_raw")
		if field == nil {
			return false
		}
		flags, err := field.Int32(ds.Data)
		return err == nil && (modes[flags&O_ACCMODE] || flags&mask != 0)
	}, nil
}

type stringLookup map[string]struct{}

func stringSet(values []string) stringLookup {
	set := make(stringLookup, len(values))
	for _, v := range values {
		set[v] = struct{}{}
	}
	return set
}

func (s stringLookup) containsAny(values []string) bool {
	for _, v := range values {
		if _, ok := s[v]; ok {
			return true
		}
	}
	return false
}
