package utils

import (
	"fmt"
	"slices"
	"testing"

	"github.com/inspektor-gadget/inspektor-gadget/pkg/datasource"
	"github.com/inspektor-gadget/inspektor-gadget/pkg/gadget-service/api"
	"github.com/stretchr/testify/require"
)

func listPacket(t testing.TB, eventType EventType, name string, kind api.Kind) (*DatasourceEvent, datasource.FieldAccessor) {
	t.Helper()
	ds, err := datasource.New(datasource.TypeSingle, string(eventType))
	require.NoError(t, err)
	field, err := ds.AddField(name, kind)
	require.NoError(t, err)
	data, err := ds.NewPacketSingle()
	require.NoError(t, err)
	// The reference getters cache fields per event type. Isolate synthetic
	// layouts from one another and release both caches at teardown.
	fieldCaches.Delete(eventType)
	t.Cleanup(func() {
		fieldCaches.Delete(eventType)
		accessorCaches.Delete(ds)
		ds.Release(data)
	})
	return &DatasourceEvent{Data: data, Datasource: ds, EventType: eventType}, field
}

func TestExecArgMatch(t *testing.T) {
	for _, kind := range []api.Kind{api.Kind_String, api.Kind_CString} {
		e, f := listPacket(t, ExecveEventType, "args", kind)
		for _, args := range [][]string{
			nil,
			{""},
			{"aws", "get-session-token"},
			{"--arg=get-session-token"},
			{"get-session-token\u00a0suffix"},
			{"a", "", "b"},
			{`a\b`, `a\u00a0b`},
			{"prefix\x00", "get-session-token"},
		} {
			require.NoError(t, f.PutString(e.Data, JoinExecArgs(args)))
			for _, target := range []string{"get-session-token", "suffix", "a", "b", "", "get-session-token\u00a0suffix", `a\b`, `a\u00a0b`} {
				got := CompileExecArgMatch([]string{target})(e)
				want := slices.Contains(e.GetArgs(), target)
				if got != want {
					t.Fatalf("kind %v args %q target %q: got %t, want %t", kind, args, target, got, want)
				}
			}
		}
	}
}

func TestOpenFlagMatch(t *testing.T) {
	e, f := listPacket(t, OpenEventType, "flags_raw", api.Kind_Int32)
	values := []string{"O_RDONLY", "O_WRONLY", "O_RDWR", "O_UNKNOWN", "o_append"}
	for _, flag := range flagMap {
		values = append(values, flag.name)
	}
	for _, target := range values {
		match := CompileOpenFlagMatch([]string{target})
		for mode := range int32(4) {
			for _, bit := range flagMap {
				flags := mode | bit.val
				require.NoError(t, f.PutInt32(e.Data, flags))
				if got, want := match(e), slices.Contains(e.GetFlags(), target); got != want {
					t.Fatalf("flags %#x target %q: got %t, want %t", flags, target, got, want)
				}
			}
		}
	}
}

func TestMissingListFields(t *testing.T) {
	open, _ := listPacket(t, OpenEventType, "other", api.Kind_String)
	exec, _ := listPacket(t, ExecveEventType, "other", api.Kind_String)
	if CompileOpenFlagMatch([]string{"O_RDONLY"})(open) || CompileExecArgMatch([]string{""})(exec) {
		t.Fatal("missing field matched")
	}
}

func BenchmarkExecArgMatch(b *testing.B) {
	e, f := listPacket(b, ExecveEventType, "args", api.Kind_String)
	names := []string{"get-session-token", "print-access-token", "get-access-token"}
	match := CompileExecArgMatch(names)
	for _, n := range []int{4, 128} {
		for _, pos := range []int{0, n - 1, -1} {
			args := make([]string, n)
			for i := range args {
				args[i] = "--option"
			}
			if pos >= 0 {
				args[pos] = names[2]
			}
			require.NoError(b, f.PutString(e.Data, JoinExecArgs(args)))
			for _, compiled := range []bool{false, true} {
				b.Run(fmt.Sprintf("n=%d/pos=%d/compiled=%t", n, pos, compiled), func(b *testing.B) {
					b.ReportAllocs()
					for b.Loop() {
						var got bool
						if compiled {
							got = match(e)
						} else {
							got = slices.ContainsFunc(e.GetArgs(), func(arg string) bool { return slices.Contains(names, arg) })
						}
						if got != (pos >= 0) {
							b.Fatal("unexpected argument match")
						}
					}
				})
			}
		}
	}
}

func BenchmarkOpenFlagMatch(b *testing.B) {
	e, f := listPacket(b, OpenEventType, "flags_raw", api.Kind_Int32)
	names := []string{"O_WRONLY", "O_RDWR"}
	match := CompileOpenFlagMatch(names)
	for _, mode := range []int32{O_RDONLY, O_RDWR} {
		require.NoError(b, f.PutInt32(e.Data, mode|O_CLOEXEC))
		for _, compiled := range []bool{false, true} {
			b.Run(fmt.Sprintf("mode=%d/compiled=%t", mode, compiled), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					var got bool
					if compiled {
						got = match(e)
					} else {
						got = slices.ContainsFunc(e.GetFlags(), func(flag string) bool { return slices.Contains(names, flag) })
					}
					if got != (mode == O_RDWR) {
						b.Fatal("unexpected flag match")
					}
				}
			})
		}
	}
}

func TestListMatchSteadyAllocs(t *testing.T) {
	open, flags := listPacket(t, OpenEventType, "flags_raw", api.Kind_Int32)
	exec, args := listPacket(t, ExecveEventType, "args", api.Kind_String)
	require.NoError(t, flags.PutInt32(open.Data, O_RDWR|O_CLOEXEC))
	require.NoError(t, args.PutString(exec.Data, JoinExecArgs([]string{"aws", "sts", "get-session-token"})))
	write := CompileOpenFlagMatch([]string{"O_WRONLY", "O_RDWR"})
	token := CompileExecArgMatch([]string{"get-session-token", "print-access-token", "get-access-token"})
	allocs := testing.AllocsPerRun(1000, func() {
		if !write(open) || !token(exec) {
			t.Fatal("expected matches")
		}
	})
	if allocs != 0 {
		t.Errorf("list checks allocated %v times per run", allocs)
	}
}
