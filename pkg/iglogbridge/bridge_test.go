package iglogbridge

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/kubescape/go-logger/helpers"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLevel(t *testing.T) {
	tests := []struct {
		in   string
		want log.Level
	}{
		{"debug", log.DebugLevel},
		{"info", log.ErrorLevel},
		{"success", log.ErrorLevel},
		{"warning", log.ErrorLevel},
		{"error", log.ErrorLevel},
		{"fatal", log.ErrorLevel},
		{"", log.ErrorLevel},
		{"bogus", log.ErrorLevel},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			assert.Equal(t, tt.want, Level(tt.in))
		})
	}
}

type fakeLogger struct {
	level string
	calls []string
}

var _ helpers.ILogger = (*fakeLogger)(nil)

func (f *fakeLogger) Fatal(msg string, _ ...helpers.IDetails) {
	f.calls = append(f.calls, "fatal:"+msg)
}
func (f *fakeLogger) Error(msg string, _ ...helpers.IDetails) {
	f.calls = append(f.calls, "error:"+msg)
}
func (f *fakeLogger) Success(msg string, _ ...helpers.IDetails) {
	f.calls = append(f.calls, "success:"+msg)
}
func (f *fakeLogger) Warning(msg string, _ ...helpers.IDetails) {
	f.calls = append(f.calls, "warning:"+msg)
}
func (f *fakeLogger) Info(msg string, _ ...helpers.IDetails) { f.calls = append(f.calls, "info:"+msg) }
func (f *fakeLogger) Debug(msg string, _ ...helpers.IDetails) {
	f.calls = append(f.calls, "debug:"+msg)
}
func (f *fakeLogger) Start(string, ...helpers.IDetails)                   {}
func (f *fakeLogger) StopSuccess(string, ...helpers.IDetails)             {}
func (f *fakeLogger) StopError(string, ...helpers.IDetails)               {}
func (f *fakeLogger) SetWriter(*os.File)                                  {}
func (f *fakeLogger) GetWriter() *os.File                                 { return nil }
func (f *fakeLogger) Ctx(context.Context) helpers.ILogger                 { return f }
func (f *fakeLogger) LoggerName() string                                  { return "fake" }
func (f *fakeLogger) TimedWrapper(_ string, _ time.Duration, task func()) { task() }
func (f *fakeLogger) SetLevel(level string) error                         { f.level = level; return nil }
func (f *fakeLogger) GetLevel() string                                    { return f.level }

func TestInstall(t *testing.T) {
	std := log.StandardLogger()
	prevOut := std.Out
	prevLevel := std.GetLevel()
	prevHooks := std.ReplaceHooks(log.LevelHooks{})
	std.ReplaceHooks(prevHooks)

	resetLogrus := func() {
		std.SetOutput(prevOut)
		std.ReplaceHooks(prevHooks)
		std.SetLevel(prevLevel)
	}

	t.Run("non-debug level forwards error and suppresses info/warn", func(t *testing.T) {
		t.Cleanup(resetLogrus)
		std.ReplaceHooks(log.LevelHooks{})

		f := &fakeLogger{level: "info"}
		Install(f)

		log.Info("info message")
		log.Warn("warn message")
		log.Error("error message")

		assert.NotContains(t, f.calls, "info:info message")
		assert.NotContains(t, f.calls, "warning:warn message")
		assert.Contains(t, f.calls, "error:error message")
	})

	t.Run("debug level forwards debug, info, and error", func(t *testing.T) {
		t.Cleanup(resetLogrus)
		std.ReplaceHooks(log.LevelHooks{})

		f := &fakeLogger{level: "debug"}
		Install(f)

		log.Debug("debug message")
		log.Info("info message")
		log.Error("error message")

		assert.Contains(t, f.calls, "debug:debug message")
		assert.Contains(t, f.calls, "info:info message")
		assert.Contains(t, f.calls, "error:error message")
	})

	t.Run("Panic-level entries stay a recoverable panic instead of exiting", func(t *testing.T) {
		t.Cleanup(resetLogrus)
		std.ReplaceHooks(log.LevelHooks{})

		f := &fakeLogger{level: "info"}
		Install(f)

		var recovered any
		func() {
			defer func() { recovered = recover() }()
			log.Panic("boom")
		}()

		assert.NotNil(t, recovered)
		assert.Contains(t, f.calls, "error:boom")
		assert.NotContains(t, f.calls, "fatal:boom")
	})
}

func TestSinkFireLevelsAndBaseline(t *testing.T) {
	f := &fakeLogger{level: "debug"}
	s := &sink{l: f, baseline: log.TraceLevel}

	for _, entry := range []*log.Entry{
		{Level: log.PanicLevel, Message: "p"},
		{Level: log.ErrorLevel, Message: "e"},
		{Level: log.WarnLevel, Message: "w"},
		{Level: log.InfoLevel, Message: "i"},
		{Level: log.DebugLevel, Message: "d"},
		{Level: log.TraceLevel, Message: "t"},
	} {
		require.NoError(t, s.Fire(entry))
	}

	assert.Equal(t, []string{"error:p", "error:e", "warning:w", "info:i", "debug:d", "debug:t"}, f.calls)

	f.calls = nil
	s.baseline = log.DebugLevel
	require.NoError(t, s.Fire(&log.Entry{Level: log.TraceLevel, Message: "filtered-trace"}))
	assert.Empty(t, f.calls)

	s.baseline = log.ErrorLevel
	require.NoError(t, s.Fire(&log.Entry{Level: log.WarnLevel, Message: "filtered"}))
	assert.Empty(t, f.calls)
}
