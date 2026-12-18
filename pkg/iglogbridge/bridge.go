// Package iglogbridge gates and reformats dependency output on the
// process-wide github.com/sirupsen/logrus standard logger.
//
// Inspektor Gadget packages (such as container-collection and kubemanager) and
// internal logrus callers log through logrus.StandardLogger(). Without this
// bridge, dependency info/warn lines bypass go-logger formatting and level
// policy and clutter pod logs.
//
// Install must run right after otelsetup.InitProviders() and before any
// dependency logs through logrus.
package iglogbridge

import (
	"io"

	"github.com/kubescape/go-logger/helpers"
	log "github.com/sirupsen/logrus"
)

// Level maps a go-logger level string, as returned by helpers.ILogger.GetLevel,
// to the equivalent logrus level applied process-wide: full debug logging when
// node-agent itself is at "debug", and error-only otherwise.
func Level(level string) log.Level {
	if level == "debug" {
		return log.DebugLevel
	}
	return log.ErrorLevel
}

type sink struct {
	l        helpers.ILogger
	baseline log.Level
}

func (*sink) Levels() []log.Level {
	return log.AllLevels
}

func (s *sink) Fire(entry *log.Entry) error {
	if entry.Level > s.baseline {
		return nil
	}
	switch entry.Level {
	case log.PanicLevel:
		// Hooks run before logrus's trailing panic(entry); logging at Fatal
		// would os.Exit(1) and pre-empt a recoverable Go panic.
		s.l.Error(entry.Message)
	case log.FatalLevel:
		s.l.Fatal(entry.Message)
	case log.ErrorLevel:
		s.l.Error(entry.Message)
	case log.WarnLevel:
		s.l.Warning(entry.Message)
	case log.InfoLevel:
		s.l.Info(entry.Message)
	default: // DebugLevel, TraceLevel
		s.l.Debug(entry.Message)
	}
	return nil
}

// Install applies node-agent's debug/error level policy to
// logrus.StandardLogger() and forwards surviving entries through l.
// iglogger.DefaultLogger() wraps the same standard logrus instance, so it stays
// in sync without separate configuration.
func Install(l helpers.ILogger) {
	level := Level(l.GetLevel())
	std := log.StandardLogger()
	std.SetLevel(level)
	std.SetOutput(io.Discard)
	std.AddHook(&sink{l: l, baseline: level})
}
