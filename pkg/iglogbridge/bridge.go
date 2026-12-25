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
	"maps"
	"slices"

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

func entryDetails(data log.Fields) []helpers.IDetails {
	if len(data) == 0 {
		return nil
	}
	details := make([]helpers.IDetails, 0, len(data))
	for _, k := range slices.Sorted(maps.Keys(data)) {
		v := data[k]
		if k == log.ErrorKey {
			if err, ok := v.(error); ok {
				details = append(details, helpers.Error(err))
				continue
			}
		}
		switch val := v.(type) {
		case string:
			details = append(details, helpers.String(k, val))
		case int:
			details = append(details, helpers.Int(k, val))
		case error:
			details = append(details, helpers.String(k, val.Error()))
		default:
			details = append(details, helpers.Interface(k, val))
		}
	}
	return details
}

func (s *sink) Fire(entry *log.Entry) error {
	if entry.Level > s.baseline {
		return nil
	}
	details := entryDetails(entry.Data)
	switch entry.Level {
	case log.PanicLevel, log.FatalLevel:
		// Hooks run before logrus's trailing panic(entry) or Exit(1); calling
		// s.l.Fatal would os.Exit(1) before logrus runs exit handlers / ExitFunc
		// or raises the panic.
		s.l.Error(entry.Message, details...)
	case log.ErrorLevel:
		s.l.Error(entry.Message, details...)
	case log.WarnLevel:
		s.l.Warning(entry.Message, details...)
	case log.InfoLevel:
		s.l.Info(entry.Message, details...)
	default: // DebugLevel, TraceLevel
		s.l.Debug(entry.Message, details...)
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
