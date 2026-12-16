package logging

import (
	"errors"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

// useLogger replaces the global logger with one that records entries at level and above, as createLogger does
// with and without -verbose.
func useLogger(t *testing.T, level zapcore.Level) *observer.ObservedLogs {
	core, logs := observer.New(level)
	restore := zap.ReplaceGlobals(zap.New(core, zap.AddCaller()))
	t.Cleanup(restore)
	return logs
}

func TestVerboseErrorIsHiddenWithoutVerbose(t *testing.T) {
	logs := useLogger(t, zapcore.InfoLevel)

	VerboseError("Failed to get variables for project Web", zap.Error(errors.New("no git resource")))

	if logs.Len() != 0 {
		t.Fatalf("expected nothing to be logged without -verbose, got %v", logs.All())
	}
}

func TestVerboseErrorIsLoggedWithVerbose(t *testing.T) {
	logs := useLogger(t, zapcore.DebugLevel)

	VerboseError("Failed to get variables for project Web", zap.Error(errors.New("no git resource")))

	entries := logs.All()
	if len(entries) != 1 {
		t.Fatalf("expected one entry with -verbose, got %v", entries)
	}
	if entries[0].Level != zapcore.ErrorLevel || entries[0].Message != "Failed to get variables for project Web" {
		t.Fatalf("expected the message at error level, got %v %q", entries[0].Level, entries[0].Message)
	}
	// The caller is the code that called VerboseError, not the helper itself
	if !strings.HasSuffix(entries[0].Caller.File, "logging_test.go") {
		t.Fatalf("expected the caller to be the test, got %s", entries[0].Caller.File)
	}
}
