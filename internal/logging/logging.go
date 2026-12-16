// Package logging holds logging helpers shared by the checks.
package logging

import (
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// VerboseError logs an error only when the -verbose flag is set. Use it for errors that are already reported
// some other way, or that don't stop a check: a check that fails is reported in the results, and a resource a check
// can't read, such as a project whose Git branch is missing, is skipped while the check carries on. Logging these at
// error level in a normal run fills the console with stack traces for problems the report already covers.
//
// The logger enables debug level only when -verbose is set (see createLogger in the entry package), so that is
// used to tell whether -verbose was passed.
func VerboseError(msg string, fields ...zap.Field) {
	if zap.L().Core().Enabled(zapcore.DebugLevel) {
		zap.L().WithOptions(zap.AddCallerSkip(1)).Error(msg, fields...)
	}
}
