// Package model holds the public data contract of ServerDoctor: the common
// result envelope, the per-tool data types, warnings and error codes.
//
// Everything in this package is part of the v0.1 API (schema_version 1.0).
// Incompatible changes require a new schema version.
package model

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// SchemaVersion is the version of the result contract.
const SchemaVersion = "1.0"

// Status describes how complete a result is.
type Status string

const (
	StatusOK          Status = "ok"
	StatusPartial     Status = "partial"
	StatusUnavailable Status = "unavailable"
)

// Warning is a non-fatal problem met while collecting data.
type Warning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Envelope is the common wrapper of every tool result.
// All fields are always present; Data is null when there is no result.
type Envelope[T any] struct {
	SchemaVersion string    `json:"schema_version"`
	Host          string    `json:"host" jsonschema:"host alias from the configuration, not the real hostname"`
	CollectedAt   string    `json:"collected_at" jsonschema:"UTC RFC3339 time when collection started"`
	DurationMS    int64     `json:"duration_ms"`
	Status        Status    `json:"status" jsonschema:"ok, partial or unavailable"`
	Data          *T        `json:"data"`
	Warnings      []Warning `json:"warnings"`
	Truncated     bool      `json:"truncated" jsonschema:"true when whole records were dropped to respect output limits"`
}

// FormatTime renders a time as UTC RFC3339, the only time format of the contract.
func FormatTime(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}

// ErrorCode is a stable, machine readable error class.
type ErrorCode string

const (
	CodeInvalidArgument ErrorCode = "INVALID_ARGUMENT"
	CodeForbidden       ErrorCode = "FORBIDDEN"
	CodeUnavailable     ErrorCode = "UNAVAILABLE"
	CodeTimeout         ErrorCode = "TIMEOUT"
	CodeBusy            ErrorCode = "BUSY"
	CodeInternal        ErrorCode = "INTERNAL"
	CodeOutputLimit     ErrorCode = "OUTPUT_LIMIT"
)

// Error is a tool execution error with a short, safe message.
// It never carries raw stderr of subprocesses or internal paths.
type Error struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
}

func (e *Error) Error() string { return fmt.Sprintf("%s: %s", e.Code, e.Message) }

// Errorf builds an *Error.
func Errorf(code ErrorCode, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// CodeOf returns the error code of err, INTERNAL for unknown errors.
func CodeOf(err error) ErrorCode {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return CodeInternal
}

// AsError converts any error into a safe *Error. Unknown errors become
// INTERNAL with a generic message, so no internal detail leaks to clients.
func AsError(err error) *Error {
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	return &Error{Code: CodeInternal, Message: "internal error"}
}

// Trimmable is implemented by data types that can drop whole records to fit
// the output limit. Records are dropped in a fixed order of importance:
// Droppable(0) is the first record that would go.
type Trimmable interface {
	// Len is the number of records that may be dropped.
	Len() int
	// Droppable returns the k-th record in drop order.
	Droppable(k int) any
	// Drop removes the first k records in drop order.
	Drop(k int)
}

// JSONSize returns the size of v marshaled as JSON and the size of the same
// JSON embedded as a JSON string (the MCP text copy of a result).
func JSONSize(v any) (raw int, asString int, err error) {
	b, err := json.Marshal(v)
	if err != nil {
		return 0, 0, err
	}
	s, err := json.Marshal(string(b))
	if err != nil {
		return 0, 0, err
	}
	return len(b), len(s), nil
}
