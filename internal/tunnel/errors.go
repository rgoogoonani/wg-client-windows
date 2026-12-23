package tunnel

import (
	"errors"
	"fmt"
)

// Error codes the UI translates into friendly messages.
const (
	CodeResolveFailed       = "resolve_failed"
	CodeNoHandshake         = "no_handshake"
	CodeTunnelFailed        = "tunnel_failed"
	CodeCredentialsRequired = "credentials_required"
	CodeAuthFailed          = "auth_failed"
	CodeOpenVPNMissing      = "openvpn_missing"
	CodeDriverMissing       = "driver_missing"
	CodeConfigInvalid       = "config_invalid"
	CodeAdapterInUse        = "adapter_in_use"
	CodeTLSFailed           = "tls_failed"
	CodeNoNetwork           = "no_network" // the computer is offline
	CodeUnknown             = "unknown"
)

// CodedError is an error with a stable code and a flag telling the manager
// whether retrying can help.
type CodedError struct {
	Code  string
	Fatal bool
	Err   error
}

func (e *CodedError) Error() string {
	if e.Err == nil {
		return e.Code
	}
	return e.Err.Error()
}

func (e *CodedError) Unwrap() error { return e.Err }

// Errorf creates a retryable CodedError.
func Errorf(code string, format string, args ...any) error {
	return &CodedError{Code: code, Err: fmt.Errorf(format, args...)}
}

// Fatalf creates a non-retryable CodedError.
func Fatalf(code string, format string, args ...any) error {
	return &CodedError{Code: code, Fatal: true, Err: fmt.Errorf(format, args...)}
}

// ErrorCode extracts the code of err (CodeUnknown if none).
func ErrorCode(err error) string {
	var ce *CodedError
	if errors.As(err, &ce) {
		return ce.Code
	}
	return CodeUnknown
}

// IsFatal reports whether retrying err is pointless.
func IsFatal(err error) bool {
	var ce *CodedError
	return errors.As(err, &ce) && ce.Fatal
}
