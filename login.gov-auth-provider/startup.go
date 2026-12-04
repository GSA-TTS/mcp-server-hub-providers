package main

import "errors"

// Keep underlying errors available internally, but never format them for logs.
type startupError struct {
	stage string
	cause error
}

func (e *startupError) Error() string { return startupDiagnostic(e) }
func (e *startupError) Unwrap() error { return e.cause }

func startupFailure(stage string, cause error) error {
	return &startupError{stage: stage, cause: cause}
}

func startupDiagnostic(err error) string {
	code := "LG_STARTUP_UNKNOWN"
	var failure *startupError
	if errors.As(err, &failure) {
		switch failure.stage {
		case "environment":
			code = "LG_STARTUP_ENVIRONMENT"
		case "configuration":
			code = "LG_STARTUP_CONFIGURATION"
		case "validation":
			code = "LG_STARTUP_VALIDATION"
		case "proxy":
			code = "LG_STARTUP_PROXY"
		case "listener":
			code = "LG_STARTUP_LISTENER"
		}
	}
	return "login.gov-auth-provider failed: " + code + "; check approved configuration and service availability"
}
