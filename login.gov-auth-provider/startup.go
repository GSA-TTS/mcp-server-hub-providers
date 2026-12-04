package main

import (
	"errors"
	"strings"
)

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
			code = proxyStartupCode(failure.cause)
		case "listener":
			code = "LG_STARTUP_LISTENER"
		}
	}
	return "login.gov-auth-provider failed: " + code + "; check approved configuration and service availability"
}

// These prefixes are the pinned OAuth constructor's component error contract.
// Inspect only to classify: never copy any raw error text into the diagnostic.
func proxyStartupCode(cause error) string {
	if cause == nil {
		return "LG_STARTUP_PROXY"
	}
	for _, component := range []struct {
		prefix string
		code   string
	}{
		{prefix: "error initialising session store:", code: "LG_STARTUP_PROXY_SESSION_STORE"},
		{prefix: "error initialising provider:", code: "LG_STARTUP_PROXY_PROVIDER"},
		{prefix: "error initialising page writer:", code: "LG_STARTUP_PROXY_PAGE_WRITER"},
		{prefix: "error initialising upstream proxy:", code: "LG_STARTUP_PROXY_UPSTREAM"},
	} {
		if strings.HasPrefix(cause.Error(), component.prefix) {
			return component.code
		}
	}
	return "LG_STARTUP_PROXY"
}
