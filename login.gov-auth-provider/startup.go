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
	if detail, ok := strings.CutPrefix(cause.Error(), "error initialising provider: "); ok {
		return providerStartupCode(detail)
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

// Match fixed constructor messages exactly, except the OIDC wrapper whose
// variable detail is deliberately discarded. Unknown messages fail closed.
func providerStartupCode(detail string) string {
	// NewProvider wraps errors from newProviderDataFromConfig with this prefix.
	detail = strings.TrimPrefix(detail, "could not create provider data: ")
	if strings.HasPrefix(detail, "error building OIDC ProviderVerifier: ") {
		return "LG_STARTUP_PROXY_PROVIDER_DISCOVERY"
	}
	switch detail {
	case "login.gov discovery returned an unexpected endpoint":
		return "LG_STARTUP_PROXY_PROVIDER_ENDPOINT"
	case "login.gov discovery returned an unexpected signing JWKS URL":
		return "LG_STARTUP_PROXY_PROVIDER_JWKS"
	case "login.gov requires a single RSA PEM private key":
		return "LG_STARTUP_PROXY_PROVIDER_KEY_FORMAT"
	case "login.gov requires an unencrypted RSA private key":
		return "LG_STARTUP_PROXY_PROVIDER_KEY_TYPE"
	case "login.gov requires a valid RSA private key of at least 2048 bits":
		return "LG_STARTUP_PROXY_PROVIDER_KEY_VALIDITY"
	case "failed to initialize Login.gov assertion signer":
		return "LG_STARTUP_PROXY_PROVIDER_SIGNER"
	default:
		return "LG_STARTUP_PROXY_PROVIDER"
	}
}
