package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestStartupDiagnosticsRedactUnderlyingErrors(t *testing.T) {
	cause := errors.New("synthetic-key synthetic-token synthetic-cookie postgres://synthetic-user:synthetic-password@example.invalid/db synthetic@example.invalid")
	for _, stage := range []string{"environment", "configuration", "validation", "proxy", "listener"} {
		t.Run(stage, func(t *testing.T) {
			failure := startupFailure(stage, cause)
			want := "login.gov-auth-provider failed: LG_STARTUP_" + strings.ToUpper(stage) + "; check approved configuration and service availability"
			for _, message := range []string{failure.Error(), startupDiagnostic(failure), startupDiagnostic(fmt.Errorf("synthetic-secret wrapper: %w", failure))} {
				if message != want || strings.Contains(message, "synthetic") {
					t.Fatal("startup diagnostic must contain only the allowlisted stage code")
				}
			}
			if !errors.Is(failure, cause) {
				t.Fatal("startup failure must preserve its cause internally")
			}
		})
	}
}

func TestStartupDiagnosticsFailClosedForUnknownErrors(t *testing.T) {
	want := "login.gov-auth-provider failed: LG_STARTUP_UNKNOWN; check approved configuration and service availability"
	for _, err := range []error{nil, errors.New("synthetic-secret"), startupFailure("synthetic-secret", errors.New("synthetic-token"))} {
		if startupDiagnostic(err) != want {
			t.Fatal("unknown diagnostic must not expose error or stage input")
		}
	}
}

func TestRunReportsEnvironmentStageWithoutValues(t *testing.T) {
	t.Setenv("OBOT_LOGINGOV_AUTH_PROVIDER_CLIENT_ID", "")
	err := run()
	if err == nil || !strings.Contains(startupDiagnostic(err), "LG_STARTUP_ENVIRONMENT") {
		t.Fatal("missing required environment must report its startup stage")
	}
}

func TestProxyStartupComponentDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		prefix string
		code   string
	}{
		{prefix: "error initialising session store:", code: "LG_STARTUP_PROXY_SESSION_STORE"},
		{prefix: "error initialising provider:", code: "LG_STARTUP_PROXY_PROVIDER"},
		{prefix: "error initialising page writer:", code: "LG_STARTUP_PROXY_PAGE_WRITER"},
		{prefix: "error initialising upstream proxy:", code: "LG_STARTUP_PROXY_UPSTREAM"},
		{prefix: "unknown constructor failure:", code: "LG_STARTUP_PROXY"},
		{prefix: "untrusted error initialising provider:", code: "LG_STARTUP_PROXY"},
	} {
		t.Run(tc.code+tc.prefix, func(t *testing.T) {
			cause := errors.New(tc.prefix + " synthetic-key synthetic-token postgres://synthetic-password@example.invalid/db")
			failure := startupFailure("proxy", cause)
			want := "login.gov-auth-provider failed: " + tc.code + "; check approved configuration and service availability"
			if failure.Error() != want || startupDiagnostic(fmt.Errorf("synthetic-wrapper: %w", failure)) != want {
				t.Fatal("component diagnostic must emit only its allowlisted code")
			}
			if !errors.Is(failure, cause) {
				t.Fatal("component failure must preserve its cause internally")
			}
		})
	}
	if proxyStartupCode(nil) != "LG_STARTUP_PROXY" {
		t.Fatal("nil constructor error must use the safe fallback")
	}
}

func TestProviderStartupDiagnostics(t *testing.T) {
	for _, tc := range []struct {
		detail string
		code   string
	}{
		{detail: "error building OIDC ProviderVerifier: synthetic-token https://example.invalid/private", code: "DISCOVERY"},
		{detail: "could not create provider data: error building OIDC ProviderVerifier: synthetic-token https://example.invalid/private", code: "DISCOVERY"},
		{detail: "could not create provider data: login.gov discovery returned an unexpected signing JWKS URL", code: "JWKS"},
		{detail: "could not create provider data: synthetic-secret", code: ""},
		{detail: "synthetic-secret could not create provider data: error building OIDC ProviderVerifier: synthetic-token", code: ""},
		{detail: "login.gov discovery returned an unexpected endpoint", code: "ENDPOINT"},
		{detail: "login.gov discovery returned an unexpected signing JWKS URL", code: "JWKS"},
		{detail: "login.gov requires a single RSA PEM private key", code: "KEY_FORMAT"},
		{detail: "login.gov requires an unencrypted RSA private key", code: "KEY_TYPE"},
		{detail: "login.gov requires a valid RSA private key of at least 2048 bits", code: "KEY_VALIDITY"},
		{detail: "failed to initialize Login.gov assertion signer", code: "SIGNER"},
		{detail: "synthetic-secret", code: ""},
		{detail: "login.gov requires a single RSA PEM private key synthetic-secret", code: ""},
		{detail: "synthetic-secret error building OIDC ProviderVerifier: synthetic-token", code: ""},
	} {
		t.Run(tc.detail, func(t *testing.T) {
			cause := errors.New("error initialising provider: " + tc.detail)
			failure := startupFailure("proxy", cause)
			code := "LG_STARTUP_PROXY_PROVIDER"
			if tc.code != "" {
				code += "_" + tc.code
			}
			want := "login.gov-auth-provider failed: " + code + "; check approved configuration and service availability"
			if failure.Error() != want || startupDiagnostic(fmt.Errorf("synthetic-secret: %w", failure)) != want {
				t.Fatal("provider diagnostic must emit only the fixed allowlisted code")
			}
			if !errors.Is(failure, cause) {
				t.Fatal("provider failure must preserve its cause internally")
			}
		})
	}
}
