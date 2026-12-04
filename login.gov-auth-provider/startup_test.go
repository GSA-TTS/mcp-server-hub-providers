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
