package profile

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestFetchLoginGovProfile(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer synthetic-token" {
			t.Error("missing expected bearer header")
		}
		_, err := io.WriteString(w, `{"sub":"synthetic-subject","email":" USER@EXAMPLE.COM ","email_verified":true,"given_name":"Synthetic","family_name":"User"}`)
		if err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	profile, err := FetchLoginGovProfile(context.Background(), "Bearer synthetic-token", server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if profile.Subject != "synthetic-subject" || profile.Email != "user@example.com" || !profile.EmailVerified || profile.GivenName != "Synthetic" || profile.FamilyName != "User" {
		t.Fatal("profile contract or email normalization was not preserved")
	}
}

func TestDecodeProfileRejectsInvalidResponses(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "malformed", body: `{`},
		{name: "missing subject", body: `{"email":"user@example.com","email_verified":true}`},
		{name: "blank subject", body: `{"sub":" ","email":"user@example.com","email_verified":true}`},
		{name: "missing email", body: `{"sub":"subject","email_verified":true}`},
		{name: "unverified", body: `{"sub":"subject","email":"user@example.com","email_verified":false}`},
		{name: "missing verification", body: `{"sub":"subject","email":"user@example.com"}`},
		{name: "wrong verification type", body: `{"sub":"subject","email":"user@example.com","email_verified":"true"}`},
		{name: "trailing JSON", body: `{} {}`},
		{name: "oversized", body: `{"sub":"` + strings.Repeat("x", maxUserInfoResponseBytes) + `"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := decodeProfile(io.NopCloser(strings.NewReader(tc.body))); err == nil {
				t.Fatal("invalid profile was accepted")
			}
		})
	}
}

func TestFetchLoginGovProfileRejectsHTTPFailures(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusFound} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", "/redirect")
				w.WriteHeader(status)
				if _, err := io.WriteString(w, "sensitive response"); err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			_, err := FetchLoginGovProfile(context.Background(), "Bearer synthetic-token", server.URL)
			if err == nil {
				t.Fatal("unsuccessful status was accepted")
			}
			if strings.Contains(err.Error(), "sensitive response") || strings.Contains(err.Error(), "synthetic-token") {
				t.Fatal("error leaked response or token")
			}
		})
	}
}

func TestFetchLoginGovProfileHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("cancelled request reached server")
	}))
	defer server.Close()
	if _, err := FetchLoginGovProfile(ctx, "Bearer synthetic-token", server.URL); err == nil {
		t.Fatal("cancelled request succeeded")
	}
}

func TestFetchLoginGovProfileRejectsInvalidAuthorization(t *testing.T) {
	for _, authorization := range []string{"", "Bearer ", "Basic token", "Bearer token\r\nInjected: value"} {
		if _, err := FetchLoginGovProfile(context.Background(), authorization, "http://unused.invalid"); err == nil {
			t.Fatal("invalid authorization accepted")
		}
	}
}
