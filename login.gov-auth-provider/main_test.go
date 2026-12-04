package main

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/sessions/postgres"
	"github.com/obot-platform/providers/auth-providers-common/pkg/state"
)

func TestLoginGovConfigurationContract(t *testing.T) {
	proxy, issuer, err := loginGovOptions(Options{
		ClientID:              "synthetic-client",
		JWTKey:                `line-one\nline-two`,
		ObotServerURL:         "https://obot.example",
		AuthCookieSecret:      base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")),
		PostgresConnectionDSN: "synthetic-test-dsn",
	})
	if err != nil {
		t.Fatal(err)
	}
	if issuer != sandboxBase || proxy.Providers[0].Type != options.LoginGovProvider || proxy.Providers[0].LoginGovConfig.PrivateKey != "line-one\nline-two" {
		t.Fatal("provider configuration contract changed")
	}
	oidc := proxy.Providers[0].OIDCConfig
	if oidc.InsecureSkipNonce == nil || *oidc.InsecureSkipNonce ||
		oidc.InsecureSkipIssuerVerification == nil || *oidc.InsecureSkipIssuerVerification ||
		oidc.InsecureAllowUnverifiedEmail == nil || *oidc.InsecureAllowUnverifiedEmail ||
		len(oidc.EnabledSigningAlgs) != 1 || oidc.EnabledSigningAlgs[0] != "RS256" {
		t.Fatal("wrapper must explicitly require secure OIDC verification")
	}
	if proxy.Cookie.Refresh != 0 || proxy.Cookie.Name != "obot_access_token" || !proxy.Cookie.Secure || proxy.Session.Postgres.TableNamePrefix != "logingov_" {
		t.Fatal("session configuration contract changed")
	}
}

func TestLoginGovIssuerSelection(t *testing.T) {
	for _, tc := range []struct {
		environment string
		want        string
	}{
		{environment: "sandbox", want: sandboxBase},
		{environment: "production", want: productionBase},
		{environment: " PROD ", want: productionBase},
	} {
		got, err := loginGovIssuer(tc.environment)
		if err != nil || got != tc.want {
			t.Fatal("incorrect environment selection")
		}
	}
	if _, err := loginGovIssuer("unapproved"); err == nil {
		t.Fatal("unknown environment accepted")
	}
	if _, _, err := loginGovOptions(Options{PubJWKURL: strings.TrimSuffix(productionBase, "/") + "/api/openid_connect/certs"}); err == nil {
		t.Fatal("cross-environment JWKS accepted")
	}
}

func TestLoginGovCanonicalIssuerJWKSCompatibility(t *testing.T) {
	for _, environment := range []string{"sandbox", "production"} {
		issuer, err := loginGovIssuer(environment)
		if err != nil || !strings.HasSuffix(issuer, "/") {
			t.Fatal("issuer must match Login.gov's slash-terminated discovery issuer")
		}
		opts := Options{
			Environment:      environment,
			ObotServerURL:    "https://obot.example",
			AuthCookieSecret: base64.StdEncoding.EncodeToString([]byte("01234567890123456789012345678901")),
			PubJWKURL:        strings.TrimSuffix(issuer, "/") + "/api/openid_connect/certs",
		}
		proxy, got, err := loginGovOptions(opts)
		if err != nil || got != issuer || proxy.Providers[0].OIDCConfig.IssuerURL != issuer {
			t.Fatal("canonical issuer or compatible JWKS rejected")
		}
		opts.PubJWKURL = issuer + "/api/openid_connect/certs"
		if _, _, err := loginGovOptions(opts); err == nil {
			t.Fatal("double-slash JWKS accepted")
		}
	}
}

func TestSerializeLoginGovSessionDoesNotRefresh(t *testing.T) {
	future := time.Now().Add(time.Minute)
	ss, err := serializeLoginGovSession(&sessions.SessionState{
		ExpiresOn:    &future,
		AccessToken:  "synthetic-token",
		RefreshToken: "unexpected-refresh",
		User:         "synthetic-subject",
	})
	if err != nil {
		t.Fatal(err)
	}
	if ss.User != "synthetic-subject" || ss.PreferredUsername != ss.User || len(ss.SetCookies) != 0 {
		t.Fatal("identity or no-refresh serialization contract changed")
	}
}

func TestSerializeLoginGovSessionRejectsInvalidSession(t *testing.T) {
	past := time.Now().Add(-time.Minute)
	for _, session := range []*sessions.SessionState{nil, {}, {ExpiresOn: &past, User: "subject"}} {
		if _, err := serializeLoginGovSession(session); err == nil {
			t.Fatal("invalid session accepted")
		}
	}
}

func TestSetLoginGovIdentitySubjectBinding(t *testing.T) {
	for _, tc := range []struct {
		subject  string
		verified bool
		accepted bool
	}{
		{subject: "synthetic-subject", verified: true, accepted: true},
		{subject: "other-subject", verified: true},
		{subject: "synthetic-subject", verified: false},
	} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			verified := "false"
			if tc.verified {
				verified = "true"
			}
			_, err := io.WriteString(w, `{"iss":"`+sandboxBase+`","sub":"`+tc.subject+`","email":" USER@EXAMPLE.COM ","email_verified":`+verified+`}`)
			if err != nil {
				t.Error(err)
			}
		}))
		ss := state.SerializableState{User: "synthetic-subject", AccessToken: "synthetic-token"}
		err := setLoginGovIdentity(t.Context(), &ss, server.URL, sandboxBase)
		server.Close()
		if (err == nil) != tc.accepted {
			t.Fatal("unexpected subject/verification acceptance")
		}
		if tc.accepted && ss.Email != "user@example.com" {
			t.Fatal("email was not normalized")
		}
	}
}

func TestNormalizeMultilineSecret(t *testing.T) {
	if normalizeMultilineSecret(`one\ntwo`) != "one\ntwo" || normalizeMultilineSecret("one\ntwo") != "one\ntwo" {
		t.Fatal("multiline secret normalization changed")
	}
}

func TestLoginGovStateRejectsInvalidJSON(t *testing.T) {
	for _, body := range []string{`{`, `{} {}`, strings.Repeat("x", (1<<20)+1)} {
		req := httptest.NewRequest(http.MethodPost, "/obot-get-state", strings.NewReader(body))
		rw := httptest.NewRecorder()
		// Invalid JSON must be rejected before any proxy/session operation.
		loginGovState(nil, "", "")(rw, req)
		if rw.Code != http.StatusBadRequest {
			t.Fatalf("status = %d, want 400", rw.Code)
		}
	}
}

func TestLoginGovPostgresSessionPrefixCompatibility(t *testing.T) {
	storeOptions, cookieOptions := disposableLoginGovStoreOptions(t)
	store, err := postgres.NewPostgresSessionStore(storeOptions, cookieOptions)
	if err != nil {
		t.Fatal("failed to initialize disposable session store")
	}
	future := time.Now().Add(time.Minute).Truncate(time.Second)
	session := &sessions.SessionState{
		User: "synthetic-subject", Email: "user@example.com",
		AccessToken: "synthetic-access", IDToken: "synthetic-id", ExpiresOn: &future,
	}
	rw := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://localhost/", nil)
	if err := store.Save(rw, req, session); err != nil {
		t.Fatal("session save failed")
	}
	for _, cookie := range rw.Result().Cookies() {
		req.AddCookie(cookie)
	}
	reopened, err := postgres.NewPostgresSessionStore(storeOptions, cookieOptions)
	if err != nil {
		t.Fatal("session store reopen failed")
	}
	loaded, err := reopened.Load(req)
	if err != nil {
		t.Fatal("session reload failed")
	}
	ss, err := serializeLoginGovSession(loaded)
	if err != nil || ss.User != session.User || ss.AccessToken != session.AccessToken || len(ss.SetCookies) != 0 {
		t.Fatal("prefixed persisted session contract changed")
	}
	past := time.Now().Add(-time.Minute)
	loaded.ExpiresOn = &past
	if _, err := serializeLoginGovSession(loaded); err == nil {
		t.Fatal("expired stored session accepted")
	}
	if err := reopened.Clear(httptest.NewRecorder(), req); err != nil {
		t.Fatal("session clearing failed")
	}
	if _, err := reopened.Load(req); err == nil {
		t.Fatal("cleared session remained usable")
	}
}

func disposableLoginGovStoreOptions(t *testing.T) (*options.SessionOptions, *options.Cookie) {
	t.Helper()
	// This is explicitly invoked against the approved disposable database only.
	// No skip or fallback to a deployment database is permitted.
	if os.Getenv("LOGINGOV_DISPOSABLE_POSTGRES_TEST") != "approved" {
		t.Fatal("set LOGINGOV_DISPOSABLE_POSTGRES_TEST=approved with the disposable test DSN")
	}
	dsn := os.Getenv("POSTGRES_DSN")
	if dsn == "" {
		t.Fatal("disposable POSTGRES_DSN is required")
	}
	storeOptions := &options.SessionOptions{Postgres: options.PostgresStoreOptions{
		ConnectionDSN:   dsn,
		TableNamePrefix: "logingov_",
	}}
	cookieOptions := &options.Cookie{
		Name:   "obot_access_token",
		Secret: "01234567890123456789012345678901",
		Expire: time.Hour,
	}
	return storeOptions, cookieOptions
}
