package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	oauth2proxy "github.com/oauth2-proxy/oauth2-proxy/v7"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/options"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/apis/sessions"
	"github.com/oauth2-proxy/oauth2-proxy/v7/pkg/validation"
	"github.com/obot-platform/providers/auth-providers-common/pkg/env"
	"github.com/obot-platform/providers/auth-providers-common/pkg/state"
	"github.com/obot-platform/providers/login.gov-auth-provider/pkg/profile"
)

const (
	sandboxBase    = "https://idp.int.identitysandbox.gov/"
	productionBase = "https://secure.login.gov/"
	userInfoPath   = "/api/openid_connect/userinfo"
)

type Options struct {
	ClientID string `env:"OBOT_LOGINGOV_AUTH_PROVIDER_CLIENT_ID"`
	JWTKey   string `env:"OBOT_LOGINGOV_AUTH_PROVIDER_JWT_KEY"`
	// Compatibility input: Login.gov's verification JWKS, not application keys.
	PubJWKURL                         string `env:"OBOT_LOGINGOV_AUTH_PROVIDER_PUBJWK_URL" optional:"true"`
	AcrValues                         string `env:"OBOT_LOGINGOV_AUTH_PROVIDER_ACR_VALUES" optional:"true" default:"urn:acr.login.gov:auth-only"`
	Environment                       string `env:"OBOT_LOGINGOV_AUTH_PROVIDER_ENVIRONMENT" optional:"true" default:"sandbox"`
	ObotServerURL                     string `env:"OBOT_SERVER_PUBLIC_URL,OBOT_SERVER_URL"`
	PostgresConnectionDSN             string `env:"OBOT_AUTH_PROVIDER_POSTGRES_CONNECTION_DSN" optional:"true"`
	PostgresMaxConnections            int    `env:"OBOT_AUTH_PROVIDER_POSTGRES_MAX_CONNECTIONS" optional:"true"`
	PostgresMaxIdleConnections        int    `env:"OBOT_AUTH_PROVIDER_POSTGRES_MAX_IDLE_CONNECTIONS" optional:"true"`
	PostgresConnectionLifetimeSeconds int    `env:"OBOT_AUTH_PROVIDER_POSTGRES_CONNECTION_LIFETIME_SECONDS" optional:"true"`
	AuthCookieSecret                  string `env:"OBOT_AUTH_PROVIDER_COOKIE_SECRET"`
	AuthEmailDomains                  string `env:"OBOT_AUTH_PROVIDER_EMAIL_DOMAINS" default:"*"`
	LoggingEnabled                    string `env:"OBOT_AUTH_PROVIDER_ENABLE_LOGGING" optional:"true"`
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, startupDiagnostic(err))
		os.Exit(1)
	}
}

func run() error {
	var opts Options
	if err := env.LoadEnvForStruct(&opts); err != nil {
		return startupFailure("environment", err)
	}
	proxyOpts, issuer, err := loginGovOptions(opts)
	if err != nil {
		return startupFailure("configuration", err)
	}
	if err := validation.Validate(proxyOpts); err != nil {
		return startupFailure("validation", err)
	}
	proxy, err := oauth2proxy.NewOAuthProxy(proxyOpts, oauth2proxy.NewValidator(proxyOpts.EmailDomains, proxyOpts.AuthenticatedEmailsFile))
	if err != nil {
		return startupFailure("proxy", err)
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "9999"
	}
	addr := net.JoinHostPort("127.0.0.1", port)
	server := &http.Server{
		Addr:              addr,
		Handler:           loginGovMux(proxy, issuer, addr),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute,
	}
	err = server.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return startupFailure("listener", err)
}

func loginGovIssuer(environment string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(environment)) {
	case "", "sandbox":
		return sandboxBase, nil
	case "production", "prod":
		return productionBase, nil
	default:
		return "", errors.New("invalid login.gov environment")
	}
}

func loginGovOptions(opts Options) (*options.Options, string, error) {
	issuer, err := loginGovIssuer(opts.Environment)
	if err != nil {
		return nil, "", err
	}
	if opts.PubJWKURL != "" && opts.PubJWKURL != strings.TrimSuffix(issuer, "/")+"/api/openid_connect/certs" {
		return nil, "", errors.New("login.gov verification JWKS does not match selected environment")
	}
	publicURL, err := url.Parse(opts.ObotServerURL)
	if err != nil || publicURL.Host == "" || publicURL.User != nil || publicURL.RawQuery != "" || publicURL.Fragment != "" {
		return nil, "", errors.New("invalid obot public URL")
	}
	if publicURL.Scheme != "https" && !(publicURL.Scheme == "http" && (publicURL.Hostname() == "localhost" || publicURL.Hostname() == "127.0.0.1")) {
		return nil, "", errors.New("obot public URL must use HTTPS except local development")
	}
	secret, err := base64.StdEncoding.DecodeString(opts.AuthCookieSecret)
	if err != nil {
		return nil, "", errors.New("invalid cookie secret encoding")
	}
	legacy := options.NewLegacyOptions()
	proxyOpts, err := legacy.ToOptions()
	if err != nil {
		return nil, "", err
	}
	provider := options.Provider{
		ID:             "login.gov",
		Type:           options.LoginGovProvider,
		Name:           "Login.gov",
		ClientID:       opts.ClientID,
		Scope:          "openid email",
		OIDCConfig:     options.OIDCOptions{IssuerURL: issuer, JwksURL: opts.PubJWKURL},
		LoginGovConfig: options.LoginGovOptions{PrivateKey: normalizeMultilineSecret(opts.JWTKey), AcrValues: opts.AcrValues},
	}
	provider.OIDCConfig.EnsureDefaults()
	insecureVerification := false
	provider.OIDCConfig.InsecureSkipNonce = &insecureVerification
	provider.OIDCConfig.InsecureSkipIssuerVerification = &insecureVerification
	provider.OIDCConfig.InsecureAllowUnverifiedEmail = &insecureVerification
	provider.OIDCConfig.EnabledSigningAlgs = []string{"RS256"}
	proxyOpts.Providers = options.Providers{provider}
	configureLoginGovSession(proxyOpts, opts, secret)
	return proxyOpts, issuer, nil
}

func configureLoginGovSession(proxyOpts *options.Options, opts Options, secret []byte) {
	proxyOpts.Server.BindAddress = ""
	proxyOpts.MetricsServer.BindAddress = ""
	if opts.PostgresConnectionDSN != "" {
		proxyOpts.Session.Type = options.PostgresSessionStoreType
		proxyOpts.Session.Postgres.ConnectionDSN = opts.PostgresConnectionDSN
		proxyOpts.Session.Postgres.TableNamePrefix = "logingov_"
		proxyOpts.Session.Postgres.MaxOpenConns = opts.PostgresMaxConnections
		proxyOpts.Session.Postgres.MaxIdleConns = opts.PostgresMaxIdleConnections
		proxyOpts.Session.Postgres.ConnMaxLifetime = opts.PostgresConnectionLifetimeSeconds
	}
	proxyOpts.Cookie.Refresh = 0
	proxyOpts.Cookie.Name = "obot_access_token"
	proxyOpts.Cookie.Secret = string(bytes.TrimSpace(secret))
	proxyOpts.Cookie.Secure = strings.HasPrefix(opts.ObotServerURL, "https://")
	proxyOpts.Cookie.CSRFExpire = 30 * time.Minute
	proxyOpts.RawRedirectURL = strings.TrimRight(opts.ObotServerURL, "/") + "/"
	proxyOpts.Templates.Path = os.Getenv("GPTSCRIPT_TOOL_DIR") + "/../auth-providers-common/templates"
	if opts.AuthEmailDomains != "" {
		proxyOpts.EmailDomains = strings.Split(opts.AuthEmailDomains, ",")
		for i := range proxyOpts.EmailDomains {
			proxyOpts.EmailDomains[i] = strings.TrimSpace(proxyOpts.EmailDomains[i])
		}
	}
	enabled := strings.EqualFold(opts.LoggingEnabled, "true")
	proxyOpts.Logging.RequestEnabled = enabled
	proxyOpts.Logging.AuthEnabled = enabled
	proxyOpts.Logging.StandardEnabled = enabled
}

func loginGovMux(proxy *oauth2proxy.OAuthProxy, issuer, addr string) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) {
		if _, err := w.Write([]byte("http://" + addr)); err != nil {
			return
		}
	})
	mux.HandleFunc("/obot-get-state", loginGovState(proxy, strings.TrimSuffix(issuer, "/")+userInfoPath, issuer))
	mux.HandleFunc("/obot-get-user-info", func(w http.ResponseWriter, r *http.Request) {
		info, err := profile.FetchLoginGovProfile(r.Context(), r.Header.Get("Authorization"), strings.TrimSuffix(issuer, "/")+userInfoPath)
		if err != nil || info.Issuer != issuer {
			http.Error(w, "failed to validate login.gov userinfo", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(info); err != nil {
			return
		}
	})
	mux.HandleFunc("/obot-list-user-auth-groups", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) })
	mux.HandleFunc("/", proxy.ServeHTTP)
	return mux
}

func loginGovState(proxy *oauth2proxy.OAuthProxy, userInfoURL, issuer string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var serialized state.SerializableRequest
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if err := decoder.Decode(&serialized); err != nil {
			http.Error(w, "invalid state request", http.StatusBadRequest)
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			http.Error(w, "invalid state request", http.StatusBadRequest)
			return
		}
		req, err := http.NewRequestWithContext(r.Context(), serialized.Method, serialized.URL, nil)
		if err != nil {
			http.Error(w, "invalid state request", http.StatusBadRequest)
			return
		}
		req.Header = serialized.Header
		session, err := proxy.LoadCookiedSession(req)
		if err != nil {
			http.Error(w, "failed to load authentication state", http.StatusUnauthorized)
			return
		}
		ss, err := serializeLoginGovSession(session)
		if err == nil {
			err = setLoginGovIdentity(r.Context(), &ss, userInfoURL, issuer)
		}
		if err != nil {
			http.Error(w, "failed to validate authentication state", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if err := json.NewEncoder(w).Encode(ss); err != nil {
			return
		}
	}
}

func serializeLoginGovSession(session *sessions.SessionState) (state.SerializableState, error) {
	if session == nil || session.ExpiresOn == nil || session.IsExpired() || session.User == "" {
		return state.SerializableState{}, errors.New("login.gov session is missing, invalid, or expired")
	}
	return state.SerializableState{
		ExpiresOn:         session.ExpiresOn,
		AccessToken:       session.AccessToken,
		IDToken:           session.IDToken,
		PreferredUsername: session.User,
		User:              session.User,
		Email:             session.Email,
		Groups:            session.Groups,
		GroupInfos:        state.GroupInfoList{},
	}, nil
}

func setLoginGovIdentity(ctx context.Context, ss *state.SerializableState, userInfoURL, issuer string) error {
	if ss.AccessToken == "" || ss.User == "" {
		return errors.New("login.gov identity is missing")
	}
	info, err := profile.FetchLoginGovProfile(ctx, "Bearer "+ss.AccessToken, userInfoURL)
	if err != nil {
		return err
	}
	if info.Issuer != issuer || info.Subject != ss.User {
		return errors.New("login.gov userinfo does not match session identity")
	}
	ss.PreferredUsername = info.Subject
	ss.Email = info.Email
	return nil
}

func normalizeMultilineSecret(value string) string { return strings.ReplaceAll(value, `\n`, "\n") }
