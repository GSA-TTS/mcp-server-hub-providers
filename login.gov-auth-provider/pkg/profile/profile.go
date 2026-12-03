package profile

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
)

const maxUserInfoResponseBytes = 1 << 20

// LoginGovProfile retains the wrapper's userinfo response contract.
type LoginGovProfile struct {
	Issuer        string `json:"iss"`
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
	GivenName     string `json:"given_name"`
	FamilyName    string `json:"family_name"`
}

// FetchLoginGovProfile requires verified identity, bounded responses, and no
// redirects. Callers must bind Subject to the verified session's token subject.
// userInfoURL must be chosen from the approved environment by the wrapper.
func FetchLoginGovProfile(ctx context.Context, authorization, userInfoURL string) (*LoginGovProfile, error) {
	if !strings.HasPrefix(authorization, "Bearer ") || strings.TrimSpace(strings.TrimPrefix(authorization, "Bearer ")) == "" || strings.ContainsAny(authorization, "\r\n") {
		return nil, errors.New("invalid bearer authorization")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, userInfoURL, nil)
	if err != nil {
		return nil, errors.New("invalid login.gov userinfo request")
	}
	req.Header.Set("Authorization", authorization)
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, errors.New("login.gov userinfo request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New("login.gov userinfo returned an unsuccessful status")
	}
	return decodeProfile(resp.Body)
}

func decodeProfile(body io.ReadCloser) (*LoginGovProfile, error) {
	decoder := json.NewDecoder(http.MaxBytesReader(nil, body, maxUserInfoResponseBytes))
	var profile LoginGovProfile
	if err := decoder.Decode(&profile); err != nil {
		return nil, errors.New("invalid login.gov userinfo response")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return nil, errors.New("login.gov userinfo contains trailing data")
	}
	profile.Email = strings.ToLower(strings.TrimSpace(profile.Email))
	if strings.TrimSpace(profile.Subject) == "" || profile.Email == "" {
		return nil, errors.New("login.gov userinfo is missing required claims")
	}
	if !profile.EmailVerified {
		return nil, errors.New("login.gov userinfo email is not verified")
	}
	return &profile, nil
}
