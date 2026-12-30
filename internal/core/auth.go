package core

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
)

// ForbiddenScopes are Google OAuth scopes that gws-guard refuses to store or use
// regardless of what the user accidentally clicked on the consent screen.
var ForbiddenScopes = map[string]string{
	"https://mail.google.com/":                                 "full Gmail access including permanent delete and send",
	"https://www.googleapis.com/auth/gmail.send":               "permits sending email directly",
	"https://www.googleapis.com/auth/gmail.compose":            "permits sending email in addition to drafting",
	"https://www.googleapis.com/auth/gmail.modify":             "permits sending and trashing email",
	"https://www.googleapis.com/auth/gmail.settings.basic":     "permits creating auto-forwarding/filters",
	"https://www.googleapis.com/auth/gmail.settings.sharing":   "permits changing forwarding/delegation",
	"https://www.googleapis.com/auth/calendar":                 "full Calendar access including deleting events",
	"https://www.googleapis.com/auth/calendar.events":          "permits deleting events and sending external invites",
}

// StoredToken holds an OAuth2 token along with the verified granted scopes.
type StoredToken struct {
	Token         *oauth2.Token `json:"token"`
	GrantedScopes []string      `json:"granted_scopes"`
	Service       string        `json:"service"`
	Account       string        `json:"account"`
	UpdatedAt     time.Time     `json:"updated_at"`
}

// ValidateGrantedScopes fails closed if any forbidden scope is present or if
// any required scope is missing.
func ValidateGrantedScopes(granted, required []string, extraForbidden map[string]string) error {
	grantedSet := make(map[string]bool, len(granted))
	for _, s := range granted {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		grantedSet[s] = true
		if reason, bad := ForbiddenScopes[s]; bad {
			return fmt.Errorf("refusing forbidden OAuth scope %q (%s)", s, reason)
		}
		if reason, bad := extraForbidden[s]; bad {
			return fmt.Errorf("refusing forbidden OAuth scope %q (%s)", s, reason)
		}
	}
	for _, req := range required {
		if !grantedSet[req] {
			return fmt.Errorf("missing required OAuth scope %q", req)
		}
	}
	return nil
}

// TokenStore manages separate per-account, per-service OAuth tokens on disk (0600).
type TokenStore struct {
	dir string
	mu  sync.Mutex
}

func NewTokenStore(dataDir string) *TokenStore {
	return &TokenStore{dir: filepath.Join(dataDir, "tokens")}
}

func (ts *TokenStore) tokenPath(account, service string) string {
	return filepath.Join(ts.dir, fmt.Sprintf("%s.%s.json", account, service))
}

// Save writes a validated token atomically with mode 0600.
func (ts *TokenStore) Save(st *StoredToken, requiredScopes []string, extraForbidden map[string]string) error {
	if err := ValidateGrantedScopes(st.GrantedScopes, requiredScopes, extraForbidden); err != nil {
		return err
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()

	if err := os.MkdirAll(ts.dir, 0o700); err != nil {
		return fmt.Errorf("create token dir: %w", err)
	}
	st.UpdatedAt = time.Now().UTC()
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	dst := ts.tokenPath(st.Account, st.Service)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, append(data, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dst)
}

// Load reads and re-validates a stored token, failing closed on forbidden scopes.
func (ts *TokenStore) Load(account, service string, requiredScopes []string, extraForbidden map[string]string) (*StoredToken, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()

	raw, err := os.ReadFile(ts.tokenPath(account, service))
	if err != nil {
		return nil, err
	}
	var st StoredToken
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse token %s/%s: %w", account, service, err)
	}
	if st.Token == nil || st.Token.AccessToken == "" {
		return nil, fmt.Errorf("empty token for %s/%s", account, service)
	}
	if err := ValidateGrantedScopes(st.GrantedScopes, requiredScopes, extraForbidden); err != nil {
		return nil, fmt.Errorf("stored token %s/%s rejected: %w", account, service, err)
	}
	return &st, nil
}

// TokenSource returns an auto-refreshing oauth2.TokenSource that persists refreshed tokens.
func (ts *TokenStore) TokenSource(ctx context.Context, oauthCfg *oauth2.Config, account, service string, requiredScopes []string, extraForbidden map[string]string) (oauth2.TokenSource, error) {
	st, err := ts.Load(account, service, requiredScopes, extraForbidden)
	if err != nil {
		return nil, err
	}
	base := oauthCfg.TokenSource(ctx, st.Token)
	return &persistingTokenSource{
		base:           base,
		store:          ts,
		stored:         st,
		requiredScopes: requiredScopes,
		extraForbidden: extraForbidden,
	}, nil
}

type persistingTokenSource struct {
	mu             sync.Mutex
	base           oauth2.TokenSource
	store          *TokenStore
	stored         *StoredToken
	requiredScopes []string
	extraForbidden map[string]string
}

func (p *persistingTokenSource) Token() (*oauth2.Token, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	tok, err := p.base.Token()
	if err != nil {
		return nil, err
	}
	if tok.AccessToken != p.stored.Token.AccessToken {
		p.stored.Token = tok
		if err := p.store.Save(p.stored, p.requiredScopes, p.extraForbidden); err != nil {
			return nil, err
		}
	}
	return tok, nil
}

// RunPKCEAuthFlow runs a local loopback OAuth2 PKCE flow and verifies granted scopes
// against Google's tokeninfo endpoint before storing the token.
func RunPKCEAuthFlow(ctx context.Context, store *TokenStore, account, service, clientID, clientSecret string, scopes []string, extraForbidden map[string]string) (*StoredToken, error) {
	if clientID == "" {
		return nil, fmt.Errorf("missing client_id for %s/%s", account, service)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("listen loopback callback: %w", err)
	}
	defer ln.Close()
	redirectURL := fmt.Sprintf("http://%s/callback", ln.Addr().String())

	verifier, challenge, err := generatePKCE()
	if err != nil {
		return nil, err
	}
	state, err := randomToken(24)
	if err != nil {
		return nil, err
	}

	oauthCfg := &oauth2.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Endpoint:     google.Endpoint,
		RedirectURL:  redirectURL,
		Scopes:       scopes,
	}

	codeCh := make(chan string, 1)
	errCh := make(chan error, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("state") != state {
			http.Error(w, "invalid OAuth state", http.StatusBadRequest)
			errCh <- errors.New("OAuth state mismatch")
			return
		}
		if e := r.URL.Query().Get("error"); e != "" {
			http.Error(w, "authorization denied", http.StatusForbidden)
			errCh <- fmt.Errorf("OAuth error: %s", e)
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "missing code", http.StatusBadRequest)
			errCh <- errors.New("missing OAuth code")
			return
		}
		_, _ = w.Write([]byte("gws-guard: authorization received; you may close this tab.\n"))
		codeCh <- code
	})

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	authURL := oauthCfg.AuthCodeURL(
		state,
		oauth2.AccessTypeOffline,
		oauth2.ApprovalForce,
		oauth2.SetAuthURLParam("code_challenge", challenge),
		oauth2.SetAuthURLParam("code_challenge_method", "S256"),
		oauth2.SetAuthURLParam("include_granted_scopes", "false"),
	)
	fmt.Fprintf(os.Stderr, "\nOpen this URL to authorize %s (%s):\n\n  %s\n\nWaiting for callback...\n", account, service, authURL)

	var code string
	select {
	case code = <-codeCh:
	case err := <-errCh:
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	tok, err := oauthCfg.Exchange(ctx, code, oauth2.SetAuthURLParam("code_verifier", verifier))
	if err != nil {
		return nil, fmt.Errorf("exchange code: %w", err)
	}

	granted, err := fetchGrantedScopes(ctx, tok.AccessToken)
	if err != nil {
		return nil, fmt.Errorf("verify granted scopes: %w", err)
	}
	st := &StoredToken{
		Token:         tok,
		GrantedScopes: granted,
		Service:       service,
		Account:       account,
	}
	if err := store.Save(st, scopes, extraForbidden); err != nil {
		return nil, err
	}
	return st, nil
}

func fetchGrantedScopes(ctx context.Context, accessToken string) ([]string, error) {
	u := "https://oauth2.googleapis.com/tokeninfo?access_token=" + url.QueryEscape(accessToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("tokeninfo HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Scope string `json:"scope"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	return strings.Fields(payload.Scope), nil
}

func generatePKCE() (verifier, challenge string, err error) {
	verifier, err = randomToken(32)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge = base64.RawURLEncoding.EncodeToString(sum[:])
	return verifier, challenge, nil
}

func randomToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
