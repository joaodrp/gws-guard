package core

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/zalando/go-keyring"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/google"
	"golang.org/x/term"
)

const keyringService = "gws-guard"

// ForbiddenScopes are Google OAuth scopes unconditionally refused regardless of policy.
var ForbiddenScopes = map[string]string{
	"https://mail.google.com/":                               "full Gmail access including permanent delete and send",
	"https://www.googleapis.com/auth/gmail.send":             "permits sending email directly",
	"https://www.googleapis.com/auth/gmail.compose":          "permits sending email in addition to drafting",
	"https://www.googleapis.com/auth/gmail.modify":           "permits sending and trashing email",
	"https://www.googleapis.com/auth/gmail.messages":         "broad Gmail message mutation",
	"https://www.googleapis.com/auth/gmail.messages.delete":  "permits deleting Gmail messages",
	"https://www.googleapis.com/auth/gmail.drafts":           "permits sending/deleting drafts",
	"https://www.googleapis.com/auth/gmail.settings.basic":   "permits creating auto-forwarding/filters",
	"https://www.googleapis.com/auth/gmail.settings.filters": "permits creating auto-forwarding/filters",
	"https://www.googleapis.com/auth/gmail.settings.sharing": "permits changing forwarding/delegation",
	"https://www.googleapis.com/auth/calendar":               "full Calendar access including deleting events",
	"https://www.googleapis.com/auth/calendar.events":        "permits deleting events and sending external invites",
}

// StoredToken holds an OAuth2 token along with verified granted scopes and identity.
type StoredToken struct {
	Token         *oauth2.Token `json:"token"`
	GrantedScopes []string      `json:"granted_scopes"`
	ClientID      string        `json:"client_id,omitempty"`
	Service       string        `json:"service"`
	Account       string        `json:"account"`
	UpdatedAt     time.Time     `json:"updated_at"`
}

// ValidateGrantedScopes enforces an exact per-service, per-policy scope allowlist:
// every required scope must be present, and NO extra or forbidden scope is permitted.
func ValidateGrantedScopes(granted, required []string, extraForbidden map[string]string) error {
	reqSet := make(map[string]bool, len(required))
	for _, r := range required {
		r = strings.TrimSpace(r)
		if r != "" {
			reqSet[r] = true
		}
	}
	grantedSet := make(map[string]bool, len(granted))
	for _, s := range granted {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if reason, bad := ForbiddenScopes[s]; bad {
			return fmt.Errorf("refusing forbidden OAuth scope %q (%s)", s, reason)
		}
		if reason, bad := extraForbidden[s]; bad {
			return fmt.Errorf("refusing forbidden OAuth scope %q (%s)", s, reason)
		}
		if !reqSet[s] {
			return fmt.Errorf("refusing unexpected OAuth scope %q outside exact policy allowlist", s)
		}
		grantedSet[s] = true
	}
	for req := range reqSet {
		if !grantedSet[req] {
			return fmt.Errorf("missing required OAuth scope %q", req)
		}
	}
	return nil
}

// TokenStore manages separate per-account, per-service OAuth tokens in the OS
// keychain (macOS Keychain / Linux Secret Service / Windows Credential Manager)
// and/or atomic 0600 files on disk.
type TokenStore struct {
	dir  string
	mode string // "file", "keyring", or "auto"
	mu   sync.Mutex
}

// NewTokenStore returns a file-backed TokenStore (0600 files under dataDir/tokens).
func NewTokenStore(dataDir string) *TokenStore {
	return &TokenStore{dir: filepath.Join(dataDir, "tokens"), mode: "file"}
}

// NewTokenStoreWithMode returns a TokenStore configured for "auto", "keyring", or "file".
func NewTokenStoreWithMode(dataDir, mode string) *TokenStore {
	if mode == "" {
		mode = "auto"
	}
	return &TokenStore{dir: filepath.Join(dataDir, "tokens"), mode: mode}
}

func (ts *TokenStore) tokenPath(account, service string) string {
	return filepath.Join(ts.dir, fmt.Sprintf("%s.%s.json", account, service))
}

func keyringTokenKey(account, service string) string {
	return fmt.Sprintf("token:%s:%s", account, service)
}

func keyringSecretKey(account, service string) string {
	return fmt.Sprintf("client_secret:%s:%s", account, service)
}

// SaveClientSecret stores an OAuth client secret in the OS keychain (keyring/auto modes).
func (ts *TokenStore) SaveClientSecret(account, service, secret string) error {
	if ts.mode == "file" {
		return errors.New("cannot store client secret in keyring when token_store=file; use client_secret_env")
	}
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return errors.New("client secret cannot be empty")
	}
	return keyring.Set(keyringService, keyringSecretKey(account, service), secret)
}

// ResolveClientSecret checks the configured env var first, then falls back to the OS keychain.
func (ts *TokenStore) ResolveClientSecret(account, service, envName string) string {
	if envName != "" {
		if v := os.Getenv(envName); v != "" {
			return v
		}
	}
	if ts.mode == "keyring" || ts.mode == "auto" {
		if v, err := keyring.Get(keyringService, keyringSecretKey(account, service)); err == nil && v != "" {
			return v
		}
	}
	return ""
}

// Save writes a validated token to the OS keychain and/or atomically with mode 0600 on disk.
func (ts *TokenStore) Save(st *StoredToken, requiredScopes []string, extraForbidden map[string]string) error {
	if err := ValidateGrantedScopes(st.GrantedScopes, requiredScopes, extraForbidden); err != nil {
		return err
	}
	ts.mu.Lock()
	defer ts.mu.Unlock()

	copyTok := *st
	copyTok.UpdatedAt = time.Now().UTC()
	// Compact JSON keeps keyring payloads well below macOS `security -i`'s 4095-byte line limit.
	compactData, err := json.Marshal(&copyTok)
	if err != nil {
		return err
	}
	prettyData, err := json.MarshalIndent(&copyTok, "", "  ")
	if err != nil {
		return err
	}

	if ts.mode == "keyring" || ts.mode == "auto" {
		if err := keyring.Set(keyringService, keyringTokenKey(st.Account, st.Service), string(compactData)); err == nil {
			// Remove any leftover file copy to prevent keyring/file split-brain in auto mode.
			_ = os.Remove(ts.tokenPath(st.Account, st.Service))
			st.UpdatedAt = copyTok.UpdatedAt
			return nil
		} else if ts.mode == "keyring" {
			return fmt.Errorf("save token to OS keyring: %w", err)
		}
		// In "auto" mode, fall through to 0600 file when no desktop keyring is available (e.g. headless systemd).
		// Best-effort delete any stale keyring entry so subsequent loads read the newer file.
		_ = keyring.Delete(keyringService, keyringTokenKey(st.Account, st.Service))
	}

	if err := os.MkdirAll(ts.dir, 0o700); err != nil {
		return fmt.Errorf("create token dir: %w", err)
	}
	dst := ts.tokenPath(st.Account, st.Service)
	tmpFile, err := os.CreateTemp(ts.dir, fmt.Sprintf(".%s.%s.*.tmp", st.Account, st.Service))
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := func() { _ = os.Remove(tmpPath) }
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return err
	}
	if _, err := tmpFile.Write(append(prettyData, '\n')); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		cleanupTmp()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		cleanupTmp()
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		cleanupTmp()
		return err
	}
	st.UpdatedAt = copyTok.UpdatedAt
	return nil
}

// Load reads and re-validates a stored token, verifying account, service, and exact scopes.
func (ts *TokenStore) Load(account, service string, requiredScopes []string, extraForbidden map[string]string) (*StoredToken, error) {
	ts.mu.Lock()
	defer ts.mu.Unlock()

	var raw []byte
	var err error
	if ts.mode == "keyring" || ts.mode == "auto" {
		if val, kerr := keyring.Get(keyringService, keyringTokenKey(account, service)); kerr == nil {
			raw = []byte(val)
		} else if ts.mode == "keyring" {
			return nil, fmt.Errorf("load token from OS keyring: %w", kerr)
		}
	}
	if raw == nil {
		raw, err = os.ReadFile(ts.tokenPath(account, service))
		if err != nil {
			return nil, err
		}
	}
	var st StoredToken
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse token %s/%s: %w", account, service, err)
	}
	if st.Token == nil || st.Token.AccessToken == "" {
		return nil, fmt.Errorf("empty token for %s/%s", account, service)
	}
	if st.Account != account || st.Service != service {
		return nil, fmt.Errorf("stored token identity mismatch: got %s/%s, want %s/%s", st.Account, st.Service, account, service)
	}
	if err := ValidateGrantedScopes(st.GrantedScopes, requiredScopes, extraForbidden); err != nil {
		return nil, fmt.Errorf("stored token %s/%s rejected: %w", account, service, err)
	}
	return &st, nil
}

func newBoundedOAuthHTTPClient() *http.Client {
	return &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// TokenSource returns an auto-refreshing oauth2.TokenSource that verifies the
// access token against Google's tokeninfo endpoint on first use AND on every
// refresh (scopes + audience), persisting refreshed tokens before updating memory.
func (ts *TokenStore) TokenSource(ctx context.Context, oauthCfg *oauth2.Config, account, service string, requiredScopes []string, extraForbidden map[string]string) (oauth2.TokenSource, error) {
	st, err := ts.Load(account, service, requiredScopes, extraForbidden)
	if err != nil {
		return nil, err
	}
	if oauthCfg.ClientID == "" || st.ClientID == "" || st.ClientID != oauthCfg.ClientID {
		return nil, fmt.Errorf("stored token %s/%s client_id missing or mismatch (re-run gws-guard auth)", account, service)
	}
	oauthCtx := context.WithValue(ctx, oauth2.HTTPClient, newBoundedOAuthHTTPClient())
	base := oauthCfg.TokenSource(oauthCtx, st.Token)
	return &persistingTokenSource{
		base:           base,
		store:          ts,
		stored:         st,
		clientID:       oauthCfg.ClientID,
		requiredScopes: requiredScopes,
		extraForbidden: extraForbidden,
		verifyFn:       verifyTokenInfo,
	}, nil
}

// VerifyStoredTokenLive refreshes if needed and verifies the active access token
// against Google's tokeninfo endpoint (catching revoked grants, wrong audience, or broadened scopes).
func (ts *TokenStore) VerifyStoredTokenLive(ctx context.Context, oauthCfg *oauth2.Config, account, service string, requiredScopes []string, extraForbidden map[string]string) (*StoredToken, error) {
	src, err := ts.TokenSource(ctx, oauthCfg, account, service, requiredScopes, extraForbidden)
	if err != nil {
		return nil, err
	}
	if _, err := src.Token(); err != nil {
		return nil, err
	}
	return ts.Load(account, service, requiredScopes, extraForbidden)
}

type persistingTokenSource struct {
	mu             sync.Mutex
	base           oauth2.TokenSource
	store          *TokenStore
	stored         *StoredToken
	clientID       string
	requiredScopes []string
	extraForbidden map[string]string
	verified       bool
	verifyFn       func(context.Context, string) ([]string, string, error)
}

func (p *persistingTokenSource) Token() (*oauth2.Token, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	tok, err := p.base.Token()
	if err != nil {
		return nil, errors.New("OAuth token refresh failed (token may be revoked; re-run gws-guard auth)")
	}
	changed := tok.AccessToken != p.stored.Token.AccessToken
	if !p.verified || changed {
		vctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		verify := p.verifyFn
		if verify == nil {
			verify = verifyTokenInfo
		}
		granted, aud, err := verify(vctx, tok.AccessToken)
		if err != nil {
			return nil, fmt.Errorf("verify OAuth token: %w (re-run gws-guard auth if revoked)", err)
		}
		if p.clientID == "" || aud == "" || aud != p.clientID {
			return nil, errors.New("OAuth token audience missing or mismatch")
		}
		if err := ValidateGrantedScopes(granted, p.requiredScopes, p.extraForbidden); err != nil {
			return nil, fmt.Errorf("live OAuth token rejected: %w", err)
		}
		if changed {
			candidate := *p.stored
			candidate.Token = tok
			candidate.GrantedScopes = granted
			candidate.ClientID = p.clientID
			// Persist BEFORE updating in-memory state so failed saves retry cleanly.
			if err := p.store.Save(&candidate, p.requiredScopes, p.extraForbidden); err != nil {
				return nil, err
			}
			*p.stored = candidate
		}
		p.verified = true
	}
	return tok, nil
}

// RunPKCEAuthFlow runs a local loopback OAuth2 PKCE flow and verifies granted scopes
// and client audience against Google's tokeninfo endpoint before storing the token.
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
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		// Ignore unrelated loopback requests with wrong/missing state (RFC 8252).
		if r.URL.Query().Get("state") != state {
			http.Error(w, "invalid OAuth state", http.StatusBadRequest)
			return
		}
		if e := r.URL.Query().Get("error"); e != "" {
			http.Error(w, "authorization denied", http.StatusForbidden)
			select {
			case errCh <- fmt.Errorf("OAuth error: %s", StripInvisibleUnicode(e)):
			default:
			}
			return
		}
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "missing code", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte("gws-guard: authorization received; you may close this tab.\n"))
		select {
		case codeCh <- code:
		default:
		}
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
	interactive := term.IsTerminal(int(os.Stdin.Fd()))
	if interactive {
		fmt.Fprintf(os.Stderr, "\nOpen this URL to authorize %s (%s):\n\n  %s\n\nWaiting for localhost callback (or paste the redirected http://127.0.0.1:... URL and press Enter):\n", account, service, authURL)
		go func() {
			sc := bufio.NewScanner(os.Stdin)
			for sc.Scan() {
				line := strings.TrimSpace(sc.Text())
				if line == "" {
					continue
				}
				parsedCode, perr := parseOAuthCallbackURL(line, state)
				if perr != nil {
					fmt.Fprintf(os.Stderr, "Invalid callback URL (%v) — paste the full redirected URL or press Ctrl-C:\n", perr)
					continue
				}
				select {
				case codeCh <- parsedCode:
				default:
				}
				return
			}
		}()
	} else {
		fmt.Fprintf(os.Stderr, "\nOpen this URL to authorize %s (%s):\n\n  %s\n\nWaiting for callback...\n", account, service, authURL)
	}

	var code string
	select {
	case code = <-codeCh:
	case err := <-errCh:
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	exchCtx := context.WithValue(ctx, oauth2.HTTPClient, newBoundedOAuthHTTPClient())
	tok, err := oauthCfg.Exchange(exchCtx, code, oauth2.SetAuthURLParam("code_verifier", verifier))
	if err != nil {
		return nil, errors.New("OAuth code exchange failed")
	}

	granted, aud, err := verifyTokenInfo(ctx, tok.AccessToken)
	if err != nil {
		return nil, fmt.Errorf("verify granted scopes: %w", err)
	}
	if aud == "" || aud != clientID {
		return nil, errors.New("OAuth token audience missing or does not match configured client_id")
	}
	st := &StoredToken{
		Token:         tok,
		GrantedScopes: granted,
		ClientID:      clientID,
		Service:       service,
		Account:       account,
	}
	if err := store.Save(st, scopes, extraForbidden); err != nil {
		return nil, err
	}
	return st, nil
}

// parseOAuthCallbackURL extracts and validates the OAuth authorization code and CSRF state
// from a pasted loopback redirect URL (for remote/SSH auth sessions).
func parseOAuthCallbackURL(rawURL, expectedState string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.RawQuery == "" {
		return "", errors.New("expected full redirect URL containing query parameters")
	}
	host := strings.ToLower(u.Hostname())
	if !strings.EqualFold(u.Scheme, "http") || (host != "127.0.0.1" && host != "localhost" && host != "::1") || u.Path != "/callback" {
		return "", errors.New("callback URL must be a localhost /callback redirect")
	}
	q := u.Query()
	if e := q.Get("error"); e != "" {
		return "", fmt.Errorf("OAuth error: %s", StripInvisibleUnicode(e))
	}
	if q.Get("state") != expectedState {
		return "", errors.New("OAuth state mismatch")
	}
	code := q.Get("code")
	if code == "" {
		return "", errors.New("missing OAuth code")
	}
	return code, nil
}

// verifyTokenInfo sends the access token in a POST form body (never in the URL, M1)
// and returns sanitized errors that never contain the token or request URL.
func verifyTokenInfo(ctx context.Context, accessToken string) (scopes []string, aud string, err error) {
	form := url.Values{"access_token": {accessToken}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://oauth2.googleapis.com/tokeninfo", strings.NewReader(form))
	if err != nil {
		return nil, "", errors.New("build tokeninfo request failed")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{
		Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", errors.New("tokeninfo network request failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", fmt.Errorf("tokeninfo HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Scope string `json:"scope"`
		Aud   string `json:"aud"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64*1024)).Decode(&payload); err != nil {
		return nil, "", errors.New("decode tokeninfo response failed")
	}
	return strings.Fields(payload.Scope), strings.TrimSpace(payload.Aud), nil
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
