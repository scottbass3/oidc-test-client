package app

import (
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
)

// sentRedirectURI is the redirect_uri of an authorize URL or of a token request
// body.
func sentRedirectURI(t *testing.T, query string) string {
	t.Helper()
	q, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	return q.Get("redirect_uri")
}

func newUnlockedServer(t *testing.T, p *provider, redirect string) *Server {
	t.Helper()
	s := New(Options{StaticFS: staticWithIndex, ConfigFile: filepath.Join(t.TempDir(), "config.json"), TrustedProxies: proxyNet})
	s.config.Set(Config{
		AuthorizationURL: p.URL + "/auth",
		TokenURL:         p.URL + "/token",
		ClientID:         "client",
		RedirectURI:      redirect,
		Scopes:           []string{"openid"},
	})
	return s
}

// start starts a flow at target and returns its state and the redirect URI
// sent to the provider.
func (b *browser) startAt(target string) (state, redirect string) {
	b.t.Helper()
	rec := b.do(http.MethodGet, target, "")
	if rec.Code != http.StatusFound {
		b.t.Fatalf("%s: status %d: %s", target, rec.Code, rec.Body)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil {
		b.t.Fatal(err)
	}
	return loc.Query().Get("state"), loc.Query().Get("redirect_uri")
}

// exchanged returns the redirect URI the newest flow of the history exchanged
// its code with.
func (b *browser) exchanged() string {
	b.t.Helper()
	h := b.history()
	if len(h) == 0 || h[0].Result == nil {
		b.t.Fatalf("no flow in the history: %+v", h)
	}
	return sentRedirectURI(b.t, h[0].Result.Request.Body)
}

// Not locked, a flow without a configured redirect URI uses the callback of
// the address the browser reached the client at, and exchanges its code with
// the redirect URI it started with.
func TestDefaultRedirectURI(t *testing.T) {
	p := newProvider(t)

	t.Run("from the Host", func(t *testing.T) {
		b := &browser{t: t, s: newUnlockedServer(t, p, "")}
		state, redirect := b.startAt("http://rp.test:8080/auth/start")
		if want := "http://rp.test:8080/auth/callback"; redirect != want {
			t.Errorf("redirect_uri %q, want %q", redirect, want)
		}
		// The callback comes on another address: the flow's own redirect URI
		// is the one to send again.
		b.do(http.MethodGet, "http://other.test/auth/callback?code=c&state="+url.QueryEscape(state), "")
		if got := b.exchanged(); got != redirect {
			t.Errorf("exchanged with %q, want the flow's %q", got, redirect)
		}
	})

	t.Run("from a trusted proxy", func(t *testing.T) {
		b := &browser{t: t, s: newUnlockedServer(t, p, ""), remote: proxyAddr, header: behindProxy()}
		if _, redirect := b.startAt("/auth/start"); redirect != "https://example.com/auth/client/auth/callback" {
			t.Errorf("redirect_uri %q, want the callback under the proxy's prefix", redirect)
		}
	})

	t.Run("configured", func(t *testing.T) {
		b := &browser{t: t, s: newUnlockedServer(t, p, "https://rp.example/cb")}
		if _, redirect := b.startAt("http://rp.test/auth/start"); redirect != "https://rp.example/cb" {
			t.Errorf("redirect_uri %q, want the configured one", redirect)
		}
		if s := b.s.config.Get(); s.RedirectURI != "https://rp.example/cb" {
			t.Errorf("configuration changed: %q", s.RedirectURI)
		}
	})

	t.Run("authorize URL and token exchange", func(t *testing.T) {
		s := newUnlockedServer(t, p, "")
		b := &browser{t: t, s: s}
		var out struct {
			URL   string `json:"url"`
			State string `json:"state"`
		}
		b.json(http.MethodPost, "http://rp.test/api/authorize-url", `{}`, 200, &out)
		u, err := url.Parse(out.URL)
		if err != nil {
			t.Fatal(err)
		}
		if got := u.Query().Get("redirect_uri"); got != "http://rp.test/auth/callback" {
			t.Errorf("authorize URL redirect_uri %q, want the default", got)
		}

		b.json(http.MethodPost, "http://rp.test/api/authorize-url", `{"redirect_uri":"https://other.example/cb"}`, 200, &out)
		b.do(http.MethodGet, "/auth/callback?code=c&state="+url.QueryEscape(out.State), "")
		if got := b.exchanged(); got != "https://other.example/cb" {
			t.Errorf("exchanged with %q, want the redirect URI of the authorize URL", got)
		}

		var res OIDCResult
		b.json(http.MethodPost, "http://rp.test/api/token/exchange", `{"code":"c"}`, 200, &res)
		if got := sentRedirectURI(t, res.Request.Body); got != "http://rp.test/auth/callback" {
			t.Errorf("token exchange redirect_uri %q, want the default", got)
		}
		if s.config.Get().RedirectURI != "" {
			t.Error("the default was saved")
		}
	})
}

// Locked, the redirect URI comes from the environment only.
func TestLockedRedirectURIRequired(t *testing.T) {
	s := newLockedServer(t, newProvider(t))
	cfg := s.config.Get()
	cfg.RedirectURI = ""
	s.config.Set(cfg)
	// Full Flow, the Authorize tab's URL and the Token tab's exchange all refuse,
	// and none keeps a session or a state.
	for _, tc := range []struct{ method, target, body string }{
		{http.MethodGet, "http://rp.test/auth/start", ""},
		{http.MethodPost, "http://rp.test/api/authorize-url", `{"redirect_uri":"https://ignored.example/cb"}`},
		{http.MethodPost, "http://rp.test/api/token/exchange", `{"code":"c","redirect_uri":"https://ignored.example/cb"}`},
	} {
		b := &browser{t: t, s: s}
		rec := b.do(tc.method, tc.target, tc.body)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "redirect_uri not configured") {
			t.Errorf("%s: status %d, want 400 'redirect_uri not configured': %s", tc.target, rec.Code, rec.Body)
		}
		if b.cookie != nil {
			t.Errorf("%s: a refused request opened a session", tc.target)
		}
	}
}
