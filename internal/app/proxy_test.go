package app

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

const (
	proxyAddr    = "10.0.0.2:41000"
	strangerAddr = "192.0.2.7:41000"
)

var proxyNet = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

// behindProxy is what a proxy serving the client at
// https://example.com/auth/client/ sends, the prefix stripped.
func behindProxy() http.Header {
	return http.Header{
		"X-Forwarded-Proto":  {"https"},
		"X-Forwarded-Host":   {"example.com"},
		"X-Forwarded-Prefix": {"/auth/client"},
	}
}

var staticWithIndex = fstest.MapFS{
	"static/index.html": {Data: []byte("<!DOCTYPE html>\n<html>\n<head>\n  <title>t</title>\n</head>\n</html>")},
	"static/style.css":  {Data: []byte("body{}")},
}

func TestParseTrustedProxies(t *testing.T) {
	got, err := ParseTrustedProxies("10.0.0.1, 172.16.0.0/12 ::1,fd00::/8 ::ffff:192.168.0.0/112")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"10.0.0.1/32", "172.16.0.0/12", "::1/128", "fd00::/8", "192.168.0.0/16"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i].String() != want[i] {
			t.Errorf("got %v, want %v", got, want)
		}
	}
	for _, bad := range []string{"", " , ", "10.0.0.300", "10.0.0.0/33", "proxy", "::ffff:0.0.0.0/64"} {
		if _, err := ParseTrustedProxies(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The page names the prefix of a trusted proxy in its <base>, only a plain
// path, and is never cached.
func TestPageBaseFromTrustedProxy(t *testing.T) {
	s := New(Options{StaticFS: staticWithIndex, ConfigFile: filepath.Join(t.TempDir(), "config.json"), TrustedProxies: proxyNet})
	page := func(remote, prefix string) string {
		h := behindProxy()
		h.Set("X-Forwarded-Prefix", prefix)
		rec := (&browser{t: t, s: s, remote: remote, header: h}).do(http.MethodGet, "/", "")
		if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("prefix %q: status %d, Cache-Control %q, want 200 and no-store", prefix, rec.Code, rec.Header().Get("Cache-Control"))
		}
		return rec.Body.String()
	}

	for prefix, base := range map[string]string{
		"/auth/client":  "/auth/client/",
		"/auth/client/": "/auth/client/",
		"/a.b/c-d_e~":   "/a.b/c-d_e~/",
	} {
		if body := page(proxyAddr, prefix); !strings.Contains(body, `<head>`+"\n"+`  <base href="`+base+`">`) {
			t.Errorf("prefix %q: want <base href=%q> in %s", prefix, base, body)
		}
	}
	for _, prefix := range []string{"/", "//evil.example/", "https://evil.example/", "/a/../b", "/./a", "/a b", `/a"><script>`, "/a?b", "/a%2Fb"} {
		if body := page(proxyAddr, prefix); strings.Contains(body, "<base") {
			t.Errorf("prefix %q: got a <base>: %s", prefix, body)
		}
	}
	// A proxy that adds its value after the browser's: its own, the last, counts.
	for name, h := range map[string]http.Header{
		"two lines": {"X-Forwarded-Prefix": {"/uploads/u123", "/auth/client"}},
		"one list":  {"X-Forwarded-Prefix": {"/uploads/u123, /auth/client"}},
	} {
		body := (&browser{t: t, s: s, remote: proxyAddr, header: h}).do(http.MethodGet, "/", "").Body.String()
		if !strings.Contains(body, `<base href="/auth/client/">`) {
			t.Errorf("%s: want the proxy's prefix, the last: %s", name, body)
		}
	}
	if body := page(strangerAddr, "/auth/client"); strings.Contains(body, "<base") {
		t.Errorf("a prefix from an untrusted address was taken: %s", body)
	}
	if s := New(Options{StaticFS: staticWithIndex, ConfigFile: filepath.Join(t.TempDir(), "config.json")}); strings.Contains(
		(&browser{t: t, s: s, remote: proxyAddr, header: behindProxy()}).do(http.MethodGet, "/", "").Body.String(), "<base") {
		t.Error("a prefix was taken without TRUSTED_PROXIES")
	}
}

// Under the prefix of a proxy, a locked session has a __Host- cookie of its
// own, a flow comes back under the prefix, and the origin of a request is
// checked against the host the proxy names.
func TestLockedBehindProxy(t *testing.T) {
	p := newProvider(t)
	s := newLockedServer(t, p)
	s.trustedProxies = proxyNet

	alice := &browser{t: t, s: s, remote: proxyAddr, header: behindProxy()}
	id := alice.flow("alice")
	rec := alice.do(http.MethodGet, "/auth/callback?code=c&state="+alice.start(), "")
	if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/auth/client/?flow=") {
		t.Errorf("callback to %q, want the page under the prefix", loc)
	}
	if body := alice.do(http.MethodGet, "/auth/callback?state=unknown", "").Body.String(); !strings.Contains(body, `href="/auth/client/style.css"`) {
		t.Errorf("error page: want links under the prefix: %s", body)
	}
	if c := alice.cookie; c == nil || c.Name != cookieName("/auth/client/") || c.Name == sessionCookie || c.Path != "/" || !c.Secure {
		t.Fatalf("cookie %+v, want a Secure __Host- cookie of the prefix, at /", c)
	}
	if h := alice.history(); len(h) != 2 || h[1].ID != id {
		t.Errorf("history %+v, want the flow %s", h, id)
	}

	// The client of another prefix of the host, or the one reached directly,
	// has other sessions.
	direct := &browser{t: t, s: s, cookie: alice.cookie}
	if h := direct.history(); len(h) != 0 {
		t.Errorf("the cookie of the prefix opened the session without it: %+v", h)
	}

	for _, tc := range []struct {
		name, remote string
		code         int
	}{
		{"through the proxy", proxyAddr, 200},
		{"from elsewhere, with the proxy's headers", strangerAddr, http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodPost, "http://app:8080/api/config", strings.NewReader(`{"scopes":["openid"]}`))
		req.RemoteAddr = tc.remote
		req.Header = behindProxy()
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", "https://example.com")
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, req)
		if rec.Code != tc.code {
			t.Errorf("%s: status %d, want %d: %s", tc.name, rec.Code, tc.code, rec.Body)
		}
	}
}

// The error page links back under the prefix, relative to auth/.
func TestCallbackErrorLinksAreRelative(t *testing.T) {
	s := New(Options{StaticFS: staticWithIndex, ConfigFile: filepath.Join(t.TempDir(), "config.json")})
	body := (&browser{t: t, s: s}).do(http.MethodGet, "/auth/callback?state=unknown", "").Body.String()
	if !strings.Contains(body, `href="../style.css"`) || !strings.Contains(body, `href="../"`) || strings.Contains(body, `href="/`) {
		t.Errorf("want links relative to auth/: %s", body)
	}
}

// A redirect URI that is not the callback behind the proxy is logged, once.
func TestRedirectURIMismatchIsLogged(t *testing.T) {
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	for redirect, warn := range map[string]bool{
		"https://example.com/auth/client/auth/callback": false,
		"https://example.com/auth/callback":             true,
	} {
		logged.Reset()
		s := New(Options{StaticFS: staticWithIndex, ConfigFile: filepath.Join(t.TempDir(), "config.json"), TrustedProxies: proxyNet})
		s.config.Set(Config{RedirectURI: redirect})
		h := behindProxy()
		h.Set("X-Forwarded-Proto", "HTTPS")
		b := &browser{t: t, s: s, remote: proxyAddr, header: h}
		b.do(http.MethodGet, "/", "")
		b.do(http.MethodGet, "/", "")
		if n := strings.Count(logged.String(), "is not the callback"); n != map[bool]int{true: 1, false: 0}[warn] {
			t.Errorf("redirect URI %s: logged %d times, want a warning: %v: %s", redirect, n, warn, logged.String())
		}
	}
}
