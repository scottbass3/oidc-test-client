package app

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
)

// ParseTrustedProxies parses a list of addresses and networks, such as
// "10.0.0.1, 172.16.0.0/12", separated by commas or spaces.
func ParseTrustedProxies(v string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' }) {
		if strings.Contains(f, "/") {
			p, err := netip.ParsePrefix(f)
			if err != nil {
				return nil, err
			}
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, err
		}
		a = a.Unmap()
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no address in %q", v)
	}
	return out, nil
}

// publicURL is where the browser reached the client: the scheme, the host and
// the path prefix that the reverse proxy in front strips, "/" without one.
type publicURL struct {
	proto, host, prefix string
}

// callback is the redirect URI of the client at that address.
func (u publicURL) callback() string {
	return u.proto + "://" + u.host + u.prefix + "auth/callback"
}

// prefixPattern is a path prefix as it may go in the <base> of the page and
// in the name of the cookie: segments of unreserved characters, no "." or
// ".." segment, nothing that would name another host.
var prefixPattern = regexp.MustCompile(`^(/[A-Za-z0-9_~-][A-Za-z0-9._~-]*)*/?$`)

// publicURL returns the address the browser reached r at. The X-Forwarded-
// headers only count from a trusted proxy, which sets them: anyone else could
// send them too. A prefix that is not a plain path is left out.
func (s *Server) publicURL(r *http.Request) publicURL {
	u := publicURL{proto: "http", host: r.Host, prefix: "/"}
	if r.TLS != nil {
		u.proto = "https"
	}
	if !s.fromTrustedProxy(r) {
		return u
	}
	if v := firstValue(r.Header.Get("X-Forwarded-Proto")); v == "http" || v == "https" {
		u.proto = v
	}
	if v := firstValue(r.Header.Get("X-Forwarded-Host")); v != "" {
		u.host = v
	}
	if v := firstValue(r.Header.Get("X-Forwarded-Prefix")); v != "" && prefixPattern.MatchString(v) {
		u.prefix = strings.TrimSuffix(v, "/") + "/"
	}
	return u
}

func (s *Server) fromTrustedProxy(r *http.Request) bool {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	a := ap.Addr().Unmap()
	for _, p := range s.trustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// firstValue is the first of the comma-separated values of a header: the one
// the proxy closest to the browser set.
func firstValue(h string) string {
	v, _, _ := strings.Cut(h, ",")
	return strings.TrimSpace(v)
}

// cookieName names the session cookie of the client served under prefix. Its
// path is "/", as the __Host- prefix requires, so the clients under the
// prefixes of one host each need a name of their own.
func cookieName(prefix string) string {
	if prefix == "/" {
		return sessionCookie
	}
	sum := sha256.Sum256([]byte(prefix))
	return sessionCookie + "-" + hex.EncodeToString(sum[:4])
}
