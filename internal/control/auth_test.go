package control

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The session cookie is Secure whenever the browser reached the console over
// HTTPS, also through a front that ends TLS and says so in X-Forwarded-Proto,
// and the cookie that signs out matches the one that signed in.
func TestSessionCookieSecureBehindHTTPS(t *testing.T) {
	a := newAdminRig(t)
	cases := []struct {
		name  string
		proto string
		want  bool
	}{
		{"plain HTTP, no front", "", false},
		{"a front that ends TLS", "https", true},
		{"any case", "HTTPS", true},
		{"several fronts: the browser reached the first", "https, http", true},
		{"a front on plain HTTP", "http", false},
		{"several fronts, plain HTTP first", "http, https", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, step := range []struct{ path, body string }{
				{"/auth/token", `{"token":"` + a.token + `"}`},
				{"/auth/logout", ""},
			} {
				req, _ := http.NewRequest("POST", a.srv.URL+step.path, strings.NewReader(step.body))
				req.Header.Set("Content-Type", "application/json")
				if tc.proto != "" {
					req.Header.Set("X-Forwarded-Proto", tc.proto)
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				var ck *http.Cookie
				for _, c := range resp.Cookies() {
					if c.Name == SessionCookie {
						ck = c
					}
				}
				if ck == nil {
					t.Fatalf("%s: no session cookie (status %d)", step.path, resp.StatusCode)
				}
				if ck.Secure != tc.want || !ck.HttpOnly || ck.SameSite != http.SameSiteStrictMode {
					t.Fatalf("%s: Secure=%v HttpOnly=%v SameSite=%v, want Secure=%v", step.path, ck.Secure, ck.HttpOnly, ck.SameSite, tc.want)
				}
			}
		})
	}

	// TLS ended by the console's own listener.
	req := httptest.NewRequest("POST", "/auth/token", nil)
	req.TLS = &tls.ConnectionState{}
	if !a.console.secureCookies(req) {
		t.Fatal("a request over TLS must get a Secure cookie")
	}
}
