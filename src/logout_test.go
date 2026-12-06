package src

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/sevensolutions/traefik-oidc-auth/src/oidc"
	"github.com/sevensolutions/traefik-oidc-auth/src/session"
)

func newLogoutTestAuth(t *testing.T, unauthenticatedBehavior string) *TraefikOidcAuth {
	t.Helper()
	toa := newCallbackTestAuth(t, false, "https://idp.example.com/token", "https://idp.example.com/introspect")
	toa.Config.LoginUri = "/login"
	toa.Config.LogoutUri = "/logout"
	toa.Config.PostLogoutRedirectUri = "/bye"
	toa.Config.UnauthenticatedBehavior = unauthenticatedBehavior
	toa.DiscoveryDocument.EndSessionEndpoint = "https://idp.example.com/logout"
	toa.next = http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		t.Errorf("request to %s was forwarded upstream", req.RequestURI)
	})
	return toa
}

func newLogoutRequest(requestUri string, sessionCookie string) *http.Request {
	req := httptest.NewRequest("GET", "https://app.example.com"+requestUri, nil)
	req.RequestURI = requestUri // as on a real server, not the absolute url httptest puts there
	req.Header.Set("Accept", "text/html")
	if sessionCookie != "" {
		req.AddCookie(&http.Cookie{Name: "TraefikOidcAuth.Session", Value: sessionCookie})
	}
	return req
}

func assertSessionCookieCleared(t *testing.T, rw *httptest.ResponseRecorder) {
	t.Helper()
	for _, c := range rw.Result().Cookies() {
		if c.Name == "TraefikOidcAuth.Session" && c.MaxAge < 0 {
			return
		}
	}
	t.Errorf("expected the session cookie to be cleared, got Set-Cookie %v", rw.Header().Values("Set-Cookie"))
}

// Issue #305: a logout without a valid session must not start a login, which would come back to /logout
// and log the user out right away.
func TestServeHTTP_LogoutWithoutSessionRedirectsToPostLogoutRedirectUri(t *testing.T) {
	for _, behavior := range []string{"Challenge", "Auto", "Unauthorized", "Forward"} {
		for _, cookie := range []string{"", "not-a-valid-session"} {
			t.Run(behavior+"/cookie="+cookie, func(t *testing.T) {
				toa := newLogoutTestAuth(t, behavior)

				rw := httptest.NewRecorder()
				toa.ServeHTTP(rw, newLogoutRequest("/logout", cookie))

				if rw.Code != http.StatusFound {
					t.Fatalf("status=%d, want %d (body=%s)", rw.Code, http.StatusFound, rw.Body.String())
				}
				if location := rw.Header().Get("Location"); location != "https://app.example.com/bye" {
					t.Fatalf("Location=%q, want the post logout redirect uri", location)
				}
				assertSessionCookieCleared(t, rw)
			})
		}
	}
}

func TestServeHTTP_LogoutWithoutSessionFollowsValidRedirectUri(t *testing.T) {
	for _, param := range []string{"redirect_uri", "post_logout_redirect_uri"} {
		t.Run(param, func(t *testing.T) {
			toa := newLogoutTestAuth(t, "Challenge")
			toa.Config.ValidPostLogoutRedirectUris = []string{"https://app.example.com/goodbye"}

			rw := httptest.NewRecorder()
			toa.ServeHTTP(rw, newLogoutRequest("/logout?"+param+"=https://app.example.com/goodbye", ""))

			if location := rw.Header().Get("Location"); location != "https://app.example.com/goodbye" {
				t.Fatalf("status=%d Location=%q, want the redirect uri from the query", rw.Code, location)
			}
		})
	}
}

func TestServeHTTP_LogoutWithoutSessionRejectsUnlistedRedirectUri(t *testing.T) {
	toa := newLogoutTestAuth(t, "Challenge")
	toa.Config.ValidPostLogoutRedirectUris = []string{"https://app.example.com/goodbye"}

	rw := httptest.NewRecorder()
	toa.ServeHTTP(rw, newLogoutRequest("/logout?redirect_uri=https://evil.example.com/", ""))

	if rw.Code != http.StatusBadRequest {
		t.Fatalf("status=%d Location=%q, want %d", rw.Code, rw.Header().Get("Location"), http.StatusBadRequest)
	}
}

// An empty LogoutUri disables the logout endpoint instead of matching every request that has a session.
func TestServeHTTP_EmptyLogoutUriDoesNotMatchEveryRequest(t *testing.T) {
	server := newTokenTestServer(t)
	toa := newCallbackTestAuth(t, false, server.URL+"/token", server.URL+"/introspect")
	toa.Config.LogoutUri = ""
	toa.SessionStorage = session.CreateCookieSessionStorage()
	toa.Config.Provider.TokenRenewalThreshold = 0.5
	toa.Config.UnauthenticatedBehavior = "Challenge"
	toa.DiscoveryDocument.EndSessionEndpoint = "https://idp.example.com/logout"

	forwarded := false
	toa.next = http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		forwarded = true
	})

	// Log in to get a valid session cookie.
	loginRw := callbackWithState(t, toa, &oidc.OidcState{Action: "Login", RedirectUrl: "/"}, "code=abc", "")
	req := newLogoutRequest("/page", "")
	for _, c := range loginRw.Result().Cookies() {
		if strings.HasPrefix(c.Name, "TraefikOidcAuth.Session") {
			req.AddCookie(c)
		}
	}

	rw := httptest.NewRecorder()
	toa.ServeHTTP(rw, req)

	if !forwarded {
		t.Fatalf("status=%d Location=%q, want the request forwarded upstream", rw.Code, rw.Header().Get("Location"))
	}
}
