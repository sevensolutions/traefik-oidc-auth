package src

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sevensolutions/traefik-oidc-auth/src/errorPages"
	"github.com/sevensolutions/traefik-oidc-auth/src/oidc"
	"github.com/sevensolutions/traefik-oidc-auth/src/session"
)

// rotatingIdp simulates an authorization server with refresh token rotation and
// reuse detection (like Kanidm): presenting an already-rotated refresh token is
// rejected and counted as reuse.
type rotatingIdp struct {
	mu            sync.Mutex
	currentRT     string
	refreshCalls  int
	reuseCount    int
	failNextError bool
}

func (s *rotatingIdp) handler(t *testing.T) http.Handler {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}

		s.mu.Lock()
		if s.failNextError {
			s.failNextError = false
			s.mu.Unlock()
			http.Error(w, `{"error":"temporarily_unavailable"}`, http.StatusInternalServerError)
			return
		}

		rt := r.Form.Get("refresh_token")
		if rt != s.currentRT {
			s.reuseCount++
			s.mu.Unlock()
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}

		// Widen the race window so concurrent callers overlap in flight.
		time.Sleep(40 * time.Millisecond)

		s.refreshCalls++
		s.currentRT = fmt.Sprintf("rt-%d", s.refreshCalls)
		at := fmt.Sprintf("at-%d", s.refreshCalls)
		rtOut := s.currentRT
		s.mu.Unlock()

		_ = json.NewEncoder(w).Encode(&oidc.OidcTokenResponse{
			AccessToken:  at,
			IdToken:      "id-" + rtOut,
			TokenType:    "Bearer",
			ExpiresIn:    3600,
			RefreshToken: rtOut,
		})
	})
	mux.HandleFunc("/introspect", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			t.Errorf("ParseForm: %v", err)
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		// Only access tokens issued by a refresh are currently valid; "at-0" is expired.
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"active": r.Form.Get("token") != "at-0",
			"sub":    "user-1",
		})
	})
	return mux
}

func newCookieRenewalTestAuth(t *testing.T, serverURL string) *TraefikOidcAuth {
	t.Helper()
	toa := newCallbackTestAuth(t, false, serverURL+"/token", serverURL+"/introspect")
	toa.SessionStorage = session.CreateCookieSessionStorage()
	toa.Config.Provider.TokenRenewalThreshold = 0.75
	toa.Config.UnauthenticatedBehavior = "Unauthorized"
	toa.Config.ErrorPages = &errorPages.ErrorPagesConfig{Unauthenticated: &errorPages.ErrorPageConfig{}}
	return toa
}

func sessionCookies(t *testing.T, toa *TraefikOidcAuth, state *session.SessionState) []*http.Cookie {
	t.Helper()
	rw := httptest.NewRecorder()
	toa.storeSessionAndAttachCookie(state, rw)
	return rw.Result().Cookies()
}

func requestWithCookies(cookies []*http.Cookie) *http.Request {
	req := httptest.NewRequest("GET", "https://app.example.com/page", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	return req
}

func TestServeHTTP_ConcurrentTokenRenewalDoesNotReplayRefreshToken(t *testing.T) {
	idp := &rotatingIdp{currentRT: "rt-0"}
	server := httptest.NewServer(idp.handler(t))
	defer server.Close()

	toa := newCookieRenewalTestAuth(t, server.URL)
	var forwarded atomic.Int32
	toa.next = http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		forwarded.Add(1)
		rw.WriteHeader(http.StatusOK)
	})

	oldSession := &session.SessionState{
		Id:             "sess-1",
		RefreshedAt:    time.Now().Add(-time.Hour),
		AccessToken:    "at-0",
		IdToken:        "id-0",
		RefreshToken:   "rt-0",
		TokenExpiresIn: 3600,
		IsAuthorized:   true,
	}
	initialCookies := sessionCookies(t, toa, oldSession)

	const parallelRequests = 16
	results := make([]*httptest.ResponseRecorder, parallelRequests+4)
	start := make(chan struct{})
	var wg sync.WaitGroup

	for i := range parallelRequests {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			rw := httptest.NewRecorder()
			toa.ServeHTTP(rw, requestWithCookies(initialCookies))
			results[idx] = rw
		}(i)
	}
	close(start)
	wg.Wait()

	// Stragglers dispatched by the browser with the old cookie just after the first
	// refresh completed (e.g. before Set-Cookie was applied).
	time.Sleep(50 * time.Millisecond)
	for i := parallelRequests; i < len(results); i++ {
		rw := httptest.NewRecorder()
		toa.ServeHTTP(rw, requestWithCookies(initialCookies))
		results[i] = rw
	}

	if idp.reuseCount != 0 || idp.refreshCalls != 1 {
		t.Errorf("IdP saw %d refresh calls and %d reuse rejections, want 1 refresh and 0 reuse", idp.refreshCalls, idp.reuseCount)
	}
	if forwarded.Load() != int32(len(results)) {
		t.Errorf("forwarded %d requests upstream, want %d", forwarded.Load(), len(results))
	}

	for i, rw := range results {
		for _, c := range rw.Result().Cookies() {
			if c.MaxAge < 0 {
				t.Errorf("response %d cleared session cookie %q", i, c.Name)
			}
		}

		// Every response must write back a session holding the rotated refresh token.
		reqWithRespCookies := requestWithCookies(rw.Result().Cookies())
		ticket, err := readChunkedCookie(reqWithRespCookies, getSessionCookieName(toa.Config))
		if err != nil {
			t.Errorf("response %d session cookie unreadable: %v", i, err)
			continue
		}
		st, err := toa.SessionStorage.TryGetSession(toa.logger, toa.Config, ticket)
		if err != nil {
			t.Errorf("response %d session ticket: %v", i, err)
			continue
		}
		if st.RefreshToken != "rt-1" || st.AccessToken != "at-1" {
			t.Errorf("response %d stored tokens AT=%q RT=%q, want at-1/rt-1", i, st.AccessToken, st.RefreshToken)
		}
	}
}

func TestValidateSessionTicket_RenewalErrorIsNotCached(t *testing.T) {
	idp := &rotatingIdp{currentRT: "rt-0", failNextError: true}
	server := httptest.NewServer(idp.handler(t))
	defer server.Close()

	toa := newCookieRenewalTestAuth(t, server.URL)
	st := &session.SessionState{
		Id:             "sess-1",
		RefreshedAt:    time.Now().Add(-time.Hour),
		AccessToken:    "at-0",
		RefreshToken:   "rt-0",
		TokenExpiresIn: 3600,
	}
	ticket, err := toa.SessionStorage.StoreSession(toa.logger, toa.Config, st.Id, st)
	if err != nil {
		t.Fatal(err)
	}

	if _, _, _, err := validateSessionTicket(toa, ticket); err == nil {
		t.Fatal("expected the first renewal to fail")
	}

	renewed, _, updated, err := validateSessionTicket(toa, ticket)
	if err != nil {
		t.Fatalf("expected retry after a transient error to succeed, got %v", err)
	}
	if updated == nil || renewed.RefreshToken != "rt-1" {
		t.Fatalf("expected renewed session with rt-1, got %+v", renewed)
	}
}
