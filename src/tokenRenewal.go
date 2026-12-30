package src

import (
	"sync"
	"time"

	"github.com/sevensolutions/traefik-oidc-auth/src/oidc"
)

// How long a completed refresh is still reused for requests that present the
// previous refresh token. This covers requests the browser already dispatched
// with the old session cookie before receiving the refreshed Set-Cookie.
const tokenRenewalResultTTL = 30 * time.Second

type tokenRenewalCall struct {
	done      chan struct{}
	tokens    *oidc.OidcTokenResponse
	err       error
	finished  bool
	expiresAt time.Time
}

type tokenRenewalCache struct {
	mu    sync.Mutex
	calls map[string]*tokenRenewalCall
}

// Shared across middleware instances in the same process so concurrent requests
// never exchange the same refresh token twice.
var tokenRenewals = tokenRenewalCache{
	calls: make(map[string]*tokenRenewalCall),
}

// renewTokenOnce runs at most one token endpoint refresh per refresh token at a time
// and briefly reuses its result. Providers with refresh token rotation and replay
// detection revoke the session if a rotated refresh token is presented again.
func (toa *TraefikOidcAuth) renewTokenOnce(refreshToken string) (*oidc.OidcTokenResponse, error) {
	key := toa.DiscoveryDocument.TokenEndpoint + "\x00" + refreshToken

	tokenRenewals.mu.Lock()
	if call, ok := tokenRenewals.calls[key]; ok {
		if !call.finished {
			tokenRenewals.mu.Unlock()
			<-call.done
			return call.tokens, call.err
		}
		if time.Now().Before(call.expiresAt) {
			tokens, err := call.tokens, call.err
			tokenRenewals.mu.Unlock()
			return tokens, err
		}
		delete(tokenRenewals.calls, key)
	}

	call := &tokenRenewalCall{done: make(chan struct{})}
	tokenRenewals.calls[key] = call
	tokenRenewals.mu.Unlock()

	tokens, err := toa.renewToken(refreshToken)

	tokenRenewals.mu.Lock()
	call.tokens = tokens
	call.err = err
	call.finished = true
	if err != nil {
		// Only successful refreshes are cached; waiters still get this error.
		delete(tokenRenewals.calls, key)
	} else {
		now := time.Now()
		call.expiresAt = now.Add(tokenRenewalResultTTL)
		for k, c := range tokenRenewals.calls {
			if c.finished && now.After(c.expiresAt) {
				delete(tokenRenewals.calls, k)
			}
		}
	}
	close(call.done)
	tokenRenewals.mu.Unlock()

	return tokens, err
}
