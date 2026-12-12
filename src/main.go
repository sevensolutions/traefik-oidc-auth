package src

import (
	"bytes"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"text/template"
	"time"

	"github.com/sevensolutions/traefik-oidc-auth/src/config"
	"github.com/sevensolutions/traefik-oidc-auth/src/errorPages"
	"github.com/sevensolutions/traefik-oidc-auth/src/rules"

	"github.com/sevensolutions/traefik-oidc-auth/src/logging"
	"github.com/sevensolutions/traefik-oidc-auth/src/oidc"
	"github.com/sevensolutions/traefik-oidc-auth/src/session"
	"github.com/sevensolutions/traefik-oidc-auth/src/utils"
)

type TraefikOidcAuth struct {
	logger                      *logging.Logger
	next                        http.Handler
	httpClient                  *http.Client
	ProviderURL                 *url.URL
	ClientJwtPrivateKey         *rsa.PrivateKey
	CallbackURL                 *url.URL
	Config                      *config.Config
	SessionStorage              session.SessionStorage
	DiscoveryDocument           *oidc.OidcDiscovery
	Jwks                        *oidc.JwksHandler
	Lock                        sync.RWMutex
	BypassAuthenticationRule    *rules.RequestCondition
	RedirectUriWildcardsEnabled bool
}

// Make sure we fetch oidc discovery document during first request - avoid race condition
// Perform lock when changing document - we are in concurrent environment
func (toa *TraefikOidcAuth) EnsureOidcDiscovery() error {
	var config = toa.Config
	var parsedURL = toa.ProviderURL
	if toa.DiscoveryDocument == nil {
		toa.Lock.Lock()
		defer toa.Lock.Unlock()
		// check again after lock
		if toa.DiscoveryDocument == nil {
			var jwks = &oidc.JwksHandler{}
			toa.Jwks = jwks
			toa.logger.Log(logging.LevelInfo, "Getting OIDC discovery document...")

			oidcDiscoveryDocument, err := GetOidcDiscovery(toa.logger, toa.httpClient, parsedURL)
			if err != nil {
				toa.logger.Log(logging.LevelError, "Error while retrieving discovery document: %s", err.Error())
				return err
			}

			// Apply defaults
			if config.Provider.ValidIssuer == "" {
				config.Provider.ValidIssuer = oidcDiscoveryDocument.Issuer
			}
			if config.Provider.ValidAudience == "" {
				config.Provider.ValidAudience = config.Provider.ClientId
			}

			toa.logger.Log(logging.LevelInfo, "OIDC Discovery successful. AuthEndPoint: %s", oidcDiscoveryDocument.AuthorizationEndpoint)

			toa.DiscoveryDocument = oidcDiscoveryDocument
			toa.Jwks.Url = oidcDiscoveryDocument.JWKSURI
		}
		return nil
	}

	return nil
}

// GetAbsoluteCallbackURL always returns a copy, so callers may modify it without
// changing the configured callback URL (#312).
func (toa *TraefikOidcAuth) GetAbsoluteCallbackURL(req *http.Request) *url.URL {
	abs := *toa.CallbackURL
	if !utils.UrlIsAbsolute(&abs) {
		utils.FillHostSchemeFromRequest(req, &abs)
	}
	return &abs
}

func (toa *TraefikOidcAuth) isCallbackRequest(req *http.Request) bool {
	u := req.URL
	utils.FillHostSchemeFromRequest(req, u)

	if u.Path != toa.CallbackURL.Path {
		return false
	}

	if utils.UrlIsAbsolute(toa.CallbackURL) {
		if u.Scheme != toa.CallbackURL.Scheme || u.Host != toa.CallbackURL.Host {
			return false
		}
	}

	return true
}

func (toa *TraefikOidcAuth) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	isPublic := false
	if toa.BypassAuthenticationRule != nil {
		if toa.BypassAuthenticationRule.Match(toa.logger, req) {
			toa.logger.Log(logging.LevelDebug, "BypassAuthenticationRule matched. Forwarding request without authentication.")
			isPublic = true
		} else {
			toa.logger.Log(logging.LevelDebug, "BypassAuthenticationRule not matched. Requiring authentication.")
		}
	}

	err := toa.EnsureOidcDiscovery()

	if err != nil {
		toa.logger.Log(logging.LevelError, "Error getting oidc discovery: %s", err.Error())
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}

	if toa.isCallbackRequest(req) {
		toa.handleCallback(rw, req)
		return
	}

	if toa.isLoginRequest(req) {
		toa.handleLogin(rw, req, false, "")
		return
	}

	session, updateSession, claims, err := toa.getSessionForRequest(req)

	if err == nil && session != nil {
		// Handle logout
		if toa.isLogoutRequest(req) {
			toa.handleLogout(rw, req, session)
			return
		}

		// If this request is using external authentication by using a header or custom cookie,
		// we need to validate the authorization on every request.
		// Ensure the session is authorized
		if session.Id == "AuthorizationHeader" || session.Id == "AuthorizationCookie" || toa.Config.Authorization.CheckOnEveryRequest {
			session.IsAuthorized = isAuthorized(toa.logger, toa.Config.Authorization, claims)
		}

		if !session.IsAuthorized && toa.Config.UnauthorizedBehavior != "Forward" {
			toa.handleUnauthorized(rw, req, session, "")
			return
		}

		// Attach upstream headers
		err = toa.attachHeaders(req, session, claims, isPublic, session.IsAuthorized)
		if err != nil {
			toa.logger.Log(logging.LevelError, "Error while attaching headers: %s", err.Error())
			http.Error(rw, err.Error(), http.StatusInternalServerError)
			return
		}

		if updateSession {
			toa.storeSessionAndAttachCookie(session, rw)
		}

		// Forward the request
		toa.sanitizeForUpstream(req)
		toa.next.ServeHTTP(rw, req)
		return
	} else if isPublic {
		toa.sanitizeForUpstream(req)
		toa.next.ServeHTTP(rw, req)
		return
	} else {
		if err == errNoSessionCookie || err == errNoSession {
			toa.logger.Log(logging.LevelDebug, "No session is present for the request.")
		} else {
			toa.logger.Log(logging.LevelInfo, "Verifying token: %s", err.Error())
		}

		// Clear the session cookie
		clearChunkedCookie(toa.Config, rw, req, getSessionCookieName(toa.Config))

		// Without a session there is nothing to log out from. Don't require a login just to log out again.
		if toa.isLogoutRequest(req) {
			toa.handleLogoutWithoutSession(rw, req)
			return
		}
	}

	toa.handleUnauthenticated(rw, req)
}

func (toa *TraefikOidcAuth) isLoginRequest(req *http.Request) bool {
	return toa.Config.LoginUri != "" && strings.HasPrefix(req.RequestURI, toa.Config.LoginUri)
}

func (toa *TraefikOidcAuth) isLogoutRequest(req *http.Request) bool {
	return toa.Config.LogoutUri != "" && strings.HasPrefix(req.RequestURI, toa.Config.LogoutUri)
}

func (toa *TraefikOidcAuth) sanitizeForUpstream(req *http.Request) {
	// Remove all internal cookies from the request before forwarding
	keepCookies := make([]*http.Cookie, 0)

	for _, c := range req.Cookies() {
		if !strings.HasPrefix(c.Name, toa.Config.CookieNamePrefix) {
			keepCookies = append(keepCookies, c)
		}
	}

	req.Header.Del("Cookie")

	for _, c := range keepCookies {
		req.AddCookie(c)
	}
}

func withSuffixPrefix(suffixPrefix string, values any, format string) any {
	var result []string
	var valueOf = reflect.ValueOf(values)
	if valueOf.Kind() == reflect.Array || valueOf.Kind() == reflect.Slice {
		for i := 0; i < valueOf.Len(); i++ {
			result = append(result, fmt.Sprintf(format, fmt.Sprint(valueOf.Index(i)), suffixPrefix))
		}
		return result
	}
	return fmt.Sprintf(format, fmt.Sprint(valueOf), suffixPrefix)
}

func newTemplate() *template.Template {
	return template.New("").Funcs(template.FuncMap{
		"withPrefix": func(prefix string, values any) any {
			return withSuffixPrefix(prefix, values, "%[2]s%[1]s")
		},
		"withSuffix": func(suffix string, values any) any {
			return withSuffixPrefix(suffix, values, "%[1]s%[2]s")
		},
		"mapToJsonArray": func(values any) string {
			var valueOf = reflect.ValueOf(values)
			var builder strings.Builder
			builder.WriteRune('[')
			if valueOf.Kind() == reflect.Array || valueOf.Kind() == reflect.Slice {
				for i := 0; i < valueOf.Len(); i++ {
					if i > 0 {
						builder.WriteRune(',')
					}
					builder.WriteRune('"')
					template.JSEscape(&builder, []byte(fmt.Sprint(valueOf.Index(i))))
					builder.WriteRune('"')
				}
			} else {
				builder.WriteRune('"')
				template.JSEscape(&builder, []byte(fmt.Sprint(valueOf)))
				builder.WriteRune('"')
			}
			builder.WriteRune(']')
			return builder.String()
		},
	})
}

func (toa *TraefikOidcAuth) attachHeaders(req *http.Request, session *session.SessionState, claims map[string]interface{}, isPublicRoute bool, isAuthorized bool) error {
	if toa.Config.Headers != nil {
		evalContext := make(map[string]interface{})

		evalContext["claims"] = claims
		evalContext["accessToken"] = session.AccessToken
		evalContext["idToken"] = session.IdToken
		evalContext["refreshToken"] = session.RefreshToken

		for _, header := range toa.Config.Headers {
			if isPublicRoute && header.IncludeWhen != "Always" && header.IncludeWhen != "Public" {
				continue
			}

			if !isAuthorized && header.IncludeWhen != "Always" && header.IncludeWhen != "Forward" {
				continue
			}

			if (header.Value != "" || header.Values != "") && header.Template == nil {
				return fmt.Errorf("header %s has no parsed template", header.Name)
			}

			if header.Value != "" {
				var renderedValue bytes.Buffer
				err := header.Template.Execute(&renderedValue, evalContext)

				if err == nil {
					req.Header.Set(header.Name, renderedValue.String())
				} else {
					req.Header.Set(header.Name, err.Error())
				}
			} else if header.Values != "" {
				var renderedValue bytes.Buffer
				err := header.Template.Execute(&renderedValue, evalContext)

				if err != nil {
					toa.logger.Log(logging.LevelError, "Failed to render the values of header %s: %s", header.Name, err.Error())
					req.Header.Del(header.Name)
					continue
				}

				var values []string
				err = json.Unmarshal(renderedValue.Bytes(), &values)
				if err != nil {
					toa.logger.Log(logging.LevelError, "The values of header %s didn't render to a json array: %s", header.Name, err.Error())
					req.Header.Del(header.Name)
					continue
				}

				if len(values) > 0 {
					for i, value := range values {
						if i == 0 {
							req.Header.Set(header.Name, value)
						} else {
							req.Header.Add(header.Name, value)
						}
					}
				} else {
					req.Header.Del(header.Name)
				}
			} else {
				req.Header.Set(header.Name, "")
			}
		}
	}

	return nil
}

func (toa *TraefikOidcAuth) handleCallback(rw http.ResponseWriter, req *http.Request) {
	base64State := req.URL.Query().Get("state")
	if base64State == "" {
		toa.logger.Log(logging.LevelWarn, "State on callback request is missing.")
		http.Error(rw, "Bad Request", http.StatusBadRequest)
		return
	}

	state, err := oidc.DecodeState(base64State, toa.Config.Secret)
	if err != nil {
		toa.logger.Log(logging.LevelWarn, "State on callback request is invalid.")
		http.Error(rw, "Bad Request", http.StatusBadRequest)
		return
	}

	redirectUrl := state.RedirectUrl

	// The state is encrypted, so it was issued by this middleware, but the url in it may still come from the
	// request that started the flow (eg. its X-Forwarded-Host). Only follow it to this host or an allowed uri.
	if redirectUrl != "" && !toa.isAllowedStateRedirect(req, state.Action, redirectUrl) {
		toa.logger.Log(logging.LevelWarn, "Ignoring the redirect url in the state because it is neither on this host, nor on the SessionCookie.Domain, nor in the valid post login/logout redirect uris: %s", redirectUrl)
		redirectUrl = ""
	}

	if state.Action == "Login" {
		query := req.URL.Query()

		// The identity provider redirects back with an error instead of a code when it can't or won't
		// complete the login, see https://www.rfc-editor.org/rfc/rfc6749#section-4.1.2.1
		if idpError := query.Get("error"); idpError != "" {
			errorDescription := query.Get("error_description")
			toa.logger.Log(logging.LevelWarn, "The identity provider returned an error: %s (%s)", idpError, errorDescription)

			// Keycloak returns this when the login flow of this browser tab has expired, but the browser
			// already has an SSO session (e.g. another tab logged in meanwhile). A fresh authorization
			// request completes without a prompt, which is also what keycloak-js does.
			if idpError == "temporarily_unavailable" && errorDescription == "authentication_expired" && !state.Retried {
				toa.redirectToProviderWithRetry(rw, req, redirectUrl, state.IsChallenge, true)
				return
			}

			if idpError == "access_denied" {
				toa.writeUnauthorizedError(rw, req)
			} else {
				toa.writeUnauthenticatedError(rw, req)
			}
			return
		}

		authCode := query.Get("code")
		if authCode == "" {
			toa.logger.Log(logging.LevelWarn, "The identity provider didn't return a code.")
			http.Error(rw, "Code is missing", http.StatusInternalServerError)
			return
		}

		// This has to stay below the handling of identity provider errors, which doesn't create a session.
		// Otherwise a login form left open for longer than the cookie lives wouldn't be able to recover
		// from an authentication_expired error anymore.
		if !isBrowserBindingValid(toa.Config, req, state) {
			// The code is never exchanged here, as it may belong to someone else (login CSRF). Usually it's
			// just a login which outlived the cookie or lost a race against a parallel one, so start a new
			// login bound to this browser. At worst, a victim of a forged callback logs in as themselves.
			if !state.Retried {
				toa.logger.Log(logging.LevelWarn, "The login wasn't started by this browser. Restarting the login.")
				toa.redirectToProviderWithRetry(rw, req, redirectUrl, state.IsChallenge, true)
				return
			}

			toa.logger.Log(logging.LevelWarn, "The callback was rejected because the login wasn't started by this browser.")
			http.Error(rw, "Bad Request", http.StatusBadRequest)
			return
		}

		token, err := exchangeAuthCode(toa, req, authCode, state.CodeVerifier)
		if err != nil {
			toa.logger.Log(logging.LevelError, "Exchange Auth Code: %s", err.Error())
			http.Error(rw, "Failed to exchange auth code", http.StatusInternalServerError)
			return
		}

		usedToken := ""

		switch toa.Config.Provider.TokenValidation {
		case "AccessToken", "Introspection":
			usedToken = token.AccessToken
		case "IdToken":
			usedToken = token.IdToken
		default:
			toa.logger.Log(logging.LevelError, "Invalid value '%s' for TokenValidation", toa.Config.Provider.TokenValidation)
			http.Error(rw, "Invalid TokenValidation configuration", http.StatusInternalServerError)
			return
		}

		if usedToken == "" {
			toa.logger.Log(logging.LevelError, "The identity provider didn't return an %s, which is required by TokenValidation '%s'. If you've customized the Scopes, make sure 'openid' is one of them.", validatedTokenName(toa.Config.Provider.TokenValidation), toa.Config.Provider.TokenValidation)
			http.Error(rw, "Returned token is not valid", http.StatusInternalServerError)
			return
		}

		redactedToken := usedToken
		if len(redactedToken) > 16 {
			redactedToken = redactedToken[0:16] + " *** REDACTED ***"
		}

		var claims map[string]interface{}

		if toa.Config.Provider.TokenValidation == "Introspection" {
			_, claims, err = toa.introspectToken(usedToken)
		} else {
			_, claims, err = toa.validateTokenLocally(usedToken)
		}

		if err != nil {
			toa.logger.Log(logging.LevelError, "Returned token is not valid: %s", err.Error())
			http.Error(rw, "Returned token is not valid", http.StatusInternalServerError)
			return
		}

		if toa.Config.Provider.UseClaimsFromUserInfoBool {
			subClaim, ok := claims["sub"].(string)
			if !ok {
				toa.logger.Log(logging.LevelError, "failed to fetch UserInfo: 'sub' claim is not a string or missing")
				http.Error(rw, "Failed to fetch UserInfo", http.StatusInternalServerError)
				return
			}

			userInfoClaims, err := toa.getUserInfo(token.AccessToken, subClaim)
			if err != nil {
				toa.logger.Log(logging.LevelError, "failed to fetch UserInfo: %s", err.Error())
				http.Error(rw, "Failed to fetch UserInfo", http.StatusInternalServerError)
				return
			}

			claims = mergeClaims(claims, userInfoClaims)
		}

		toa.logger.Log(logging.LevelInfo, "Exchange Auth Code completed. Token: %+v", redactedToken)

		isAuthorized := isAuthorized(toa.logger, toa.Config.Authorization, claims)

		session := &session.SessionState{
			Id:                 session.GenerateSessionId(),
			RefreshedAt:        time.Now(),
			AccessToken:        token.AccessToken,
			IdToken:            token.IdToken,
			RefreshToken:       token.RefreshToken,
			IsAuthorized:       isAuthorized,
			TokenExpiresIn:     token.ExpiresIn,
			ChallengeAttempted: state.IsChallenge,
		}

		toa.storeSessionAndAttachCookie(session, rw)

		if toa.Config.Provider.UsePkceBool {
			clearLegacyCodeVerifierCookies(toa.Config, rw, req, toa.CallbackURL)
		}

		if redirectUrl != "" {
			redirectUrl = utils.EnsureAbsoluteUrl(req, redirectUrl)
		} else {
			redirectUrl = utils.EnsureAbsoluteUrl(req, toa.Config.PostLoginRedirectUri)
		}

		if !isAuthorized {
			// req here is the callback URL, which is not a usable post-login target. Pass the original
			// destination (already resolved above from the OIDC state) so a Challenge re-login returns
			// the user to the right page instead of looping back through the callback.
			toa.handleUnauthorized(rw, req, session, redirectUrl)
			return
		}

	} else if state.Action == "Logout" {
		toa.logger.Log(logging.LevelDebug, "Post logout. Clearing cookie.")

		// Clear the cookie
		clearChunkedCookie(toa.Config, rw, req, getSessionCookieName(toa.Config))

		if redirectUrl == "" {
			redirectUrl = utils.EnsureAbsoluteUrl(req, toa.Config.PostLogoutRedirectUri)
		}
	} else if state.Action == "RedirectThenLogin" {
		toa.redirectToProvider(rw, req, redirectUrl, state.IsChallenge)
		return
	}

	toa.logger.Log(logging.LevelInfo, "Redirecting to %s", redirectUrl)

	http.Redirect(rw, req, redirectUrl, http.StatusFound)
}

// isAllowedStateRedirect reports whether the callback may redirect to redirectUrl from the OIDC state: a url on
// the host of the callback request or a host the session cookie is valid for, the configured post login/logout
// redirect uri, or one of the valid ones.
func (toa *TraefikOidcAuth) isAllowedStateRedirect(req *http.Request, action string, redirectUrl string) bool {
	fullHost := utils.GetFullHost(req)
	if utils.IsSameOriginOrRelative(redirectUrl, fullHost) {
		return true
	}

	// With an absolute CallbackUri on a dedicated host (eg. auth.example.com), the apps it protects are on other
	// hosts, which share the session through SessionCookie.Domain. The session is only usable on those hosts anyway.
	if toa.Config.SessionCookie != nil && utils.IsOnCookieDomain(redirectUrl, fullHost, toa.Config.SessionCookie.Domain) {
		return true
	}

	configuredUri, validUris := toa.Config.PostLoginRedirectUri, toa.Config.ValidPostLoginRedirectUris
	if action == "Logout" {
		configuredUri, validUris = toa.Config.PostLogoutRedirectUri, toa.Config.ValidPostLogoutRedirectUris
	}

	if configuredUri != "" && redirectUrl == configuredUri {
		return true
	}

	_, err := utils.ValidateRedirectUri(redirectUrl, validUris, toa.RedirectUriWildcardsEnabled)
	return err == nil
}

func (toa *TraefikOidcAuth) handleLogout(rw http.ResponseWriter, req *http.Request, session *session.SessionState) {
	toa.logger.Log(logging.LevelInfo, "Logging out...")

	// Best-effort server-side revocation (a no-op for storage backends with no server-side
	// state, e.g. Cookie). Logged but not fatal - don't block the user's logout on a transient
	// storage error; the browser cookie itself is still cleared later, in handleCallback.
	if err := toa.SessionStorage.ClearSession(toa.logger, toa.Config, session.Id); err != nil {
		toa.logger.Log(logging.LevelWarn, "Failed to clear session from storage: %s", err.Error())
	}

	// https://openid.net/specs/openid-connect-rpinitiated-1_0.html

	endSessionURL, err := url.Parse(toa.DiscoveryDocument.EndSessionEndpoint)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Error while parsing the AuthorizationEndpoint: %s", err.Error())
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}

	callbackUri := toa.GetAbsoluteCallbackURL(req).String()

	redirectUri, err := toa.getPostLogoutRedirectUri(req)
	if err != nil {
		toa.logger.Log(logging.LevelError, "%s", err.Error())
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}

	state := &oidc.OidcState{
		Action:      "Logout",
		RedirectUrl: redirectUri,
	}

	base64State, err := oidc.EncodeState(state, toa.Config.Secret)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Failed to serialize state: %s", err.Error())
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}

	endSessionURL.RawQuery = url.Values{
		"client_id":                {toa.Config.Provider.ClientId},
		"post_logout_redirect_uri": {callbackUri},
		"state":                    {base64State},
		"id_token_hint":            {session.IdToken},
	}.Encode()

	http.Redirect(rw, req, endSessionURL.String(), http.StatusFound)
}

// handleLogoutWithoutSession handles a request to the LogoutUri without a valid session, e.g. because it
// expired or another tab already logged out. There is no id_token_hint to end the session at the provider
// with, so we just go to the post logout redirect uri. The caller has already cleared the session cookie.
func (toa *TraefikOidcAuth) handleLogoutWithoutSession(rw http.ResponseWriter, req *http.Request) {
	toa.logger.Log(logging.LevelInfo, "Logout requested without a valid session. Skipping the logout at the provider.")

	redirectUri, err := toa.getPostLogoutRedirectUri(req)
	if err != nil {
		toa.logger.Log(logging.LevelError, "%s", err.Error())
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}

	http.Redirect(rw, req, redirectUri, http.StatusFound)
}

// getPostLogoutRedirectUri returns where to go after logging out: the validated redirect_uri or
// post_logout_redirect_uri from the query, or the configured PostLogoutRedirectUri.
func (toa *TraefikOidcAuth) getPostLogoutRedirectUri(req *http.Request) (string, error) {
	redirectUriFromQuery := req.URL.Query().Get("redirect_uri")
	if redirectUriFromQuery == "" {
		redirectUriFromQuery = req.URL.Query().Get("post_logout_redirect_uri")
	}

	if redirectUriFromQuery != "" {
		validatedUri, err := utils.ValidateRedirectUri(redirectUriFromQuery, toa.Config.ValidPostLogoutRedirectUris, toa.RedirectUriWildcardsEnabled)
		if err != nil {
			return "", err
		}

		if validatedUri != "" {
			return utils.EnsureAbsoluteUrl(req, validatedUri), nil
		}
	}

	return utils.EnsureAbsoluteUrl(req, toa.Config.PostLogoutRedirectUri), nil
}

func (toa *TraefikOidcAuth) handleUnauthenticated(rw http.ResponseWriter, req *http.Request) {
	switch toa.Config.UnauthenticatedBehavior {
	case "Challenge":
		// Handle login
		toa.handleLogin(rw, req, false, "")
	case "Unauthorized":
		// Respond with 401 Unauthorized
		toa.writeUnauthenticatedError(rw, req)
	case "Forward":
		// Forward request
		toa.sanitizeForUpstream(req)
		toa.next.ServeHTTP(rw, req)
	case "Auto":
		if utils.IsHtmlRequest(req) {
			// Handle login for HTML requests
			toa.handleLogin(rw, req, false, "")
		} else {
			// Respond with 401 Unauthorized for non-HTML requests
			toa.writeUnauthenticatedError(rw, req)
		}
	default:
		// Respond with 401 Unauthorized as a fallback
		toa.writeUnauthenticatedError(rw, req)
	}
}

func (toa *TraefikOidcAuth) writeUnauthenticatedError(rw http.ResponseWriter, req *http.Request) {
	data := make(map[string]interface{})

	data["statusType"] = "https://tools.ietf.org/html/rfc9110#section-15.5.2"
	data["statusCode"] = http.StatusUnauthorized
	data["statusName"] = "Unauthorized"
	data["description"] = "You're not authorized to access this resource. Please log in to continue."

	if toa.Config.LoginUri != "" {
		data["primaryButtonText"] = "Login"
		data["primaryButtonUrl"] = utils.EnsureAbsoluteUrl(req, toa.Config.LoginUri)
	}

	errorPages.WriteError(toa.logger, toa.Config.ErrorPages.Unauthenticated, rw, req, data)
}

// handleUnauthorized handles a valid session that fails the Authorization rules. redirectUrlOverride
// is passed through to the Challenge redirect: empty when called on a real user request (the target is
// derived from req), or the known original destination when called from handleCallback (where req is
// the callback URL).
func (toa *TraefikOidcAuth) handleUnauthorized(rw http.ResponseWriter, req *http.Request, session *session.SessionState, redirectUrlOverride string) {
	switch toa.Config.UnauthorizedBehavior {
	case "Challenge":
		if !session.ChallengeAttempted && utils.IsHtmlRequest(req) {
			// Handle login for HTML requests
			toa.handleLogin(rw, req, true, redirectUrlOverride)
		} else {
			// Already redirected through the IDP for this session and it didn't help (across any
			// middleware instance sharing this session, not just the immediate callback), or a
			// non-HTML request that wouldn't follow the redirect anyway - stop here
			toa.writeUnauthorizedError(rw, req)
		}
	case "Unauthorized":
		// Respond with 403 Forbidden
		toa.writeUnauthorizedError(rw, req)
	case "Forward":
		// Unreachable from the main request path (ServeHTTP already forwards there without
		// calling handleUnauthorized when UnauthorizedBehavior is "Forward"), but still hit
		// right after a fresh login since that call has no such guard.
		toa.sanitizeForUpstream(req)
		toa.next.ServeHTTP(rw, req)
	default:
		// Respond with 403 Forbidden as a fallback. This also covers "Unauthorized", the default
		// value: redirecting to the IDP here (like UnauthenticatedBehavior's Auto does) isn't safe
		// by default, since silently re-authenticating via an existing IDP SSO session usually can't
		// change the outcome of a failed claim check, which would turn this into an infinite redirect
		// loop. Set UnauthorizedBehavior explicitly to Challenge to opt into that redirect instead.
		toa.writeUnauthorizedError(rw, req)
	}
}

func (toa *TraefikOidcAuth) writeUnauthorizedError(rw http.ResponseWriter, req *http.Request) {
	data := make(map[string]interface{})

	data["statusType"] = "https://tools.ietf.org/html/rfc9110#section-15.5.4"
	data["statusCode"] = http.StatusForbidden
	data["statusName"] = "Forbidden"
	data["description"] = "It seems like your account is not allowed to access this resource.\nTry to log in using a different account or log out by using one of the options below."

	if toa.Config.LoginUri != "" {
		data["primaryButtonText"] = "Login with a different account"
		data["primaryButtonUrl"] = utils.EnsureAbsoluteUrl(req, toa.Config.LoginUri) + "?prompt=login"
	}

	data["secondaryButtonText"] = "Logout"
	data["secondaryButtonUrl"] = utils.EnsureAbsoluteUrl(req, toa.Config.LogoutUri)

	errorPages.WriteError(toa.logger, toa.Config.ErrorPages.Unauthorized, rw, req, data)
}

// handleLogin starts the OIDC login flow. If redirectUrlOverride is non-empty, the user will be sent
// there after login instead of a target derived from the request. This is used when re-challenging
// from within handleCallback, where req is the callback URL (not a usable post-login target) but the
// original destination is already known from the OIDC state.
func (toa *TraefikOidcAuth) handleLogin(rw http.ResponseWriter, req *http.Request, isChallenge bool, redirectUrlOverride string) {
	toa.logger.Log(logging.LevelInfo, "Logging in...")
	var redirectUrl string

	if redirectUrlOverride != "" {
		redirectUrl = redirectUrlOverride
	} else {
		// If the user specified one on the /login request, use this one
		redirectUriFromQuery, err := utils.ValidateRedirectUri(req.URL.Query().Get("redirect_uri"), toa.Config.ValidPostLoginRedirectUris, toa.RedirectUriWildcardsEnabled)
		if err != nil {
			toa.logger.Log(logging.LevelError, "%s", err.Error())
			http.Error(rw, err.Error(), http.StatusBadRequest)
			return
		}

		if toa.isLoginRequest(req) && redirectUriFromQuery != "" {
			redirectUrl = redirectUriFromQuery
		} else if toa.Config.PostLoginRedirectUri != "" {
			redirectUrl = utils.EnsureAbsoluteUrl(req, toa.Config.PostLoginRedirectUri)
		} else {
			host := utils.GetFullHost(req)
			redirectUrl = fmt.Sprintf("%s%s", host, req.RequestURI)

			// Special case: If someone just calls /login but doesn't provide a redirect_uri, we go to / instead of /login again.
			if toa.isLoginRequest(req) {
				redirectUrl = host
			}
		}
	}

	if toa.needsDoubleRedirect(req) {
		toa.doubleRedirectToProvider(rw, req, redirectUrl, isChallenge)
	} else {
		toa.redirectToProvider(rw, req, redirectUrl, isChallenge)
	}
}

// needsDoubleRedirect reports whether the login has to go through the callback URL first, because that's
// where the browser binding cookie needs to be set. Otherwise the callback wouldn't receive the cookie.
func (toa *TraefikOidcAuth) needsDoubleRedirect(req *http.Request) bool {
	host := utils.GetFullHost(req)
	callbackUrl := toa.GetAbsoluteCallbackURL(req).String()

	return !strings.HasPrefix(callbackUrl, host+"/")
}

// Protocol-critical parameters that AuthorizationParams must not be allowed to override.
var reservedAuthorizationParams = map[string]bool{
	"response_type":         true,
	"client_id":             true,
	"redirect_uri":          true,
	"state":                 true,
	"scope":                 true,
	"resource":              true,
	"code_challenge":        true,
	"code_challenge_method": true,
}

func (toa *TraefikOidcAuth) redirectToProvider(rw http.ResponseWriter, req *http.Request, redirectUrl string, isChallenge bool) {
	toa.redirectToProviderWithRetry(rw, req, redirectUrl, isChallenge, false)
}

// redirectToProviderWithRetry is redirectToProvider, but also records in the state whether this login
// was restarted from the callback (see OidcState.Retried).
func (toa *TraefikOidcAuth) redirectToProviderWithRetry(rw http.ResponseWriter, req *http.Request, redirectUrl string, isChallenge bool, retried bool) {
	toa.logger.Log(logging.LevelInfo, "Redirecting to OIDC provider...")

	callbackUrl := toa.GetAbsoluteCallbackURL(req).String()

	state := oidc.OidcState{
		Action:      "Login",
		RedirectUrl: redirectUrl,
		IsChallenge: isChallenge,
		Retried:     retried,
	}

	toa.logger.Log(logging.LevelDebug, "AuthorizationEndPoint: %s", toa.DiscoveryDocument.AuthorizationEndpoint)

	authorizationEndpointUrl, err := url.Parse(toa.DiscoveryDocument.AuthorizationEndpoint)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Error while parsing the AuthorizationEndpoint: %s", err.Error())
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}

	urlValues := url.Values{
		"response_type": {"code"},
		"scope":         {strings.Join(toa.Config.Scopes, " ")},
		"client_id":     {toa.Config.Provider.ClientId},
		"redirect_uri":  {callbackUrl},
		"resource":      toa.Config.RequestedResources,
	}

	for key, value := range toa.Config.AuthorizationParams {
		if reservedAuthorizationParams[key] {
			toa.logger.Log(logging.LevelWarn, "AuthorizationParams contains reserved key '%s' which will be ignored", key)
			continue
		}

		if override := req.URL.Query().Get(key); override != "" {
			value = override
		}
		urlValues.Set(key, value)
	}

	if prompt := req.URL.Query().Get("prompt"); prompt != "" {
		urlValues.Set("prompt", prompt)
	}

	if toa.Config.Provider.UsePkceBool {
		codeVerifier, err := randomBytesInHex(32)
		if err != nil {
			http.Error(rw, err.Error(), http.StatusInternalServerError)
			return
		}

		sha2 := sha256.New()
		if _, writeErr := io.WriteString(sha2, codeVerifier); writeErr != nil {
			http.Error(rw, writeErr.Error(), http.StatusInternalServerError)
			return
		}
		codeChallenge := base64.RawURLEncoding.EncodeToString(sha2.Sum(nil))

		urlValues.Set("code_challenge_method", "S256")
		urlValues.Set("code_challenge", codeChallenge)

		// Plaintext verifier in state; EncodeState encrypts the whole blob (#284).
		state.CodeVerifier = codeVerifier

		clearLegacyCodeVerifierCookies(toa.Config, rw, req, toa.CallbackURL)
	}

	state.BrowserBinding, err = ensureBrowserBinding(toa.Config, rw, req)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Failed to create the browser binding: %s", err.Error())
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}

	stateBase64, err := oidc.EncodeState(&state, toa.Config.Secret)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Failed to serialize state: %s", err.Error())
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	urlValues.Set("state", stateBase64)

	authorizationEndpointUrl.RawQuery = urlValues.Encode()

	http.Redirect(rw, req, authorizationEndpointUrl.String(), http.StatusFound)
}

func (toa *TraefikOidcAuth) doubleRedirectToProvider(rw http.ResponseWriter, req *http.Request, redirectUrl string, isChallenge bool) {
	toa.logger.Log(logging.LevelInfo, "Redirecting to OIDC provider via callback URL...")

	callbackUrl := toa.GetAbsoluteCallbackURL(req)

	state := oidc.OidcState{
		Action:      "RedirectThenLogin",
		RedirectUrl: redirectUrl,
		IsChallenge: isChallenge,
	}

	stateBase64, err := oidc.EncodeState(&state, toa.Config.Secret)
	if err != nil {
		toa.logger.Log(logging.LevelError, "Failed to serialize state: %s", err.Error())
		http.Error(rw, err.Error(), http.StatusInternalServerError)
		return
	}

	urlValues := url.Values{
		"state": {stateBase64},
	}

	for key := range toa.Config.AuthorizationParams {
		if reservedAuthorizationParams[key] {
			continue
		}
		if override := req.URL.Query().Get(key); override != "" {
			urlValues.Add(key, override)
		}
	}

	if prompt := req.URL.Query().Get("prompt"); prompt != "" {
		urlValues.Add("prompt", prompt)
	}

	callbackUrl.RawQuery = urlValues.Encode()

	http.Redirect(rw, req, callbackUrl.String(), http.StatusFound)
}
