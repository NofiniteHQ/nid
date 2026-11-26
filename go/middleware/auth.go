package middleware

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/NofiniteHQ/nid/go"
)

// ErrorHandler customizes how authentication or authorization errors are written.
type ErrorHandler func(w http.ResponseWriter, r *http.Request, status int, code string)

// Option configures RequireAuth behavior.
type Option func(*config)

type config struct {
	onError ErrorHandler
}

// WithErrorHandler configures a custom error response callback for RequireAuth.
func WithErrorHandler(fn ErrorHandler) Option {
	return func(c *config) {
		if fn != nil {
			c.onError = fn
		}
	}
}

func defaultErrorHandler(w http.ResponseWriter, _ *http.Request, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer error="`+code+`"`)
	}
	w.WriteHeader(status)

	msg := "unauthorized"
	if status == http.StatusForbidden {
		msg = "forbidden"
	}
	if err := json.NewEncoder(w).Encode(map[string]string{
		"error":   code,
		"message": msg,
	}); err != nil {
		return
	}
}

// RequireAuth validates Bearer access tokens using VerifyAccessToken and stores
// the *nid.Session in the request context. Internal verification errors are
// never leaked in HTTP responses.
func RequireAuth(client *nid.Client, opts ...Option) func(http.Handler) http.Handler {
	cfg := config{onError: defaultErrorHandler}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			tokenString, code, ok := extractBearerToken(r.Header.Get("Authorization"))
			if !ok {
				cfg.onError(w, r, http.StatusUnauthorized, code)
				return
			}

			session, err := client.VerifyAccessToken(r.Context(), tokenString)
			if err != nil {
				cfg.onError(w, r, http.StatusUnauthorized, "invalid_token")
				return
			}

			ctx := nid.ContextWithSession(r.Context(), session)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// OptionalAuth verifies a Bearer access token when an Authorization header is
// present, allowing unauthenticated requests without the header to pass through.
func OptionalAuth(client *nid.Client, opts ...Option) func(http.Handler) http.Handler {
	cfg := config{onError: defaultErrorHandler}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if strings.TrimSpace(authHeader) == "" {
				next.ServeHTTP(w, r)
				return
			}

			tokenString, code, ok := extractBearerToken(authHeader)
			if !ok {
				cfg.onError(w, r, http.StatusUnauthorized, code)
				return
			}

			session, err := client.VerifyAccessToken(r.Context(), tokenString)
			if err != nil {
				cfg.onError(w, r, http.StatusUnauthorized, "invalid_token")
				return
			}

			ctx := nid.ContextWithSession(r.Context(), session)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireScopes ensures the authenticated session includes every specified OAuth scope.
func RequireScopes(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			session, err := nid.SessionFromContext(r.Context())
			if err != nil {
				defaultErrorHandler(w, r, http.StatusUnauthorized, "unauthenticated")
				return
			}

			for _, required := range scopes {
				if !hasString(session.Scopes, required) {
					defaultErrorHandler(w, r, http.StatusForbidden, "insufficient_scope")
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireTenant ensures the authenticated session belongs to the expected tenant ID
// extracted from the incoming request (returning 403 on mismatch or empty tenant).
func RequireTenant(extractor func(*http.Request) string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			session, err := nid.SessionFromContext(r.Context())
			if err != nil {
				defaultErrorHandler(w, r, http.StatusUnauthorized, "unauthenticated")
				return
			}

			expectedTenant := ""
			if extractor != nil {
				expectedTenant = extractor(r)
			}
			if expectedTenant == "" || session.TenantID == "" ||
				subtle.ConstantTimeCompare([]byte(session.TenantID), []byte(expectedTenant)) != 1 {
				defaultErrorHandler(w, r, http.StatusForbidden, "tenant_mismatch")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RequireAMR ensures the authenticated session used at least one of the specified
// authentication methods (for example, "mfa" or "hwk").
func RequireAMR(methods ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			session, err := nid.SessionFromContext(r.Context())
			if err != nil {
				defaultErrorHandler(w, r, http.StatusUnauthorized, "unauthenticated")
				return
			}

			if len(methods) == 0 {
				if len(session.AMR) == 0 {
					defaultErrorHandler(w, r, http.StatusForbidden, "insufficient_authentication_strength")
					return
				}
				next.ServeHTTP(w, r)
				return
			}

			matched := false
			for _, m := range methods {
				if hasString(session.AMR, m) {
					matched = true
					break
				}
			}
			if !matched {
				defaultErrorHandler(w, r, http.StatusForbidden, "insufficient_authentication_strength")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func extractBearerToken(authHeader string) (string, string, bool) {
	if strings.TrimSpace(authHeader) == "" {
		return "", "missing_authorization", false
	}
	parts := strings.SplitN(authHeader, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
		return "", "invalid_authorization_format", false
	}
	return strings.TrimSpace(parts[1]), "", true
}

func hasString(items []string, target string) bool {
	for _, item := range items {
		if item == target {
			return true
		}
	}
	return false
}
