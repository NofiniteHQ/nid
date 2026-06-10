package middleware

import (
	"net/http"
	"strings"

	"github.com/NofiniteHQ/nid/go"
)

// RequireAuth is a standard http middleware that requires a valid Nid token
// in the Authorization header. It injects the *Session into the request context.
func RequireAuth(client *nid.Client) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				http.Error(w, "nid: missing authorization header", http.StatusUnauthorized)
				return
			}

			parts := strings.Split(authHeader, " ")
			if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
				http.Error(w, "nid: invalid authorization header format", http.StatusUnauthorized)
				return
			}

			tokenString := parts[1]

			session, err := client.VerifyToken(tokenString)
			if err != nil {
				http.Error(w, err.Error(), http.StatusUnauthorized)
				return
			}

			// Inject session into request context
			ctx := nid.ContextWithSession(r.Context(), session)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
