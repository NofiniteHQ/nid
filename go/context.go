package nid

import (
	"context"
)

type contextKey string

const sessionContextKey contextKey = "nid_session"

// SessionFromContext extracts the Nid Session from the given context.
func SessionFromContext(ctx context.Context) (*Session, error) {
	session, ok := ctx.Value(sessionContextKey).(*Session)
	if !ok {
		return nil, ErrNoSession
	}
	return session, nil
}

// ContextWithSession injects the Nid Session into the given context.
// Exported so middleware packages can use it.
func ContextWithSession(ctx context.Context, session *Session) context.Context {
	return context.WithValue(ctx, sessionContextKey, session)
}
