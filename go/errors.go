package nid

import "errors"

// ErrNoSession is returned when a session cannot be found in the context.
var ErrNoSession = errors.New("nid: session not found in context")

// ErrInvalidToken is returned when the JWT signature or claims are invalid.
var ErrInvalidToken = errors.New("nid: invalid token")
