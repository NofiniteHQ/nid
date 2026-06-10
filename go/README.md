# Nofinite Auth Go SDK

The official Go SDK for integrating with Nofinite Identity Provider. It provides zero-configuration OAuth 2.0 flows, robust JWT validation, and native JWKS caching.

## Installation

```bash
go get github.com/nofinite/nid-go
```

## Usage

### 1. Initialize the Client

```go
import "github.com/nofinite/nid-go"

client, err := nid.NewClient(nid.Config{
    ClientID:     "YOUR_CLIENT_ID",
    ClientSecret: "YOUR_CLIENT_SECRET",
    RedirectURI:  "http://localhost:8080/callback",
})
```

### 2. Generate Login URL

```go
url := client.AuthCodeURL("random_secure_state", nid.AuthCodeOptions{
    Scopes: []string{"openid", "profile", "email"},
})
// Redirect user to `url`
```

### 3. Exchange Code & Get User Profile

```go
// In your callback handler:
tokenSet, err := client.ExchangeCode(r.Context(), r.URL.Query().Get("code"))

userInfo, err := client.GetUserInfo(r.Context(), tokenSet.AccessToken)
fmt.Printf("Welcome, %s!", userInfo.Name)
```

### 4. Protect API Routes (Middleware)

```go
import "github.com/nofinite/nid-go/middleware"

mux.Handle("/api/protected", middleware.RequireAuth(client)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    session, _ := nid.SessionFromContext(r.Context())
    fmt.Fprintf(w, "Authenticated User: %s", session.Subject)
})))
```
