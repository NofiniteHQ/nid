package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/NofiniteHQ/nid/go"
)

func main() {
	// 1. Initialize the configuration.
	// You can pass a custom HTTPClient for proxies or specific timeouts.
	cfg := nid.Config{
		ClientID:     os.Getenv("NID_CLIENT_ID"),
		ClientSecret: os.Getenv("NID_CLIENT_SECRET"),
		RedirectURI:  "http://localhost:8080/callback",
		IdpURL:       "https://nofinite.com",
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}

	client, err := nid.NewClient(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize Nofinite client: %v", err)
	}

	// 2. Setup the login route.
	http.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		// In a real application, you should generate a random state and store it in the session.
		state := "random-state-string"

		// Use PKCE for enhanced security.
		verifier, challenge, err := nid.GeneratePKCE()
		if err != nil {
			http.Error(w, "Failed to generate PKCE", http.StatusInternalServerError)
			return
		}

		// Store the verifier in a secure session cookie to use it in the callback.
		http.SetCookie(w, &http.Cookie{
			Name:     "pkce_verifier",
			Value:    verifier,
			HttpOnly: true,
			Path:     "/",
			MaxAge:   300,
		})

		url := client.AuthCodeURL(state, nid.AuthCodeOptions{
			CodeChallenge:       challenge,
			CodeChallengeMethod: "S256",
		})

		http.Redirect(w, r, url, http.StatusFound)
	})

	// 3. Setup the callback route.
	http.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "Missing authorization code", http.StatusBadRequest)
			return
		}

		// Retrieve the verifier from the session cookie.
		cookie, err := r.Cookie("pkce_verifier")
		if err != nil {
			http.Error(w, "Missing PKCE verifier", http.StatusBadRequest)
			return
		}
		verifier := cookie.Value

		// Exchange the authorization code for tokens.
		tokens, err := client.ExchangeCode(context.Background(), code, verifier)
		if err != nil {
			http.Error(w, "Failed to exchange code", http.StatusInternalServerError)
			return
		}

		// Verify the ID Token and get session claims.
		session, err := client.VerifyToken(tokens.IDToken)
		if err != nil {
			http.Error(w, "Failed to verify ID token", http.StatusUnauthorized)
			return
		}

		fmt.Fprintf(w, "Welcome, %s!\n", session.Email)
	})

	log.Println("Starting example server on http://localhost:8080")
	if err := http.ListenAndServe(":8080", nil); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}
