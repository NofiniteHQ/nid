package main

import (
	"context"
	"crypto/subtle"
	"fmt"
	"html"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/NofiniteHQ/nid/go"
)

func main() {
	cfg := nid.Config{
		ClientID:     os.Getenv("NID_CLIENT_ID"),
		ClientSecret: os.Getenv("NID_CLIENT_SECRET"),
		RedirectURI:  "http://localhost:8080/callback",
		IdpURL:       nid.DefaultIdpURL,
		HTTPClient: &http.Client{
			Timeout: 10 * time.Second,
		},
	}

	client, err := nid.NewClient(cfg)
	if err != nil {
		log.Fatalf("Failed to initialize Nofinite client: %v", err)
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		state, err := nid.GenerateState()
		if err != nil {
			http.Error(w, "Failed to generate state", http.StatusInternalServerError)
			return
		}
		nonce, err := nid.GenerateNonce()
		if err != nil {
			http.Error(w, "Failed to generate nonce", http.StatusInternalServerError)
			return
		}
		verifier, challenge, err := nid.GeneratePKCE()
		if err != nil {
			http.Error(w, "Failed to generate PKCE", http.StatusInternalServerError)
			return
		}

		setTxCookie(w, "nid_state", state)
		setTxCookie(w, "nid_nonce", nonce)
		setTxCookie(w, "pkce_verifier", verifier)

		authURL, err := client.BuildAuthCodeURL(state, nid.AuthCodeOptions{
			Nonce:               nonce,
			CodeChallenge:       challenge,
			CodeChallengeMethod: "S256",
		})
		if err != nil {
			http.Error(w, "Failed to build auth URL", http.StatusInternalServerError)
			return
		}

		http.Redirect(w, r, authURL, http.StatusFound)
	})

	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		code := r.URL.Query().Get("code")
		state := r.URL.Query().Get("state")
		if code == "" || state == "" {
			http.Error(w, "Missing authorization code or state", http.StatusBadRequest)
			return
		}

		stateCookie, err := r.Cookie("nid_state")
		if err != nil || subtle.ConstantTimeCompare([]byte(stateCookie.Value), []byte(state)) != 1 {
			http.Error(w, "Invalid OAuth state", http.StatusBadRequest)
			return
		}

		verifierCookie, err := r.Cookie("pkce_verifier")
		if err != nil {
			http.Error(w, "Missing PKCE verifier", http.StatusBadRequest)
			return
		}
		var nonce string
		if nonceCookie, err := r.Cookie("nid_nonce"); err == nil {
			nonce = nonceCookie.Value
		}

		tokens, err := client.ExchangeCode(context.Background(), code, verifierCookie.Value)
		if err != nil {
			http.Error(w, "Failed to exchange code", http.StatusInternalServerError)
			return
		}

		session, err := client.VerifyIDToken(r.Context(), tokens.IDToken, nid.VerifyIDTokenOptions{
			Nonce:       nonce,
			AccessToken: tokens.AccessToken,
		})
		if err != nil {
			http.Error(w, "Failed to verify ID token", http.StatusUnauthorized)
			return
		}

		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		if _, err := fmt.Fprintf(w, "Welcome, %s (%s)!\n", html.EscapeString(session.Email), html.EscapeString(session.Reg)); err != nil {
			return
		}
	})

	server := &http.Server{
		Addr:              ":8080",
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Println("Starting example server on http://localhost:8080")
	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

func setTxCookie(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		Path:     "/",
		MaxAge:   300,
	})
}
