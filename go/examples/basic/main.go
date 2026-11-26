package main

import (
	"crypto/subtle"
	"fmt"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/NofiniteHQ/nid/go"
	"github.com/NofiniteHQ/nid/go/middleware"
	"github.com/joho/godotenv"
)

func main() {
	if err := godotenv.Load(); err != nil {
		log.Println("No .env file found, relying on environment variables")
	}

	clientID := os.Getenv("NOFINITE_CLIENT_ID")
	clientSecret := os.Getenv("NOFINITE_CLIENT_SECRET")
	redirectURI := os.Getenv("NOFINITE_REDIRECT_URI")
	idpURL := os.Getenv("NOFINITE_IDP_URL")

	if clientID == "" || clientSecret == "" || redirectURI == "" {
		log.Fatal("Missing required environment variables. Please check your .env file.")
	}

	client, err := nid.NewClient(nid.Config{
		ClientID:     clientID,
		ClientSecret: clientSecret,
		RedirectURI:  redirectURI,
		IdpURL:       idpURL,
	})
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

	mux.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		code := r.URL.Query().Get("code")
		state := r.URL.Query().Get("state")
		if code == "" || state == "" {
			http.Error(w, "Missing code or state", http.StatusBadRequest)
			return
		}

		stateCookie, err := r.Cookie("nid_state")
		if err != nil || subtle.ConstantTimeCompare([]byte(stateCookie.Value), []byte(state)) != 1 {
			http.Error(w, "Invalid state", http.StatusBadRequest)
			return
		}

		verifierCookie, err := r.Cookie("pkce_verifier")
		if err != nil {
			http.Error(w, "Missing PKCE verifier", http.StatusBadRequest)
			return
		}
		nonceCookie, _ := r.Cookie("nid_nonce")
		var nonce string
		if nonceCookie != nil {
			nonce = nonceCookie.Value
		}

		tokenSet, err := client.ExchangeCode(r.Context(), code, verifierCookie.Value)
		if err != nil {
			http.Error(w, "Failed to exchange code", http.StatusInternalServerError)
			return
		}

		session, err := client.VerifyIDToken(r.Context(), tokenSet.IDToken, nid.VerifyIDTokenOptions{
			Nonce:       nonce,
			AccessToken: tokenSet.AccessToken,
		})
		if err != nil {
			http.Error(w, "Invalid ID token", http.StatusUnauthorized)
			return
		}

		userInfo, err := client.GetUserInfo(r.Context(), tokenSet.AccessToken)
		if err != nil {
			http.Error(w, "Failed to get user info", http.StatusInternalServerError)
			return
		}

		if _, err := fmt.Fprintf(w, "Login successful! Welcome %s (%s, region=%s)", userInfo.Name, session.Email, session.Reg); err != nil {
			return
		}
	})

	authMiddleware := middleware.RequireAuth(client)
	mux.Handle("/api/protected", authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, err := nid.SessionFromContext(r.Context())
		if err != nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		if _, err := fmt.Fprintf(w, "Hello, %s! Your tenant is %s", session.Email, session.TenantID); err != nil {
			return
		}
	})))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if _, err := fmt.Fprint(w, `<h1>Nofinite Go Example</h1><a href="/login">Login with Nofinite</a><br/><br/><p>Try to access <a href="/api/protected">/api/protected</a> (Needs Bearer token)</p>`); err != nil {
			return
		}
	})

	server := &http.Server{
		Addr:              ":3001",
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("Server running on http://localhost:3001")
	if err := server.ListenAndServe(); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}

func setTxCookie(w http.ResponseWriter, name, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Path:     "/",
		MaxAge:   300,
	})
}
