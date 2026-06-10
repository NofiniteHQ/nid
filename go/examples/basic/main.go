package main

import (
	"fmt"
	"log"
	"net/http"
	"os"

	"github.com/joho/godotenv"
	"github.com/NofiniteHQ/nid/go"
	"github.com/NofiniteHQ/nid/go/middleware"
)

func main() {
	// Load .env file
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

	// 1. Initialize the Nofinite Client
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

	// 2. Setup Login Route
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		// Generate PKCE
		verifier, challenge, _ := nid.GeneratePKCE()

		// Store verifier securely in a cookie for the callback
		http.SetCookie(w, &http.Cookie{
			Name:     "pkce_verifier",
			Value:    verifier,
			HttpOnly: true,
			Path:     "/",
		})

		// Generate OAuth login URL
		url := client.AuthCodeURL("random_secure_state", nid.AuthCodeOptions{
			CodeChallenge:       challenge,
			CodeChallengeMethod: "S256",
		})
		http.Redirect(w, r, url, http.StatusFound)
	})

	// 3. Setup Callback Route
	mux.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		code := r.URL.Query().Get("code")
		if code == "" {
			http.Error(w, "Missing code", http.StatusBadRequest)
			return
		}

		// Retrieve PKCE verifier from cookie
		cookie, err := r.Cookie("pkce_verifier")
		var verifier string
		if err == nil {
			verifier = cookie.Value
		}

		// Exchange code for tokens
		tokenSet, err := client.ExchangeCode(r.Context(), code, verifier)
		if err != nil {
			http.Error(w, "Failed to exchange code: "+err.Error(), http.StatusInternalServerError)
			return
		}

		// Get User Profile
		userInfo, err := client.GetUserInfo(r.Context(), tokenSet.AccessToken)
		if err != nil {
			http.Error(w, "Failed to get user info: "+err.Error(), http.StatusInternalServerError)
			return
		}

		fmt.Fprintf(w, "Login successful! Welcome %s (%s). Access Token: %s", userInfo.Name, userInfo.Email, tokenSet.AccessToken)
	})

	// 4. Protect API Routes using middleware
	authMiddleware := middleware.RequireAuth(client)

	mux.Handle("/api/protected", authMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		session, err := nid.SessionFromContext(r.Context())
		if err != nil {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, "Hello, %s! Your tenant is %s", session.Email, session.TenantID)
	})))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<h1>Nofinite Go Example</h1><a href="/login">Login with Nofinite</a><br/><br/><p>Try to access <a href="/api/protected">/api/protected</a> (Needs Bearer token)</p>`)
	})

	log.Printf("Server running on http://localhost:3001")
	if err := http.ListenAndServe(":3001", mux); err != nil {
		log.Fatal(err)
	}
}
