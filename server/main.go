package main

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	_ "github.com/mattn/go-sqlite3"
)

var (
	db         *sql.DB
	challenges = make(map[string]challengeEntry)
	mu         sync.Mutex
)

type challengeEntry struct {
	challenge string
	expiresAt time.Time
}

type SignUpRequest struct {
	Username string `json:"username"`
	Address  string `json:"address"`
}

type LoginRequest struct {
	Address string `json:"address"`
}

type LoginChallengeResponse struct {
	Challenge string `json:"challenge"`
}

type Login2Request struct {
	Address   string `json:"address"`
	PublicKey string `json:"public_key"`
	Signature string `json:"signature"`
}

type Login2Response struct {
	Token string `json:"token"`
}

func main() {
	if len(os.Args) < 2 {
		log.Fatal("Usage: server <port>")
	}
	port := os.Args[1]

	initDB()

	http.HandleFunc("/signup", signUpHandler)
	http.HandleFunc("/login", loginHandler)
	http.HandleFunc("/login2", login2Handler)
	http.HandleFunc("/me", meHandler)

	fmt.Printf("Server running on port %s\n", port)
	log.Fatal(http.ListenAndServe(":"+port, nil))
}

func initDB() {
	var err error
	db, err = sql.Open("sqlite3", "./bipauth.db")
	if err != nil {
		log.Fatal(err)
	}

	_, err = db.Exec(`
		CREATE TABLE IF NOT EXISTS user (
			address  TEXT PRIMARY KEY,
			username TEXT NOT NULL
		);
		CREATE TABLE IF NOT EXISTS session (
			token      TEXT PRIMARY KEY,
			address    TEXT NOT NULL,
			expires_at DATETIME NOT NULL
		);
	`)
	if err != nil {
		log.Fatal(err)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func pubKeyMatchesAddress(pubKeyHex, address string) bool {
	pubKeyBytes, err := hex.DecodeString(pubKeyHex)
	if err != nil {
		return false
	}
	pubKey, err := btcec.ParsePubKey(pubKeyBytes)
	if err != nil {
		return false
	}
	addr, err := btcutil.NewAddressPubKeyHash(
		btcutil.Hash160(pubKey.SerializeCompressed()),
		&chaincfg.MainNetParams,
	)
	if err != nil {
		return false
	}
	return addr.EncodeAddress() == address
}

// POST /signup
func signUpHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req SignUpRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Username == "" || req.Address == "" {
		writeError(w, http.StatusBadRequest, "username and address required")
		return
	}

	_, err := db.Exec(`INSERT INTO user (address, username) VALUES (?, ?)`, req.Address, req.Username)
	if err != nil {
		writeError(w, http.StatusConflict, "address already registered")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]string{"message": "user created"})
}

// POST /login
func loginHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Address == "" {
		writeError(w, http.StatusBadRequest, "address required")
		return
	}

	var username string
	err := db.QueryRow(`SELECT username FROM user WHERE address = ?`, req.Address).Scan(&username)
	if err != nil {
		writeError(w, http.StatusNotFound, "address not registered")
		return
	}

	challenge := randomHex(32)

	mu.Lock()
	challenges[req.Address] = challengeEntry{
		challenge: challenge,
		expiresAt: time.Now().Add(2 * time.Minute),
	}
	mu.Unlock()

	writeJSON(w, http.StatusOK, LoginChallengeResponse{Challenge: challenge})
}

// POST /login2
func login2Handler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	var req Login2Request
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid body")
		return
	}

	mu.Lock()
	entry, exists := challenges[req.Address]
	mu.Unlock()

	if !exists || time.Now().After(entry.expiresAt) {
		mu.Lock()
		delete(challenges, req.Address)
		mu.Unlock()
		writeError(w, http.StatusUnauthorized, "no valid challenge, request a new one")
		return
	}

	if !pubKeyMatchesAddress(req.PublicKey, req.Address) {
		writeError(w, http.StatusUnauthorized, "public key does not match address")
		return
	}

	pubKeyBytes, _ := hex.DecodeString(req.PublicKey)
	pubKey, _ := btcec.ParsePubKey(pubKeyBytes)

	sigBytes, err := hex.DecodeString(req.Signature)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid signature encoding")
		return
	}

	sig, err := ecdsa.ParseDERSignature(sigBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid signature format")
		return
	}

	challengeHash := sha256.Sum256([]byte(entry.challenge))
	if !sig.Verify(challengeHash[:], pubKey) {
		writeError(w, http.StatusUnauthorized, "signature verification failed")
		return
	}

	mu.Lock()
	delete(challenges, req.Address)
	mu.Unlock()

	token := randomHex(32)
	_, err = db.Exec(
		`INSERT INTO session (token, address, expires_at) VALUES (?, ?, ?)`,
		token, req.Address, time.Now().Add(24*time.Hour),
	)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not create session")
		return
	}

	writeJSON(w, http.StatusOK, Login2Response{Token: token})
}

// GET /me
func meHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	token := r.Header.Get("Authorization")
	if len(token) < 8 || token[:7] != "Bearer " {
		writeError(w, http.StatusUnauthorized, "missing token")
		return
	}
	token = token[7:]

	var address, username string
	err := db.QueryRow(`
		SELECT u.address, u.username
		FROM session s
		JOIN user u ON u.address = s.address
		WHERE s.token = ? AND s.expires_at > datetime('now')
	`, token).Scan(&address, &username)

	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid or expired token")
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{
		"address":  address,
		"username": username,
	})
}
