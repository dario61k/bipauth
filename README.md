# BIPAuth

A minimal proof-of-concept authentication system that replaces user info with a 12-word recovery phrase — similar to how crypto wallets work.

---

## What is this?

Most login systems ask you for a email or password. BIPAuth works differently:

- When you sign up, the app generates a random **12-word phrase** (called a mnemonic).
- That phrase is the only thing you need to log in — no password, no email.
- Losing the phrase means losing access, just like losing a house key.

Under the hood, the phrase is used to generate a cryptographic key pair (a private key and a public key). Login works by proving you own the private key, without ever sending it to the server.

---

## How does login actually work?

Think of it like a lock-and-key challenge:

1. You tell the server your address (a public identifier derived from your key).
2. The server sends you a random string — the **challenge**.
3. Your client **signs** that string with your private key.
4. The server verifies the signature using your public key.
5. If it checks out, you're in — and the server gives you a session token.

The server never sees your private key or your phrase. It only ever sees your public key and a signature.

---

## Why is this interesting?

- **No password database** — the server stores usernames and public addresses, not password hashes. A database leak exposes nothing useful.
- **Portable identity** — your 12 words work on any machine. No account recovery flow needed.
- **Replay protection** — the challenge is random and expires in 2 minutes, so intercepted signatures can't be reused.
- **Mnemonic validation** — before attempting login, the client verifies the checksum embedded in the 12-word phrase, rejecting invalid or mistyped mnemonics early.

---

## Table of Contents

- [Project Structure](#project-structure)
- [How to Run](#how-to-run)
- [API Documentation](#api-documentation)
- [Crypto Details](#crypto-details)
- [Security Notes](#security-notes)
- [Suggested Improvements](#suggested-improvements)

---

## Project Structure
```
client/
  main.go          CLI app — signup, login, user info
  words/words.go   BIP39 wordlist loader
server/
  main.go          HTTP API, challenge logic, SQLite sessions
```

---

## How to Run

### 1) Start the server
```bash
cd server
go mod tidy
go run main.go 8080
```

### 2) Start the client
```bash
cd client
go mod tidy
go run main.go
```

The client connects to `http://localhost:8080` by default.

---

## API Documentation

### `POST /signup`
Register a new user.
```json
{ "username": "dario", "address": "1A2b3C..." }
```
Returns `201 Created` or `409 Conflict` if address already exists.

---

### `POST /login`
Request a login challenge for an address.
```json
{ "address": "1A2b3C..." }
```
Returns:
```json
{ "challenge": "a3f9..." }
```

---

### `POST /login2`
Submit signed challenge to get a session token.
```json
{
  "address": "1A2b3C...",
  "public_key": "02ab...",
  "signature": "3045..."
}
```
Returns `{ "token": "..." }` or `401` on failure.

---

### `GET /me`
Get info for the logged-in user.

Header: `Authorization: Bearer <token>`

Returns:
```json
{ "username": "dario", "address": "1A2b3C..." }
```

---

## Crypto Details

For those interested in what's happening under the hood:

| Step | What happens |
|------|-------------|
| Entropy | 16 random bytes from `crypto/rand` |
| Checksum | First 4 bits of `SHA256(entropy)` |
| Mnemonic | 132 bits split into 12 groups of 11 → BIP39 word index |
| Validation | On login, checksum is recomputed and verified before any network request |
| Seed | `PBKDF2(mnemonic, "mnemonic", 2048 iter, SHA512)` → 64 bytes |
| Master key | `HMAC-SHA512(seed, "Bitcoin seed")` → first 32 bytes = private key |
| Public key | secp256k1 point multiplication |
| Address | Bitcoin P2PKH: `Base58Check(0x00 + HASH160(pubkey))` |
| Signature | ECDSA over secp256k1, DER encoded |

---

## Security Notes

This is a learning/demo project. For real use:

- Use HTTPS — tokens and challenges travel in cleartext over plain HTTP.
- Add a background goroutine to clean up expired challenges.
- Consider signed JWTs or stronger token lifecycle management.

---

Built for educational purposes: cryptographic identity meets challenge-response authentication in a compact Go codebase.
