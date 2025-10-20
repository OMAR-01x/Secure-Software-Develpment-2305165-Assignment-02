JWT Hardening Assignment — Secure Software Development

Project: Hardening a JWT-based Authentication System
Author: Omar Abdelaal Saad — 2305165
Course: Secure Software Development
Term: Fall 2025

Overview

This project demonstrates hardening techniques for a JWT-based authentication system. It includes two server implementations:

Vulnerable server: vuln-server.js — intentionally contains vulnerabilities for testing and demonstration.

Secure server: secure-server.js — implements best-practice protections against common JWT attacks.

Use the vulnerable server to reproduce attacks and the secure server to show the fixed behavior.

Prerequisites

Node.js v18 or newer

npm

SQLite3

Postman (for API testing)

Wireshark (for traffic inspection)

Installation & Setup

Install dependencies:

npm install


Create environment file:

cp .env.example .env
# then edit .env (set JWT_SECRET, JWT_REFRESH_SECRET, DB path, etc.)
nano .env


Initialize the database:

npm run init-db

Running the Servers

Vulnerable server (for comparison / attack demos):

node vuln-server.js
# typically available at: http://localhost:3000


Secure server (production-hardened solution):

node secure-server.js
# typically available at: http://localhost:3001

Generating Secure JWT Secrets

Generate a strong random secret (example: 32 bytes hex):

node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"


Copy the output into your .env:

JWT_SECRET=your_generated_value_here
JWT_REFRESH_SECRET=your_generated_value_here

Testing & Attack Demos
Run demo attack scenarios
node attack-demo.js

Postman

Import the collection: secure-jwt-tests.json

Set these environment variables inside Postman:

forged_token — token forged using a weak secret

none_token — token with alg: "none"

Typical attacks to test

Weak secret (key guessing / short secret) — forge a token using a weak secret

vuln-server: may accept the forged token

secure-server: rejects forged tokens (401 Unauthorized)

Algorithm None (alg: "none") — unsigned token

vuln-server: may accept the unsigned token

secure-server: rejects unsigned tokens (403 Forbidden)

Token theft / replay — reuse of a stolen access or refresh token

vuln-server: may allow replay

secure-server: mitigates via blacklist or refresh-token rotation

Wireshark Traffic Analysis

Capture loopback/local traffic (for local testing choose your loopback interface, e.g., lo0) and use display filters:

Capture filter examples:

tcp.port == 3000 || tcp.port == 3001


Useful display filters:

http
http.request.method == "POST"
http contains "Authorization"
tls


Notes:

Over plain HTTP, Authorization headers with JWTs are visible in captures.

Over HTTPS (TLS) the payload is encrypted and JWTs are not visible in captures.

Compare behavior between servers: vulnerable server may show tokens in Authorization headers; secure server may use Set-Cookie with HttpOnly for refresh tokens.

Security Features Implemented in secure-server.js

Uses environment variables from .env (no hard-coded secrets).

Verifies JWT signatures with jwt.verify() while explicitly specifying allowed algorithms, issuer, and audience.

Uses token expiration (exp) and enforces expiry checks.

Stores refresh tokens as HttpOnly cookies (reduces XSS exposure).

Implements refresh-token rotation and/or blacklisting to detect replayed refresh tokens.

Hashes passwords (bcrypt / bcryptjs).

Applies HTTP hardening headers with helmet.

Adds rate limiting to throttle repeated attempts.

Demo Presentation (approx. 3 minutes)

Suggested flow:

Open .env.example and explain where secrets go (do not reveal real secrets).

Demonstrate a successful attack against vuln-server.js using Postman.

Run the same test against secure-server.js and show it fails (401 / 403).

Open a Wireshark capture showing Authorization header over HTTP.

Briefly summarize the main mitigation changes and why they improve security.

Project File Structure (recommended for submission)
assignment-submission/
├── secure-server.js
├── vuln-server.js
├── package.json
├── .env.example
├── README.md
├── attack-demo.js
├── secure-jwt-tests.json
├── public/                # optional front-end for testing
└── screenshots/           # Wireshark & Postman screenshots to attach

Assumptions & Notes

Database: SQLite local file (e.g., users.db).

Testing environment: localhost.

Some demo tests intentionally use HTTP for visibility; in production always enable HTTPS with valid certificates.

Current token blacklist is in memory for demo purposes. In production, use Redis or a persistent DB for blacklists and rotation tracking.

Production Recommendations

Store refresh tokens securely (database or Redis) and treat them as sensitive credentials.

Use refresh token rotation with detection of reuse (replay detection).

Enforce strong password policies and store hashed passwords (bcrypt).

Employ HTTPS everywhere (HSTS).

Add multi-factor authentication (2FA) for high-privilege accounts.

Centralized audit logging and monitoring of suspicious authentication events.

API Endpoints (examples)

Secure server

POST /register — register a new user

POST /login — login (returns access token, sets HttpOnly refresh cookie)

POST /refresh — refresh access token (uses refresh cookie)

POST /logout — logout (blacklist tokens)

GET /profile — protected user profile endpoint

Vulnerable server

POST /vuln-login — login endpoint with insecure behavior

GET /vuln-profile — unprotected profile data (for demo only)

