# API-Gateway

An edge API security policy engine that enforces a three-stage defense-in-depth pipeline on every incoming HTTP request before it reaches any backend service.

## Build & Run

```sh
make                        # compile
java Main test_tr/clean.trace   # run a single trace
make test                   # run all five traces
make clean                  # remove compiled .class files
```

Requires Java 11+. Compiles with `-Xlint:all -Werror` — zero warnings.

## Architecture

Every request passes through three ordered stages. If any stage rejects the request, evaluation stops immediately.

```
Incoming Request (ip, token, method, path, body, timestamp)
   |
   +--> [1. Rate Limiter]   bucket < 1.0?          --> DENY 429 RATE_LIMIT
   |
   +--> [2. Auth & BOLA]    missing/unknown token?  --> DENY 401 UNAUTHENTICATED
   |                        unrecognized route?     --> DENY 403 UNKNOWN_ROUTE
   |                        wrong resource owner?   --> DENY 403 BOLA_FORBIDDEN
   |
   +--> [3. Schema Check]   invalid body/method?    --> DENY 400 SCHEMA_INVALID
   |
   '--> ALLOW 200 OK
```

**Stage 1 — Token-bucket rate limiter:** Each client IP has its own bucket with configurable capacity and refill rate. A new IP starts full. On each request, tokens are refilled based on elapsed time (capped at capacity), and 1.0 token is consumed if available; otherwise the request is rejected with 429.

**Stage 2 — Auth & BOLA:** Validates API tokens against a registered token map, then checks Broken Object Level Authorization (OWASP API Security #1) — the authenticated user must own the resource in the URL path, or hold the `admin` role. Fails closed: missing tokens, unknown routes, and malformed paths are all denied by default.

**Stage 3 — Positive-allowlist schema validation:** GET requests must have no body. POST `/orders/<owner>` bodies must be semicolon-separated `key=value` pairs containing exactly `item` (1–32 chars, `[A-Za-z0-9_-]`) and `amount` (integer 1–10000). Duplicate keys, extra keys, and all other methods/routes are rejected.

## Test Output

```
$ make test

java Main test_tr/clean.trace
ALLOW req=0 ip=10.0.0.1 user=alice method=GET  path=/users/alice/profile status=200
ALLOW req=1 ip=10.0.0.1 user=alice method=POST path=/orders/alice         status=200
ALLOW req=2 ip=10.0.0.2 user=bob   method=GET  path=/users/bob/profile   status=200
ALLOW req=3 ip=10.0.0.3 user=admin method=GET  path=/users/bob/profile   status=200
ALLOW req=4 ip=10.0.0.1 user=alice method=POST path=/orders/alice         status=200
STATS total=5 allowed=5 denied=0 rate_limited=0 auth_denied=0 schema_denied=0

java Main test_tr/ratelimit.trace
ALLOW req=0 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
ALLOW req=1 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
ALLOW req=2 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
DENY  req=3 ip=10.0.0.1 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT
DENY  req=4 ip=10.0.0.1 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT
ALLOW req=5 ip=10.0.0.2 user=bob   method=GET path=/users/bob/profile   status=200
ALLOW req=6 ip=10.0.0.1 user=alice method=GET path=/users/alice/profile status=200
STATS total=7 allowed=5 denied=2 rate_limited=2 auth_denied=0 schema_denied=0

java Main test_tr/bola.trace
DENY  req=0 ip=10.0.0.1 method=GET  path=/users/alice/profile  status=401 reason=UNAUTHENTICATED
DENY  req=1 ip=10.0.0.1 method=GET  path=/users/alice/profile  status=401 reason=UNAUTHENTICATED
DENY  req=2 ip=10.0.0.1 method=GET  path=/users/bob/profile    status=403 reason=BOLA_FORBIDDEN
DENY  req=3 ip=10.0.0.2 method=POST path=/orders/alice         status=403 reason=BOLA_FORBIDDEN
DENY  req=4 ip=10.0.0.1 method=GET  path=/internal/metrics     status=403 reason=UNKNOWN_ROUTE
ALLOW req=5 ip=10.0.0.3 user=admin  method=GET path=/users/bob/profile   status=200
ALLOW req=6 ip=10.0.0.1 user=alice  method=GET path=/users/alice/profile status=200
STATS total=7 allowed=2 denied=5 rate_limited=0 auth_denied=5 schema_denied=0

java Main test_tr/schema.trace
ALLOW req=0 ip=10.0.0.1 user=alice method=POST   path=/orders/alice status=200
DENY  req=1 ip=10.0.0.1 method=POST   path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY  req=2 ip=10.0.0.1 method=POST   path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY  req=3 ip=10.0.0.1 method=POST   path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY  req=4 ip=10.0.0.1 method=POST   path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY  req=5 ip=10.0.0.1 method=DELETE path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY  req=6 ip=10.0.0.1 method=GET    path=/users/alice/profile status=400 reason=SCHEMA_INVALID
STATS total=7 allowed=1 denied=6 rate_limited=0 auth_denied=0 schema_denied=6

java Main test_tr/mixed.trace
DENY  req=0 ip=10.0.0.9 method=GET  path=/users/bob/profile  status=403 reason=BOLA_FORBIDDEN
DENY  req=1 ip=10.0.0.9 method=POST path=/orders/alice       status=400 reason=SCHEMA_INVALID
DENY  req=2 ip=10.0.0.9 method=GET  path=/users/alice/profile status=429 reason=RATE_LIMIT
ALLOW req=3 ip=10.0.0.2 user=bob    method=POST path=/orders/bob         status=200
STATS total=4 allowed=1 denied=3 rate_limited=1 auth_denied=1 schema_denied=1
```

## What I Implemented vs. Starter Scaffold

**Provided (not my work):**
- `Main.java` — trace file parser, request/decision data classes, output formatting, stats counter
- `Makefile` — build and test targets
- `test_tr/*.trace` — all five test trace files

**My implementation (`EdgePolicy.java`):**
- `allowRateLimit(String ip, long nowMs)` — per-IP token bucket with floating-point refill math
- `checkAuthAndBola(String token, String path)` — token lookup, path parsing, ownership enforcement, fail-closed on all unexpected inputs
- `validateSchema(String method, String path, String body)` — positive-allowlist parser for GET and POST `/orders/` requests
- `evaluate(Main.Request req)` — full pipeline wiring all three stages in order
