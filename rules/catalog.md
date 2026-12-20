# Floorline controls catalog

Version 0.1.0 (candidate), 2026-12-19. Drafted with an AI assistant; not piloted; not reviewed by a human specialist.

This is a per-project verification matrix, not proof that a system is secure. The process rules (authorization, secrets handling, reporting) are in `instructions.md`.

## How to use

1. Find what the change touches in the trigger map (section 1) and read only those controls.
2. Apply a control wherever its boundary exists. `[if]` = only when the project has the feature; otherwise record NOT APPLICABLE with the reason.
3. For each applicable control record the implementation location, the evidence and one state.
4. Numbers are tunable defaults. Check the current revision of a standard before citing it.

**Evidence states:** VERIFIED (reproduced on the current candidate), PARTIAL, FAILED, NOT RUN, NOT APPLICABLE (justified), BLOCKED (reason). A planned test, an installed tool or scanner silence is not VERIFIED. Never put real tokens or payment, card or health data in a report.

**IDs are stable** and never renumbered, which is why they are not in numeric order.

## 1. Trigger map

A floor, not a ceiling: decide by what the change does; unsure = triggered. Name the applied controls in the report.

| Touching | Check |
|---|---|
| Route, API endpoint, server action | 1, 3, 6, 9, 10, 12, 16, 20, 28, 29, 40 |
| Login, signup, sessions, reset, accounts | 1, 5, 8, 15, 16, 17, 30, 31, 32, 33, 60, 61, 65, E5 |
| Public anonymous forms | 6, 12, 65 |
| DB schema, queries, RLS, roles | 3, 10, 28, 38, 66, E6 |
| Rendering user content, frontend | 7, 14, 37, 52 |
| Upload, download, export | 18, 35, 36, 46 |
| Orders, payments, refunds, coupons, bookings, stock | 19, 38, 39, 41, 68, 69, 70, 71, 72, E2, E3 |
| Outbound HTTP, webhooks, integrations | 34, 41 |
| Config, env vars, hosting, deploy | 2, 4, 11, 13, 14, 20, 23, 45, 47, 53, 63, 67 |
| Dependencies | 21, 22, 50 |
| Git, CI/CD, build artifacts | 24, 25, 51, 73 |
| Personal data, logging | 8, 42, 43, 44 |
| WebSocket, SSE, GraphQL | 54 |
| AI features, agents, agent teams, MCP, skills | 55, 56, 74 |
| Mobile | 57 |
| Native code | 62 |
| Feature touching identity, personal data, money, permissions | 64 |
| Major technical decision | E1 |
| Launch, release | 26, 27, 48, 49, 58, 59, E4, E6 |
| UI lists, images, loading, search | P1–P8 |
| Bundle, scripts, fonts, rendering, static delivery | P9–P16 |
| Data fetching, API calls | P17–P21 |
| Queries, connections, cache, regions, scaling | P22–P28 |
| Slowness, pre-launch | P29–P31 |

## 2. Security controls

Each control states the requirement, then the evidence that proves it.

### Identity and access
- 1. Authentication: trusted auth library, no custom session or crypto; server-side identity check on every protected route and action; logout invalidates the session server-side; new session ID at login; sessions expire. Evidence: a protected endpoint is denied without a server session; the session ID changes at login; a session reused after logout is refused.
- 5. Password hashing: Argon2id (≥19 MiB, 2 iterations, parallelism 1), else scrypt; bcrypt only on existing systems (cost ≥10, 72-byte limit); never plaintext, reversible or logged; rehash at login when parameters are raised. Evidence: stored format and parameters inspected; no plaintext in the database or logs.
- 60. Password policy: min 15 chars if the only factor, 8 with MFA; allow ≥64; no composition rules or forced rotation; reject common and breached passwords; allow paste and password managers. Evidence: a breached and a too-short password are rejected; a pasted 64-character password is accepted.
- 15. Cookies: `Secure`, `HttpOnly`, `SameSite=Lax` or `Strict`, explicit expiry, narrow domain and path. Evidence: the actual `Set-Cookie` headers and cross-site request behavior.
- 17. Reset links, OTP, magic links: CSPRNG token stored hashed, bound to account and action; 15–30 min (OTP ≤10 min); single-use; attempt-limited; invalidated on password change; built from a configured base URL, never `Host`; no token in logs or analytics. Evidence: expired, used, replayed and swapped tokens are refused; a forged `Host` leaves the link unchanged.
- 30. MFA: TOTP or passkey for admin, privileged accounts and high-risk actions, enforced server-side on every login path including recovery and API; re-authenticate before email, password or payment-detail change and account deletion. Evidence: a privileged login without the second factor is refused on every path, recovery and API included.
- 31. Enumeration: same response and timing for existing and non-existing accounts on login, signup, reset. Evidence: responses and timing for both cases match.
- 61. Account lifecycle: verify email before activation or linking; email change needs re-authentication, confirmation from the new address and notice to the old; password or MFA change revokes other sessions; deactivation or deletion revokes sessions and tokens; normalise emails and usernames (case, Unicode) before comparison and uniqueness checks. Evidence: an unverified email cannot activate or link; a password change ends the other sessions.
- 32. Tokens/JWT: first-party web prefers a server session with an opaque cookie. With tokens: access ≤15 min; refresh rotates each use, reuse of an old one revokes the token family and is logged as a security event; logout revokes server-side; never in URLs; `HttpOnly` cookie over `localStorage`; verify signature, algorithm allowlist, `exp`, `aud`, `iss`; rotate keys by `kid` with overlap. Evidence: `alg:none`, expired and wrong-audience tokens are refused; an old refresh token revokes the family.
- 33. OAuth/OIDC `[if]`: vetted library; code flow with PKCE; exact redirect URI; validate `state`, `nonce`, issuer, audience; identity = (`iss`, `sub`), never email; auto-link only if the provider is on an explicit trust list, authoritative for the email domain and the local email is verified, else login plus explicit link. Evidence: a different redirect URI, a missing `state` and an unverified provider email neither log in nor link.
- 9. Admin: server-side role check on every admin page and API; hidden UI is not a control; role changes and revocations apply immediately. Evidence: a normal user calling admin read, write, delete and role-change APIs directly is refused.
- 3. Data access (closes IDOR/BOLA): ownership check on every query, an ID alone is never authorization; RLS or equivalent (Supabase RLS, Firebase Rules) on every client-reachable table, tested with the real app role; review `SECURITY DEFINER` functions and service identities; least-privilege DB role; service-role keys server-only. Evidence: user A requesting user B's record by ID (read, update, delete, export), child objects, guessed IDs and pagination are denied, against a real database with the app role.
- 28. Tenant isolation `[if]`: tenant from the server session, never the request; isolate queries, cache keys, storage, search, jobs. Evidence: two tenants through every channel (API, cache, search, export, jobs, bulk paths); service-role bypass checked.
- 29. Mass assignment and exposure: allowlist writable fields; reject client `role`, `isAdmin`, `price`, `userId`, `tenantId`; responses through an explicit schema, never raw DB objects. Evidence: sending role, price, owner or state fields changes nothing; response fields inspected.
- 66. Least privilege and segregation of duties: roles for users, admins, services, databases, CI identities and deployment tools grant the minimum; production is segmented; no privileged test-only escape hatch. Evidence: role matrix; service and database grants listed; a deny test per role.

### Input, output, injection
- 6. Validation: server-side schema (type, length, range, format, business rules) on every form, endpoint and server action; reject unknown fields and invalid states or relationships. Evidence: malformed, missing, oversized, unknown and inconsistent values are rejected by the server.
- 10. Queries: parameters or ORM for every interpreter (SQL, NoSQL, LDAP, XPath, GraphQL); no concatenation of untrusted values; allowlist dynamic identifiers. Evidence: dynamic SQL reviewed; injection payloads on every input are treated as data in a test database.
- 7. XSS: context-aware output encoding; no `innerHTML`, `dangerouslySetInnerHTML` or `v-html` with untrusted data; vetted sanitizer for rich HTML; `postMessage` handlers check `event.origin`, senders set an exact target origin. Evidence: script and event-handler payloads in every rendered field stay inert.
- 16. CSRF: token or strict `Origin` check on every cookie-authenticated state change; no state change via `GET`. Evidence: a state-changing request from another origin, or with a missing or invalid token, is refused.
- 34. SSRF (server fetches a user-influenced URL: webhooks, previews, image fetch, HTML-to-PDF, headless browser): prefer a destination allowlist; else a vetted SSRF library or egress proxy that resolves once, requires every address to be public unicast by the platform's IP classification (normalise IPv4-mapped IPv6) and connects to that address; `https` only; re-validate or disable redirects; no hand-written blocklist; block metadata and internal ranges at the network layer. Evidence: internal addresses, the metadata address, a redirect to an internal address and a DNS-rebinding fixture are all blocked.
- 35. Command injection, path traversal: no user input in `exec`, `system`, `eval` or server-side templates; argument arrays without a shell plus allowlists; resolved paths stay in the allowed root; reject `../` and symlinks. Evidence: shell metacharacters and template syntax are treated as data; `../` and symlinks are refused.
- 36. Unsafe parsing `[if]`: no deserialization of untrusted data in code-executing formats (pickle, Java serialization, unsafe YAML); XML external entities off; archive extraction capped (count, size), no path escape; no recursive merge of untrusted objects; reject `__proto__`, `constructor`, `prototype` keys. Evidence: an XXE document, a serialized object, `__proto__` JSON and an archive with escaping paths have no effect.
- 37. Redirects: only internal paths or allowlisted domains. Evidence: `?next=` with an external domain is refused.
- 18. Uploads and exports: allowlist types; verify magic bytes; size and count limits; server-generated names; store outside code and web root, never executable; authorize downloads; re-encode images and strip metadata; antivirus where relevant; neutralise formula injection in CSV exports. Evidence: an executable renamed as an image, an oversized file, a decompression bomb and an SVG with script are refused or neutralised; a value starting with `=` is exported as text.
- 63. Host and proxies: accept only configured hostnames; never build links, redirects or cache keys from `Host`; trust `X-Forwarded-*` only from the owner's proxy; strip line breaks from input used in response or email headers; consistent proxy and origin parsing (request smuggling). Evidence: a forged `Host` or `X-Forwarded-*` changes no link, redirect or cache key; input with line breaks never reaches a header.

### Business logic, payments and abuse
- 19. Payments: server computes price, tax, discount and currency from the DB; verify order ownership; fulfil only after a signed webhook or provider API confirmation; never trust a client amount or "paid" flag; exact money arithmetic (integer minor units or decimal), no floats. Evidence: a tampered price, currency or coupon is rejected; a browser callback alone never fulfils.
- 38. Idempotency and races: transactions, unique constraints and idempotency keys for payment, booking, coupon, stock and balance. Evidence: concurrent identical requests and duplicate or late events take effect once.
- 39. Business logic: server enforces step order, limits, usage counts, ownership. Evidence: negative or zero quantity, skipped step, reuse and edit-after-payment are refused.
- 12. Rate limiting: per-IP and per-account on login, signup, reset, OTP, expensive APIs, with tested proxy and IP attribution; `429`; default 5 failed logins per 15 min per account and IP, then increasing delay, no permanent lockout; cap OTP and SMS sends per number and IP. Evidence: repeated login, reset and metered calls return `429` and are logged; OTP sends are capped.
- 65. Bot protection: low-friction challenge (Turnstile, reCAPTCHA, hCaptcha) on public abuse-prone forms (signup, login after failures, reset, OTP send, contact); the server verifies the token on every submission; not on every form; rate limits (12) stay the primary defense; accessible alternative. Evidence: a submission without a valid challenge token is refused by the server.
- 40. Resource limits: body size cap; mandatory pagination; timeouts on every request, query and outbound call; spending cap with alert on paid services; input length caps; no backtracking-prone regex on untrusted input. Evidence: an oversized request, an unbounded list query, a slow request and an over-deep batch are refused or timed out.
- 41. Webhooks and third-party data: verify the signature over the raw body in constant time, timestamp freshness when signed (5 min), event-ID dedup; third-party responses are untrusted input, with timeouts. Evidence: an invalid or missing signature, a stale timestamp and a replayed event are refused.
- 68. Money-state integrity `[if]`: order, payment and ledger transitions are enforced by database constraints and transactions; the ledger is append-only and traceable; a failure rolls back or compensates. Evidence: invariant and concurrency tests; an audit trail for every transition.
- 69. Stale-writer fencing `[if]`: a worker whose lease expired cannot overwrite finalized state (fencing token or version check). Evidence: the write of an expired owner is rejected.
- 70. Refund, capture and partial failure `[if]`: a duplicate capture, a stale refund and a provider failure mid-operation leave a consistent, recoverable state. Evidence: a failure-injection test for each.
- 71. Reconciliation `[if]`: provider records and the internal ledger are compared on a schedule; a difference raises an alert and is never corrected silently. Evidence: an injected mismatch is surfaced.
- 72. Financial admin actions `[if]`: refunds, payouts, price and balance changes need a server-side role check, MFA and an audit entry; maker-checker where the amount warrants it. Evidence: a non-privileged and a single-person attempt are refused; the audit entry is present.

### Secrets and configuration
- 2. API keys: no secrets in the client bundle, repo or logs; server env vars or a secret manager, scoped, rotatable, access audited; frontend calls the owner's backend; publishable or anon keys may ship only if the access rules behind them (3) are enforced and tested. Evidence: build artifacts and static assets scanned; no secret in the repository or CI logs.
- 11. Env vars: no secret under a browser-exposed prefix (`NEXT_PUBLIC_`, `VITE_`, `PUBLIC_`, `EXPO_PUBLIC_`, `REACT_APP_`, `NUXT_PUBLIC_` or the framework's equivalent); `.env*` in `.gitignore`; the app refuses to start if required config is missing. Evidence: public-prefix variables reviewed; the app fails to start without required config.
- 24. Git history: gitleaks or trufflehog on full history and all branches; report redacted. Evidence: scan scope covers all refs and history.
- 25. Exposed key = compromised: the owner revokes at the provider; new key in env vars; deleting a commit is not revocation. Evidence: the old key is rejected after rotation.
- 20. Production: no debug mode, dev consoles, test routes or forgotten API versions; generic errors (no stack traces, table names, paths). Evidence: a forced error returns a generic message.
- 23. Exposed files: `.env`, backups, SQL dumps, `.git`, config, private source maps unreachable by URL; directory listing off. Evidence: direct requests return nothing.
- 45. Environments: separate DB, keys and accounts each; no real customer data outside production; dev credentials cannot modify production; staging not public without authentication. Evidence: a development key cannot modify production.

### Transport, browser, edge
- 4. HTTPS: redirect HTTP; HSTS `max-age` ≥31536000 once HTTPS is verified site-wide; no mixed content; auto-renewing certificate; never disable certificate verification on outbound calls. Evidence: HTTP is redirected; HSTS observed; the certificate is valid.
- 13. CORS: exact owner origins only; never `*` or a reflected origin with credentials; CORS is not access control. Evidence: a preflight from a non-allowed origin is refused; credential behavior checked.
- 14. Headers: `Content-Security-Policy` (report-only rollout first if needed), `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `frame-ancestors` or `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`. Evidence: headers asserted on the deployed site.
- 52. Third-party scripts: inventory scripts, iframes, trackers; SRI for CDN files; restrict in CSP; essentials only on login and payment pages. Evidence: the browser's actual requests match the inventory.
- 53. Cache/CDN: `Cache-Control: no-store` or `private` on authenticated or user-specific responses; cache only known static routes; content never varies on a header outside the cache key. Evidence: two accounts never see each other's response; an unkeyed header does not change cached content; a private path with a static extension is not cached.
- 54. WebSocket/GraphQL `[if]`: authenticate and authorize on connect and per message or subscription; check `Origin`; cap message size and rate; GraphQL: introspection off in production unless needed, depth and batch limits, field-level authorization. Evidence: a connection from another origin and an over-deep query are refused.
- 67. Service-to-service transport: internal service traffic uses TLS or mTLS, or a documented and justified local boundary. Evidence: the deployed configuration is observed.

### Data and privacy
- 42. Privacy (GDPR, PDPL or the applicable law): collect the minimum; document where personal data is stored, who accesses it and retention; keep it out of logs, errors, analytics and AI prompts; support correction and deletion; flag legal and cross-border questions for a specialist. Evidence: data inventory; retention and deletion tests; legal scope assessed.
- 43. Cryptography: encrypt sensitive data and backups; keys in a KMS or secret manager, separate per environment and purpose, key version stored with the ciphertext; high-level vetted library that manages nonces (libsodium, Tink, KMS envelope), authenticated encryption; no MD5, SHA-1 or ECB; constant-time comparison; CSPRNG for tokens and codes, never `Math.random` or time. Evidence: algorithms and key custody reviewed; tampered ciphertext is rejected.
- 44. Backups: daily, automatic, encrypted, stored separately under different credentials. Evidence: an actual restore on staging with timestamp, integrity and time and data loss (RTO/RPO) recorded.
- 46. Storage: buckets private by default; short-lived signed URLs after an authorization check. Evidence: anonymous read and listing are refused.
- 8. Logging: log failed logins, password and email changes, admin, privilege and payment actions and permission denials with user ID, time, IP; never secrets, tokens or unneeded personal data; strip line breaks from logged input; alert on repeated failures. Evidence: a synthetic suspicious event raises an alert and logs no secret.

### Infrastructure, supply chain, accounts
- 47. Infrastructure: DB, admin panels and internal ports not internet-exposed; network segmentation; no default passwords; SSH keys; least-privilege cloud roles; containers: minimal pinned images, non-root, no secrets in layers. Evidence: the ports are unreachable from the internet.
- 48. Owner accounts: inventory accounts and tokens (scope, expiry, never values); flag over-scoped or non-expiring tokens; remind the owner to enable MFA on GitHub, hosting, DB, registrar, payment gateway, email. Evidence: accounts, token scopes and MFA reviewed.
- 49. DNS and email: list DNS records pointing to unused services (subdomain takeover); SPF, DKIM, DMARC; registrar lock and auto-renewal. Evidence: DNS records reviewed; SPF, DKIM and DMARC present.
- 21. Vulnerable dependencies: `npm audit` or equivalent; propose fixes by real exposure; update after approval; supported runtime and framework versions. Evidence: audit output; build and tests after the upgrade.
- 22. Unused packages: identify and propose; remove after approval. Evidence: build and runtime verified after removal.
- 50. Supply chain: before adding a package confirm the exact name exists on the official registry, is maintained and licensed (AI-suggested names may be invented); lockfile committed; `npm ci` in builds; review install scripts; scoped names and pinned registry for internal packages. Evidence: lockfile diff and install scripts reviewed; the package name confirmed on the registry.
- 51. CI/CD: protected main branch with required checks; secrets in the secret store; least-privilege `permissions:` per workflow; third-party actions pinned to a full commit SHA; no secrets to fork PRs; no `pull_request_target` or `workflow_run` job running PR code; untrusted event fields never interpolated into `run:`; secret and vulnerability scan on every push; release evidence matches the exact reviewed commit SHA. Evidence: workflow files reviewed for SHA pins, permissions and fork handling; branch, commit, PR and checks match.
- 73. Artifact provenance `[if]`: signed or checksummed build artifacts and an SBOM when a client or regulator requires them. Evidence: the signature or checksum is verified, or the absence is justified.

### AI, agents, mobile, native
- 55. AI features `[if]`: model input, output, retrieved docs and memory are untrusted; never execute output as SQL, commands or HTML without validation and encoding; minimum tools and permissions; human approval before side effects; no secrets or unneeded customer data in prompts or system prompts; user permissions before retrieval; only authorised sources write to the knowledge base; cost and request caps. Evidence: a document with hidden instructions causes no action; a costly or destructive tool call waits for approval.
- 56. Agents, MCP, skills: review source, code and permissions of any skill, plugin or MCP server before proposing it and whenever its description, schema or version changes; no secrets in agent config, tool output, prompts, logs or telemetry; minimum file and network permissions; enforce limits with host permissions, hooks and sandbox (a prompt is not access control); review AI-generated code, especially auth and payments. Evidence: effective permissions, escape paths and hook failure handling tested; a review record before install.
- 74. Agent teams `[if]`: disjoint file ownership, reviewers read-only, nobody approves their own work, the lead signs off. Evidence: the ownership list and the review record.
- 57. Mobile `[if]`: no secrets in the app; important checks on the server; tokens in Keychain or Keystore; TLS validation never disabled; validate deep links; WebViews load trusted origins only, no native bridge to untrusted content; minimum device permissions. Evidence: package analysis finds no secret.
- 62. Memory safety `[if]` (C, C++, unsafe Rust): prefer a memory-safe language for new code; else hardening flags, sanitizers in tests, fuzzed parsers, bounds-checked APIs. Evidence: sanitizer and fuzzing runs.

### Assurance
- 64. Threat model `[if]`: before coding a feature touching identity, personal data, money or permissions, list assets, actors, entry points, trust boundaries and abuse cases; map each to a control; raise design gaps. Evidence: the written model with each abuse case mapped to a control.
- 58. Security tests: a denied-case test per important protection in CI on every change; static analysis plus secret and dependency scanning. Evidence: CI job names and logs on the reviewed commit.
- 59. Incident plan: isolate, revoke sessions, rotate keys, locate logs and backups, notify as the law requires, recover; `security.txt` or a reporting contact. Evidence: the runbook; a tabletop or test.
- 26. Full review: attacker-perspective review of auth, authorization, inputs, secrets, config and dependencies, ranked by severity.
- 27. Test every control; report per section 6.

## 3. Vulnerability index (name → controls)

The proof for each is the evidence of the listed controls.

- IDOR / BOLA → 3, 28, 29
- Privilege escalation, broken function-level authorization → 9, 29
- Excess privilege, missing segregation of duties → 66, 72
- Cross-tenant leakage → 28, 53
- Mass assignment, excessive data exposure → 29
- Improper input validation → 6
- SQL / NoSQL / LDAP injection → 10
- XSS → 7, 14
- CSRF → 15, 16
- SSRF, metadata theft → 34
- Command, code, template injection → 35
- Path traversal, zip slip → 35, 36
- XXE, deserialization, prototype pollution → 36
- File upload, web shell, CSV injection → 18
- Open redirect → 37
- Clickjacking, MIME sniffing → 14
- CORS misconfiguration → 13
- Host header injection, reset poisoning, request smuggling → 17, 63
- Cache poisoning and deception → 53, 63
- Third-party script compromise → 52
- WebSocket hijacking, GraphQL abuse → 54
- Brute force, credential stuffing, OTP abuse → 12, 30, 60, 65, E5
- Bot signups, form spam → 12, 65
- Account enumeration → 31
- Session fixation, hijacking → 1, 4, 15
- Weak password storage → 5
- Weak reset or OTP flow → 17
- JWT forgery, token replay → 32
- OAuth abuse, account-linking takeover → 33, 61
- Races, double spend, webhook replay → 38, 41, E3
- Price tampering, payment bypass → 19
- Financial state corruption (stale writer, duplicate capture, ledger drift) → 68, 69, 70, 71
- Business logic abuse → 39, E2
- DoS, ReDoS, cost abuse → 12, 40
- Leaked secrets → 2, 11, 24, 25
- Exposed files → 23
- Debug mode, verbose errors → 20
- Open buckets → 46
- Exposed DB or admin panel → 47
- Internal traffic interception → 4, 67
- Environment mix-up → 45
- Subdomain takeover, email spoofing → 49
- Owner account takeover → 48
- Missing TLS → 4
- Weak cryptography → 43
- Data loss, ransomware → 44
- Dependency attacks → 21, 50
- CI/CD compromise, tampered artifacts → 51, 73
- Logging gaps, log injection → 8, 42
- Fail-open errors → 20, and the fail-closed rule in `instructions.md` (section 3, rule 3)
- Prompt injection, unsafe model output, excessive agency → 55
- Malicious skills or MCP servers → 56
- Mobile app weaknesses → 57
- Memory corruption → 62
- Insecure design → 64

## 4. Performance (P1–P31)

Measure first: no optimisation without before and after numbers. Security wins over speed (refs in brackets). A new service, package or cost is proposed with the measured need and the trade-off and waits for approval. Not part of the security launch gate.

- P1. Skeleton screens: content-shaped placeholder while loading; no real-looking fake data.
- P2. Images: WebP or AVIF with fallback; explicit width and height.
- P3. Lazy-load off-screen images and iframes; never the above-the-fold image.
- P4. Long lists `[if]`: render visible rows only.
- P5. Re-renders: memoise only where a profiler shows the problem.
- P6. Optimistic UI: low-risk actions only, roll back on failure; never payments, bookings, stock, permissions [19, 38, 39].
- P7. Stream AI responses `[if]`: output stays untrusted and encoded; cost caps on [7, 40, 55].
- P8. Debounce search ~300 ms; cancel stale requests; server rate limits remain [12].
- P9. Code splitting: each route loads only its own code.
- P10. Lean bundle: analyse it; import single functions; package removal follows 22.
- P11. Third-party scripts: `async` or `defer`, after the page [52].
- P12. Self-hosted fonts: WOFF2, `font-display: swap`, only used weights and subsets, licence permitting.
- P13. SSG for pages identical for everyone, SSR for dynamic; never static or cached per-user data [53].
- P14. CDN for static assets only; never authenticated or user-specific responses [53].
- P15. Compression: Brotli for static text, gzip otherwise; verify `Content-Encoding`.
- P16. Browser cache: long `max-age` + `immutable` only for content-hashed files; HTML and API revalidate [53].
- P17. Dedupe requests: one in-flight request per identical query; cache keys include user and tenant [28].
- P18. Pagination: cursor + limit with a server-enforced maximum [40].
- P19. Parallelise independent requests (`Promise.all`, `allSettled`); never dependent or ordered steps [38].
- P20. Timeouts on every external call (e.g. 5 s) with fallback or bounded retry with backoff; retried state changes need idempotency keys [38, 40].
- P21. Background jobs `[if]`: heavy work to a queue or worker that validates payload and authorization and handles retries and poison messages.
- P22. N+1: fetch related data in one query; check query count.
- P23. Indexes on `WHERE`, `JOIN`, `ORDER BY` columns of large tables; confirm with `EXPLAIN`; a production index is an approved, non-blocking migration.
- P24. No `SELECT *`; select needed columns [29].
- P25. Connection pooling sized to the DB limit; with RLS or session settings, no context leaks across pooled connections [3, 28].
- P26. Redis cache `[if]`: cache-aside with TTL, invalidate on write; keys carry tenant and user; no secrets or tokens; authenticated, not internet-exposed [28, 47, 53].
- P27. Functions in the DB's region; check data residency first [42].
- P28. Load balancing `[if]`: health checks; sessions and rate-limit counters in shared storage; trust forwarded headers only from the balancer [12, 15, 63].
- P29. Tracing `[if]`: OpenTelemetry end to end; no secrets, tokens or personal data in spans [8, 42].
- P30. Test key flows on Slow 4G with 4x CPU throttling or a low-end phone before launch.
- P31. Real-user data (web-vitals, Speed Insights, CrUX) within consent and privacy rules [42, 52].

## 5. Engineering requirements (E1–E6)

- E1. Trade-offs: for every major decision (architecture, DB, provider, new dependency or service) state options, choice and cost in a few lines before implementing.
- E2. Cash on delivery `[if]`: each COD order gets a risk score (order value, customer history, address quality, earlier refusals) deciding confirm, verify by OTP or call, or reject; order states (e.g. pending, confirmed, shipped, delivered or refused, returned) are an explicit server-enforced state machine, no skipped or repeated transition [38, 39].
- E3. Inventory `[if]`: reserve stock atomically at checkout with expiry; release on timeout or cancel; a concurrency test with more buyers than units shows no oversell [38].
- E4. Peak load test: before launch and known seasonal peaks, load-test staging at a stated multiple of expected peak; record throughput, error rate, p95 latency and the first component to fail.
- E5. Credential stuffing: login and OTP combine per-account and per-IP limits, breached-password rejection, MFA and bot protection [12, 30, 60, 65].
- E6. Release safety: backward-compatible migrations (expand, then contract), tested on a clean database and on pre-existing data; every deploy has a rollback path and a health check; watch errors right after deploy.

## 6. Launch review

1. Discover the architecture, deployment targets, data classes, assets, actors, trust boundaries, legal scope and existing controls.
2. Go through every control in section 2 in listed order; 26 and 27 last. Map each to the actual code, infrastructure and evidence, and give it one state.
3. Prioritise exploitable, high-impact gaps. Fix only within scope and authorized environments; ask before anything that needs owner authorization.
4. Run positive and negative tests on test or staging, verify at the actual commit, and get an independent review for security-critical changes.
5. Report one row per finding: control ID, finding, severity, affected files or asset, proof (redacted), fix applied, test method (expected vs observed), state, blocker, residual risk, approvals. End with counts per state, pending owner decisions and the domains NOT examined.
6. Record the audit date and scope. Never declare zero risk or zero vulnerabilities; a later change is new risk.

**Quick pre-publish check** (a minimum, one state each; not a full review): no secrets in the repo and `.env*` ignored (2, 11, 24); HTTPS with a valid auto-renewing certificate (4); server-side input validation (6); parameterized queries (10); output encoded and limited to needed fields (7, 29); rate limiting on auth endpoints (12); Argon2id or legacy bcrypt (5); server-verified bot protection on public forms (65); restrictive CORS and security headers (13, 14); directory listing and debug off (20, 23).

**Severity**, judged by what is exposed, who can exploit it and how many users or tenants are affected:
- Critical: unauthenticated access to data, money or admin functions, or an exposed active secret granting any of these.
- High: one user or tenant reaches another's data or privileges, or an authentication control can be bypassed.
- Medium: a missing defense-in-depth layer, or a weakness needing unlikely conditions.
- Low: hardening and hygiene.

Raise one level if all tenants or regulated personal data are in scope. For dependency CVEs use the published CVSS as input and check real exposure; do not compute CVSS for application-logic findings.

**Release rule:** recommend launch only if no Critical or High is open, no active secret is exposed, and every applicable security control is VERIFIED or NOT APPLICABLE with a reason. Any FAILED, PARTIAL, NOT RUN or BLOCKED = NO-GO. The owner may still launch with a recorded risk acceptance; it changes no state. Sections 4 and 5 are reported separately.

A checklist cannot prove security. Payments, sensitive personal data, government or regulated clients need a human specialist before launch; say so, never self-certify.

## 7. Sources (validate the revision at time of use)

- OWASP ASVS: https://owasp.org/www-project-application-security-verification-standard/
- OWASP Top 10:2025, API Security Top 10 2023, Top 10 for LLM Applications 2026: https://owasp.org/
- OWASP Cheat Sheets (Password Storage for control 5): https://cheatsheetseries.owasp.org/
- NIST SP 800-63B-4 (control 60): https://pages.nist.gov/800-63-4/
- NIST SSDF: https://csrc.nist.gov/Projects/ssdf
- CWE Top 25: https://cwe.mitre.org/top25/

Password-hashing and password-length values follow the OWASP and NIST sources above (checked 2026-12-09). Other numeric values are starting defaults. P1–P31 follow the topics of the guide "31 moves to make your app fast" by A. Gaoba (https://gaoba.vercel.app/resources/app-speed-31/resource_guide.pdf), reworded, with security cross-references added; the sources that guide cites were not re-checked one by one.
