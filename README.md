# PHP MongoDB JWT API — Dynamic REST API, Identity (FIDO2 / OIDC) & BaaS Platform

[![Live Demo](https://img.shields.io/badge/Live%20Demo-hotrogiaiphapso.info-4F46E5?logo=googlechrome&logoColor=white)](https://hotrogiaiphapso.info)
[![Free Cloud](https://img.shields.io/badge/Hosted%20Cloud-Free%20Forever-10B981)](https://hotrogiaiphapso.info/dashboard/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PHP](https://img.shields.io/badge/PHP-8.1%2B-777BB4?logo=php&logoColor=white)](https://www.php.net/)
[![MongoDB](https://img.shields.io/badge/MongoDB-7%20%2F%20Atlas-47A248?logo=mongodb&logoColor=white)](https://www.mongodb.com/)
[![FIDO2 & OIDC](https://img.shields.io/badge/Identity-FIDO2%20Passkeys%20%2B%20OIDC-0EA5E9)](https://hotrogiaiphapso.info/.well-known/openid-configuration)
[![Docker](https://img.shields.io/badge/Docker-GHCR%20Multi--Arch-2496ED?logo=docker&logoColor=white)](https://github.com/sinhsac/php-mongo-jwt-api/pkgs/container/php-mongo-jwt-api)
[![OpenAPI](https://img.shields.io/badge/OpenAPI-3.0-6BA539?logo=openapiinitiative&logoColor=white)](https://hotrogiaiphapso.info/docs)
[![Official SDKs](https://img.shields.io/badge/Official%20SDKs-TS%20%7C%20PHP%20%7C%20Py%20%7C%20Java-3178C6)](https://github.com/sinhsac/dynamic-api-sdk)

A lightweight, production-hardened **Dynamic REST API, Identity (WebAuthn/FIDO2 Passkeys + OAuth 2.0/OIDC SSO + Transaction Confirmation) & Backend-as-a-Service (BaaS)** platform built with **PHP 8.1+** and **MongoDB**. Spin up dynamic CRUD collections in seconds, enforce JSON schemas & Auto-TTL, issue domain-whitelisted Public API Keys for CORS-safe analytics & Headless CMS, authenticate users with passwordless Passkeys or OIDC SSO, verify sensitive transactions with FIDO2 Dynamic Linking & Decoupled CIBA Confirmations, publish anti-spam Hosted Forms, dispatch alerts across 7 Webhook channels, and defend your database with a pre-DB Anti-DDoS & GeoIP Demographics shield.

---

## Try It Free Now — Official Hosted Cloud (`hotrogiaiphapso.info`)

Don't want to set up PHP, Docker, or MongoDB yourself? **Use our official managed instance at [https://hotrogiaiphapso.info](https://hotrogiaiphapso.info) completely FREE** — no credit card required!

| Resource | Live Link |
| --- | --- |
| **Cloud Portal & Overview** | [https://hotrogiaiphapso.info](https://hotrogiaiphapso.info) |
| **Dashboard (Free Sign-Up)** | [https://hotrogiaiphapso.info/dashboard/](https://hotrogiaiphapso.info/dashboard/) |
| **Interactive API Docs (Scalar / OpenAPI 3.0)** | [https://hotrogiaiphapso.info/docs](https://hotrogiaiphapso.info/docs) |
| **OIDC Discovery & RS256 JWKS** | [/.well-known/openid-configuration](https://hotrogiaiphapso.info/.well-known/openid-configuration) · [/.well-known/jwks.json](https://hotrogiaiphapso.info/.well-known/jwks.json) |
| **Android Passkey Asset Links** | [/.well-known/assetlinks.json](https://hotrogiaiphapso.info/.well-known/assetlinks.json) |
| **Raw OpenAPI 3.0 YAML** | [https://hotrogiaiphapso.info/openapi.yaml](https://hotrogiaiphapso.info/openapi.yaml) |
| **Live Health & Plans API** | [https://hotrogiaiphapso.info/health](https://hotrogiaiphapso.info/health) · [https://hotrogiaiphapso.info/plans](https://hotrogiaiphapso.info/plans) |
| **Official SDKs (Client & Server)** | [TS/JS](https://github.com/sinhsac/dynamic-api-sdk) · [PHP](https://github.com/sinhsac/dynamic-api-php) · [Python](https://github.com/sinhsac/dynamic-api-python) · [Java](https://github.com/sinhsac/dynamic-api-java) |

### What's Included in the Free Forever Plan (`$0 / month`)

- **5,000** stored documents on MongoDB
- **25,000** public API requests / month (`sendBeacon`, `fetch`, batch ingest, `pixel.gif`, public read)
- **5** domain-whitelisted Public API Keys (SHA-256 hashed, instant rotation)
- **8** custom JSON schemas & anti-spam Hosted Forms (`/f/{slug}`)
- **3** multi-channel Webhooks (Telegram, Slack, Discord, Teams, Lark, Google Chat, Custom HTTP)
- **5** OAuth 2.0 / OIDC SSO Client Applications + unlimited **FIDO2 Passkeys**, **Step-Up Approvals**, and **Decoupled Confirmations**
- **2** isolated Workspaces / Projects
- Full **5-Layer Pre-DB Anti-DDoS & Anti-Spam Shield** enabled out of the box

> **Start in 30 seconds:** Open **[hotrogiaiphapso.info/dashboard](https://hotrogiaiphapso.info/dashboard/)**, create a free account, register a Passkey or generate an API key, and start shipping right away — or self-host the entire stack with a single Docker Compose command below.

---

## Live Demo & Screenshots

<p align="center">
  <a href="https://hotrogiaiphapso.info">
    <img src="docs/screenshots/01-landing-hero.png" alt="Dynamic API Platform — Live Hosted Portal at hotrogiaiphapso.info" width="100%" />
  </a>
</p>

| Free Forever Plan & Transparent Quotas | Interactive OpenAPI 3.0 Docs (`/docs`) |
| :---: | :---: |
| ![Free Tier & Plans](docs/screenshots/02-free-tier-plans.png) | ![Interactive API Docs](docs/screenshots/03-interactive-docs.png) |
| **User & Admin Dashboard UI (`/dashboard/`)** | **5-Layer Security & Anti-DDoS Shield** |
| ![Dashboard UI](docs/screenshots/04-dashboard-ui.png) | ![Security Shield](docs/screenshots/05-security-shield.png) |

---

## Key Features

### Identity, Passkeys & FIDO2 Transaction Security
- **WebAuthn / FIDO2 Passkeys + Android Credential Manager**
  - Passwordless sign-in and multi-device passkey management (Face ID, Touch ID, Windows Hello, YubiKey, Android Passkeys).
  - Built-in Digital Asset Links (`/.well-known/assetlinks.json`) and native Android `android:apk-key-hash:` origin verification.
- **Standards-Compliant OAuth 2.0 & OpenID Connect (OIDC) SSO Identity Provider**
  - Auto-published OIDC Discovery (`/.well-known/openid-configuration`) and rotating RS256 JWKS (`/.well-known/jwks.json`).
  - Authorization Code Flow with mandatory **PKCE `S256`** (RFC 6749 / RFC 7636), Refresh Token Rotation with reuse detection, Client Credentials grant, `/oauth/userinfo`, Token Revocation (RFC 7009), and Introspection (RFC 7662).
  - Hosted OAuth Consent Screen (`/oauth/authorize`), developer OAuth Apps CRUD (`/oauth/clients`), and user connected-app consent revocation (`/oauth/consents`).
- **FIDO2 Step-Up Transaction Approval API (Dynamic Linking)**
  - 2-step `HTTP 401 -> Biometric Sign -> Retry -> HTTP 200` guard (`POST /approvals/execute`) with single-use WebAuthn challenges cryptographically bound to the canonical transaction `payload_hash` (SHA-256), plus approval audit history (`GET /approvals`).
- **Decoupled Out-of-Band FIDO2 Confirmation API (CIBA / Smart-Confirm)**
  - Push out-of-band confirmations (`POST /confirmations`) with `confirmation_type`, `acr_values`, TTL, and callback configuration (`PATCH`/`POST`/`PUT` with `none` | `bearer` | `basic` | `api_key` auth & custom headers).
  - Mobile apps poll `GET /confirmations/pending` and resolve via `POST /confirmations/{id}/confirm` (401/sign cycle) or `/decline`; terminal states (`CONFIRMED`, `USER_DECLINED`, `FAILED`, `SYSTEM_DECLINED`) immediately trigger SSRF-hardened signed HTTP callbacks.

### Dynamic API, Public Analytics & Headless CMS
- **Dynamic CRUD, Optional Strict Schema & Auto-TTL**
  - Store and query arbitrary JSON documents immediately via `/data/{schema}` with full-text search (`?q=`), range filters (`?range=`, `?from=`, `?to=`), field projection (`?fields=`), bulk import, and bulk delete.
  - Define optional JSON schemas via `/schemas` to enforce field types, required attributes, and automatic TTL expiration.
- **Google Analytics-Style Public API (Zero CORS Headaches)**
  - Issue scoped API Keys (`ak_...`, SHA-256 hashed, shown once on creation) with **domain whitelisting** (`example.com`, `*.example.com`, `localhost`), optional schema restrictions, and `hidden_fields` stripping (with blind-oracle protection).
  - Supports `navigator.sendBeacon` (`/public/collect`), 50-event batch ingestion (`/public/batch`), public Headless CMS reads (`/public/data/{schema}`), and a zero-JS 1x1 tracking pixel (`/public/pixel.gif`).
- **Hosted Public Forms & 7-Channel Webhooks**
  - Auto-generate shareable anti-spam public forms at `/f/{slug}` backed by `/public/forms/{slug}` from any Schema.
  - Built-in webhook presets for **Telegram, Slack, Discord, Microsoft Teams, Lark (Feishu), Google Chat**, and **Generic HTTP** (`POST`/`PUT`/`PATCH`) with encrypted secrets, custom masked headers, `{{variable}}` payload templates, multi-event triggers (`document.created`, `document.updated`, `document.deleted`), SSRF DNS-pinning (`CURLOPT_RESOLVE`), delivery logs, and one-click test firing.
- **Multi-Project Workspaces & Self-Service SaaS Quotas**
  - Isolate collections, API keys, schemas, webhooks, and analytics under projects (`X-Project-Id`).
  - Zero-DB monthly local quota tracking, configurable plans (`/plans`), and single-pending-request upgrade workflow with self-service plan switching (`PUT /plan-requests/{id}`) and cancellation (`DELETE /plan-requests/{id}`).

### Edge Security, GeoIP Demographics & Admin Suite
- **5-Layer Pre-DB Anti-DDoS & Anti-Spam Shield**
  - Runs **before** touching MongoDB: `<1 ms` IP banlist, global & per-key sliding-window rate limiting, progressive strike auto-ban, Under Attack Mode, distributed per-account brute-force lockout, right-to-left `X-Forwarded-For` proxy parsing, purpose-bound wave-warped GD PNG CAPTCHA + SHA-256 Proof-of-Work + Honeypot + disposable email filter, NoSQL `$` operator sanitization, and strict CSP/HSTS headers.
  - Full JWT session lifecycle with server-side token revocation (`jti` + same-second user-level invalidation with `exempt_jti`) and live owner status verification across JWT, Public API Keys, and Hosted Forms.
- **Security & DDoS Demographics + IP Geolocation**
  - Real-time IP geolocation enrichment (Country, City, ASN/ISP) and attack demographics analytics (`/admin/security/demographics`) tracking top attacking countries, ASNs, attack vectors, timelines, and repeat offenders.
- **Admin Suite, Transactional Mailer & Bilingual Web UI**
  - First registered user automatically receives the **`admin`** role.
  - Manage users, invite codes, plan requests, security rules/IP bans, SMTP TLS/SSL + DKIM RSA-SHA256 signing, live DNS deliverability checks (SPF/DMARC/DKIM/MX), sanitized bilingual email templates, and mail logs.
  - Unified bilingual (EN/VI) Light/Dark **Dashboard UI** (`/dashboard/`), Landing Page (`/`), Interactive Scalar API Docs (`/docs`), OAuth Consent UI (`/oauth/authorize`), and Hosted Form UI (`/f/{slug}`).

---

## Quick Demo Usage (Free Cloud or Self-Hosted)

Test directly against the free cloud at **`https://hotrogiaiphapso.info`** (or replace `API_BASE` with your self-hosted domain):

### 1. Create a Domain-Whitelisted API Key

```bash
API_BASE="https://hotrogiaiphapso.info"

curl -X POST "$API_BASE/api-keys" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "My Website",
    "allowed_domains": ["example.com", "*.example.com", "localhost"],
    "allowed_schemas": ["pageviews", "events"],
    "scopes": ["collect", "read"]
  }'
```

> The full key (`ak_...`) is returned **only once** upon creation — store it securely.

### 2. Send Events from Any Browser (`sendBeacon` / `fetch`)

```js
const API_BASE = 'https://hotrogiaiphapso.info'; // or your self-hosted URL
const API_KEY  = 'ak_your_key_here';

function track(schema, data) {
  const payload = { schema, data, beacon: true };
  if (navigator.sendBeacon) {
    const blob = new Blob([JSON.stringify(payload)], { type: 'application/json' });
    navigator.sendBeacon(`${API_BASE}/public/collect?api_key=${API_KEY}`, blob);
  } else {
    fetch(`${API_BASE}/public/collect?api_key=${API_KEY}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-API-Key': API_KEY },
      body: JSON.stringify(payload),
      mode: 'cors',
      keepalive: true
    }).catch(() => {});
  }
}

track('pageviews', { path: location.pathname, title: document.title });
track('events', { name: 'signup_click', plan: 'free' });
```

### 3. OAuth 2.0 / OIDC Discovery & Decoupled FIDO2 Confirmation

```bash
# Discover OIDC endpoints & RS256 JWKS
curl -s "$API_BASE/.well-known/openid-configuration" | jq '{issuer, authorization_endpoint, token_endpoint, jwks_uri}'

# Push a decoupled FIDO2 confirmation with PATCH callback
curl -X POST "$API_BASE/confirmations" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "confirmation_id": "tx_2026_0001",
    "confirmation_type": "TRANSACTION_SIGNING",
    "acr_values": "urn:fido2:biometric",
    "title": "Approve Wire Transfer",
    "message": "Transfer 2,500,000 VND to Acme Corp",
    "data": { "amount": 2500000, "currency": "VND" },
    "expires_in": 180,
    "callback": {
      "url": "https://merchant.example.com/webhooks/fido2-result",
      "method": "PATCH",
      "auth": { "type": "bearer", "token": "your_callback_secret" }
    }
  }'
```

### 4. Zero-JS 1x1 Tracking Pixel

```html
<img src="https://hotrogiaiphapso.info/public/pixel.gif?api_key=ak_xxx&schema=pageviews&t=Pricing"
     width="1" height="1" alt="" style="display:none" />
```

---

## Self-Hosting Guide

### Option A: Docker & Docker Compose (Recommended — No Source Clone Needed)

Pre-built multi-architecture images (`linux/amd64`, `linux/arm64`) are automatically published to **GitHub Container Registry**:
`ghcr.io/sinhsac/php-mongo-jwt-api:latest`

#### 1. Full Stack with Bundled MongoDB 7 (`docker-compose.yml` only)

No need to clone the repository — download only `docker-compose.yml` and `.env.example`:

```bash
mkdir -p dynamic-api && cd dynamic-api

# Download standalone compose file & env template
curl -fsSLO https://raw.githubusercontent.com/sinhsac/php-mongo-jwt-api/main/docker-compose.yml
curl -fsSL https://raw.githubusercontent.com/sinhsac/php-mongo-jwt-api/main/.env.example -o .env

# Set a strong JWT_SECRET (generate with: openssl rand -hex 32) and MONGO_ROOT_PASSWORD
nano .env

# Pull the pre-built image & start API + MongoDB 7 (indexes are auto-initialized!)
docker compose up -d
```

Open **`http://localhost:8080/dashboard/`** (the first account you register automatically becomes **`admin`**) and **`http://localhost:8080/docs`** for Interactive API Docs.

#### 2. One-Command `docker run` (With MongoDB Atlas / External MongoDB)

```bash
docker run -d --name dynamic-api \
  --restart unless-stopped \
  -p 8080:80 \
  -e MONGODB_URI="mongodb+srv://<username>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority" \
  -e MONGODB_DB="dynamic_api" \
  -e JWT_SECRET="$(openssl rand -hex 32)" \
  -e APP_URL="https://api.yourdomain.com" \
  -v dynamic_api_storage:/var/www/html/storage \
  ghcr.io/sinhsac/php-mongo-jwt-api:latest
```

#### Optional Docker Compose Profiles
`docker-compose.yml` is completely self-contained and includes optional services (disabled by default so they use zero RAM unless enabled):

| Profile | Service | Command | Purpose |
| --- | --- | --- | --- |
| `https` | **Caddy 2** (`80/443`) | `docker compose --profile https up -d` | Automatic Let's Encrypt HTTPS reverse proxy using `DOMAIN` in `.env` |
| `tools` | **Mongo Express** (`127.0.0.1:8081`) | `docker compose --profile tools up -d` | Web UI to inspect MongoDB collections locally |
| `mail` | **Mailpit** (`127.0.0.1:8025`) | `docker compose --profile mail up -d` | Local SMTP trap (`mailpit:1025`) to test invite & alert emails |

#### Build Image Locally from Source (Contributors)
```bash
git clone https://github.com/sinhsac/php-mongo-jwt-api.git
cd php-mongo-jwt-api
docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build
```

---

### Option B: Bare-Metal / Shared Hosting (Apache + PHP)

#### Requirements

- **PHP** `>= 8.1` with extensions: `mongodb`, `json`, `mbstring`, `openssl`, `gd` (recommended for PNG CAPTCHA), `curl`
- **Apache2** with `mod_rewrite`, `mod_headers`, and `AllowOverride All` (or Nginx with equivalent front-controller rewrite)
- **Composer**
- **MongoDB** 6/7 or **MongoDB Atlas**

#### Installation

```bash
# 1. Clone the repository
git clone https://github.com/sinhsac/php-mongo-jwt-api.git
cd php-mongo-jwt-api

# 2. Install PHP dependencies
composer install --no-dev --optimize-autoloader

# 3. Create configuration file (recommended: config.inc.php)
cp config.inc.php.example config.inc.php
nano config.inc.php

# 4. Initialize recommended MongoDB indexes
php scripts/init_indexes.php
```

#### Configuration (`config.inc.php`)

`config.inc.php` is the primary configuration file (`.env` is also supported as an optional override):

```php
<?php
return [
    'mongodb_uri'     => 'mongodb+srv://<username>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority',
    'mongodb_db'      => 'dynamic_api',
    'jwt_secret'      => 'replace-with-at-least-32-random-bytes', // openssl rand -hex 32
    'jwt_exp'         => 86400,
    'app_url'         => 'https://api.yourdomain.com',
    'allowed_hosts'   => ['api.yourdomain.com'],
    'trusted_proxies' => [], // e.g. ['127.0.0.1'] when behind Nginx/Cloudflare
    'base_path'       => '', // e.g. '/api' when deployed in a subdirectory
    'app_env'         => 'production',
    'app_debug'       => false,
];
```

#### Apache Deployment Example (Root or Subdirectory)

```apache
Alias /api /var/www/php-mongo-jwt-api/public
<Directory /var/www/php-mongo-jwt-api/public>
    AllowOverride All
    Require all granted
</Directory>
```

Set `'base_path' => '/api'` in `config.inc.php` (leave empty `''` for root domain deployment) and reload Apache.

---

## API Endpoints Overview

Explore and test every endpoint live at **[https://hotrogiaiphapso.info/docs](https://hotrogiaiphapso.info/docs)**.

### Public, SEO & Well-Known Discovery

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/` | None | Landing page (HTML) or JSON service info |
| `GET` | `/health`, `/plans` | None | Health check & live subscription/quota plans |
| `GET` | `/docs`, `/openapi.yaml` | None | Interactive Scalar API Docs & OpenAPI 3.0 spec |
| `GET` | `/.well-known/openid-configuration` | None | OpenID Connect Discovery metadata |
| `GET` | `/.well-known/jwks.json` | None | Public RS256 JSON Web Key Set for OIDC ID/Access tokens |
| `GET` | `/.well-known/assetlinks.json` | None | Android Digital Asset Links for native Passkeys |
| `GET` | `/f/{slug}` | None | Hosted public anti-spam form page |
| `POST` | `/public/collect`, `/public/batch` | API Key | Ingest single event or up to 50 batched events |
| `GET` / `POST` | `/public/data/{schema}` | API Key | Scoped Headless CMS read or write documents |
| `GET` | `/public/data/{schema}/{id}` | API Key | Read single public document by ID |
| `GET` | `/public/pixel.gif` | API Key | 1x1 transparent GIF tracking pixel |
| `GET` / `POST` | `/public/forms/{slug}` | None | Fetch form schema + challenge / submit public form |

### Authentication, Passkeys & FIDO2 Transaction Signing

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/auth/challenge` | None | Anti-bot PNG CAPTCHA + SHA-256 PoW challenge |
| `POST` | `/register`, `/login` | None | Register account or sign in for JWT |
| `POST` | `/logout` | JWT | Revoke current JWT server-side (`jti`) |
| `GET` | `/me` | JWT | Current user profile, plan & real-time quota summary |
| `POST` | `/me/password` | JWT | Change password & invalidate all other sessions |
| `POST` | `/auth/passkeys/login/options`, `/verify` | None | Passwordless WebAuthn/FIDO2 Passkey sign-in |
| `GET` / `POST` | `/auth/passkeys`, `/register/options`, `/verify` | JWT | List & register FIDO2 Passkeys (Web & Android) |
| `PATCH` / `DELETE` | `/auth/passkeys/{id}` | JWT | Rename or revoke a registered Passkey |
| `POST` / `GET` | `/approvals/execute`, `/approvals` | JWT | FIDO2 Step-Up transaction approval (401 `payload_hash` → sign → 200) & history |
| `POST` / `GET` | `/confirmations`, `/confirmations/pending` | JWT | Push decoupled out-of-band FIDO2 confirmations & poll pending queue |
| `GET` / `POST` | `/confirmations/{id}`, `/confirm`, `/decline` | JWT | Inspect status, sign (`401`/verify) or decline + trigger `PATCH` callback |

### OAuth 2.0 & OpenID Connect (OIDC) SSO

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/oauth/authorize` | Session | Hosted OAuth 2.0 / OIDC Authorization & Consent UI |
| `GET` / `POST` | `/oauth/authorize/context`, `/approve`, `/deny` | JWT | Consent screen context, approve & deny actions |
| `POST` | `/oauth/token` | Client | Exchange Auth Code (+ PKCE `S256`), Refresh Token, or Client Credentials |
| `GET` / `POST` | `/oauth/userinfo` | Bearer | OIDC UserInfo claims (`sub`, `preferred_username`, `email`, `plan`) |
| `POST` | `/oauth/revoke`, `/oauth/introspect` | Client | RFC 7009 Token Revocation & RFC 7662 Token Introspection |
| `GET` / `POST` / `PUT` / `DELETE` | `/oauth/clients`, `/oauth/clients/{id}`, `/rotate` | JWT | Manage developer OAuth 2.0 applications & rotate secrets |
| `GET` / `DELETE` | `/oauth/consents`, `/oauth/consents/{client_id}` | JWT | View & revoke authorized third-party SSO apps |

### Projects, Schemas, Data, Keys, Webhooks & Plans (JWT)

| Method | Path | Description |
| --- | --- | --- |
| `GET` / `POST` / `DELETE` | `/projects`, `/projects/{slug}` | Manage isolated project workspaces |
| `GET` / `POST` / `PUT` / `DELETE` | `/schemas`, `/schemas/{name}` | Manage JSON schemas, strict validation, Auto-TTL & Hosted Forms |
| `GET` / `POST` / `PUT` / `PATCH` / `DELETE` | `/data/{schema}`, `/data/{schema}/{id}` | Full document CRUD with search, ranges & projections |
| `POST` | `/data/{schema}/bulk-import`, `bulk-delete` | Bulk import & bulk delete documents |
| `GET` / `POST` / `PUT` / `DELETE` | `/api-keys`, `/api-keys/{id}`, `/rotate` | Manage & rotate scoped Public API Keys |
| `GET` / `POST` / `PUT` / `DELETE` | `/webhooks`, `/webhooks/{id}`, `/test`, `/deliveries` | Manage 7-channel Webhooks, custom headers/templates & delivery logs |
| `GET` | `/dashboard/summary`, `/analytics/overview`, `/events/recent` | Dashboard KPIs, cached analytics & live event stream |
| `GET` / `POST` / `PUT` / `DELETE` | `/plan-requests/mine`, `/plan-requests`, `/plan-requests/{id}` | Submit, switch/edit, or cancel your pending plan upgrade request |

### Admin Endpoints (Admin JWT)

| Path Prefix | Capabilities |
| --- | --- |
| `/admin/users` | List, update roles/plans/status, or delete users (with instant cache & session revocation) |
| `/admin/invites` | Generate, email, and revoke registration invite codes |
| `/admin/plan-requests` | Approve or reject user plan upgrade requests with automatic activation emails |
| `/admin/mail/*` | SMTP config, live DNS check (SPF/DMARC/DKIM/MX), test send, bilingual templates, mail logs |
| `/admin/security`, `/admin/security/demographics` | Security logs, IP Geolocation & Attack Demographics analytics, IP bans, shield settings |
| `/admin/stats`, `/admin/plans` | System-wide metrics and dynamic plan pricing/quota configuration |

---

## Project Structure

```text
php-mongo-jwt-api/
├── Dockerfile                   # Multi-stage PHP 8.3 + Apache + ext-mongodb + GD + OPcache
├── docker-compose.yml           # Standalone stack: API + MongoDB 7 + optional Caddy/Mongo Express/Mailpit
├── docker-compose.build.yml     # Local build override for contributors
├── docker/                      # Apache vhost, security conf, PHP production ini, Caddyfile, entrypoint.sh
├── .github/workflows/           # CI/CD: PHP lint, Compose smoke-test, multi-arch GHCR publish
├── config.inc.php.example       # Primary bare-metal config template
├── .env.example                 # Docker & environment variable template
├── composer.json                # Dependencies (mongodb/mongodb, firebase/php-jwt, phpdotenv)
├── openapi.yaml                 # Complete OpenAPI 3.0 specification
├── docs/screenshots/            # Live UI screenshots
├── scripts/
│   └── init_indexes.php         # MongoDB index setup script (users, data, passkeys, oauth, approvals, confirmations)
├── public/
│   ├── index.php                # Front controller & router
│   ├── .htaccess                # Apache rewrite rules, LimitRequestBody & CSP/HSTS headers
│   ├── landing.html             # Public bilingual SSR-enhanced landing page
│   ├── docs.html                # Interactive Scalar OpenAPI documentation viewer
│   ├── oauth.html               # Hosted OAuth 2.0 / OIDC SSO Consent UI
│   ├── form.html                # Hosted public anti-spam form renderer
│   ├── i18n.js                  # Shared localization dictionary (EN/VI)
│   └── dashboard/               # Mobile-friendly User & Admin Dashboard UI
└── src/
    ├── Config.php               # Config loader (config.inc.php + .env + safe canonical appUrl)
    ├── Database.php             # MongoDB connection & typed collections
    ├── Response.php             # Standardized JSON & strict scheme-aware CORS helper
    ├── Auth/
    │   ├── JwtService.php       # HS256 JWT encode/decode
    │   ├── OidcKeyService.php   # RS256 OIDC key generation, persistence & JWKS export
    │   └── WebAuthnService.php  # FIDO2/WebAuthn CBOR/COSE verification & Android apk-key-hash support
    ├── Controllers/             # Auth, Passkey, OAuth, Approval, Confirmation, Data, Schema, ApiKey, Project, Form, Webhook, Analytics, PlanRequest, Invite, Mail, Admin
    ├── Security/                # RateLimiter, TokenRevocation, SpamGuard, SecurityHeaders, InputSanitizer, ClientIp, SecurityLogger, GeoIpService, SecurityDemographics, SettingsStore
    └── Services/                # SchemaValidator, WebhookService, QuotaService, MailerService, EmailTemplateService, SeoService
```

---

## Related Projects

- **[dynamic-api-sdk](https://github.com/sinhsac/dynamic-api-sdk)** — Official TypeScript / JavaScript SDK (Browser CDN & Node.js, 0 dependencies).
- **[dynamic-api-php](https://github.com/sinhsac/dynamic-api-php)** — Official PHP 8.1+ Composer SDK (Laravel, Symfony, WordPress).
- **[dynamic-api-python](https://github.com/sinhsac/dynamic-api-python)** — Official Python 3.10+ SDK (FastAPI, Django, scripts).
- **[dynamic-api-java](https://github.com/sinhsac/dynamic-api-java)** — Official Java 11+ SDK (Spring Boot, Maven, Gradle).
- **[antigravity-web-portal](https://github.com/sinhsac/antigravity-web-portal)** — Self-hosted web portal for Antigravity CLI (`agy`) using `php-mongo-jwt-api` for admin-only JWT authentication and conversation cloud sync.

---

## License

Released under the [MIT License](LICENSE).
