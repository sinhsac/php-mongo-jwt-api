# PHP MongoDB JWT API — Dynamic REST API Platform & BaaS

[![Live Demo](https://img.shields.io/badge/Live%20Demo-hotrogiaiphapso.info-4F46E5?logo=googlechrome&logoColor=white)](https://hotrogiaiphapso.info)
[![Free Cloud](https://img.shields.io/badge/Hosted%20Cloud-Free%20Forever-10B981)](https://hotrogiaiphapso.info/dashboard/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PHP](https://img.shields.io/badge/PHP-8.1%2B-777BB4?logo=php&logoColor=white)](https://www.php.net/)
[![MongoDB](https://img.shields.io/badge/MongoDB-7%20%2F%20Atlas-47A248?logo=mongodb&logoColor=white)](https://www.mongodb.com/)
[![Docker](https://img.shields.io/badge/Docker-GHCR%20Package-2496ED?logo=docker&logoColor=white)](https://github.com/sinhsac/php-mongo-jwt-api/pkgs/container/php-mongo-jwt-api)
[![OpenAPI](https://img.shields.io/badge/OpenAPI-3.0-6BA539?logo=openapiinitiative&logoColor=white)](https://hotrogiaiphapso.info/docs)
[![Official SDK](https://img.shields.io/badge/Official%20SDK-TypeScript%20%2F%20JS-3178C6?logo=typescript&logoColor=white)](https://github.com/sinhsac/dynamic-api-sdk)

A lightweight, production-hardened **Dynamic REST API Platform & Backend-as-a-Service (BaaS)** built with **PHP 8.1+** and **MongoDB Atlas**. Spin up dynamic CRUD collections in seconds, enforce optional JSON schemas, issue domain-whitelisted Public API Keys for CORS-safe analytics & headless CMS, publish hosted forms, send Telegram/Webhook alerts, and manage everything from a modern mobile-friendly Dashboard UI.

---

## Try It Free Now — Official Hosted Cloud (`hotrogiaiphapso.info`)

Don't want to set up PHP, Apache, or MongoDB Atlas yourself? **Use our official managed instance at [https://hotrogiaiphapso.info](https://hotrogiaiphapso.info) completely FREE** — no credit card required!

| Resource | Live Link |
| --- | --- |
| **Cloud Portal & Overview** | [https://hotrogiaiphapso.info](https://hotrogiaiphapso.info) |
| **Dashboard (Free Sign-Up)** | [https://hotrogiaiphapso.info/dashboard/](https://hotrogiaiphapso.info/dashboard/) |
| **Interactive API Docs (Scalar / OpenAPI 3.0)** | [https://hotrogiaiphapso.info/docs](https://hotrogiaiphapso.info/docs) |
| **Raw OpenAPI 3.0 YAML** | [https://hotrogiaiphapso.info/openapi.yaml](https://hotrogiaiphapso.info/openapi.yaml) |
| **Live Health & Plans API** | [https://hotrogiaiphapso.info/health](https://hotrogiaiphapso.info/health) · [https://hotrogiaiphapso.info/plans](https://hotrogiaiphapso.info/plans) |
| **Official SDKs (Client & Server)** | [TS/JS](https://github.com/sinhsac/dynamic-api-sdk) · [PHP](https://github.com/sinhsac/dynamic-api-php) · [Python](https://github.com/sinhsac/dynamic-api-python) · [Java](https://github.com/sinhsac/dynamic-api-java) |

### What's Included in the Free Forever Plan (`$0 / month`)

- **5,000** stored documents on MongoDB Atlas
- **25,000** public API requests / month (`sendBeacon`, `fetch`, batch ingest, `pixel.gif`, public read)
- **5** domain-whitelisted Public API Keys (SHA-256 hashed, instant rotation)
- **8** custom JSON schemas & hosted public forms (`/f/{slug}`)
- **3** outbound Webhooks / real-time Telegram alerts
- **2** isolated Workspaces / Projects
- Full **5-Layer Anti-DDoS & Anti-Spam Shield** enabled out of the box

> **Start in 30 seconds:** Open **[hotrogiaiphapso.info/dashboard](https://hotrogiaiphapso.info/dashboard/)**, create a free account, generate an API key, and start storing data or collecting web analytics right away — or self-host the entire platform on your own server below.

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

- **Dynamic CRUD & Optional Schema Validation**
  - Store and query arbitrary JSON documents immediately via `/data/{schema}` with pagination, filtering, bulk import, and bulk delete.
  - Define optional validation schemas via `/schemas` to enforce field types, required attributes, and auto-TTL cleanup.
- **Multi-Project Isolation & Quotas**
  - Organize collections, API keys, webhooks, and analytics under isolated projects (`X-Project-Id`).
  - Built-in plan tiers (`/plans`), quota enforcement, and self-service upgrade requests (`/plan-requests`).
- **Google Analytics-Style Public API (Zero CORS Headaches)**
  - Issue scoped API Keys (`ak_...`, SHA-256 hashed, shown once on creation) with **domain whitelisting** (`example.com`, `*.example.com`, `localhost`) and optional schema restrictions.
  - Exact `Access-Control-Allow-Origin` reflection (never blind `*` on whitelisted origins).
  - Supports `navigator.sendBeacon` (`/public/collect`), batch ingestion (`/public/batch`), public read endpoints (`/public/data/{schema}` with hidden field sanitization), and a zero-JS 1x1 tracking pixel (`/public/pixel.gif`).
- **Hosted Public Forms, Webhooks & Telegram Alerts**
  - Shareable public forms at `/f/{slug}` backed by `/public/forms/{slug}` with built-in spam protection.
  - Outbound webhooks (`/webhooks`) & Telegram notifications with delivery logs and one-click test firing.
- **5-Layer Edge Security & Anti-DDoS Shield (Pre-Database)**
  - Runs **before** touching MongoDB: local `<1 ms` IP banlist, global & per-key sliding-window rate limiting, progressive strike-based auto-ban, SVG CAPTCHA + SHA-256 Proof-of-Work + Honeypot + disposable email filter, NoSQL `$` operator sanitization, and security audit logging.
  - Full JWT session lifecycle with server-side token revocation (`jti` + user-level invalidation on logout/password change) and live account status checks.
- **Admin Suite & Transactional Mailer**
  - First registered user automatically receives the **`admin`** role.
  - Manage users, invite codes, plan requests, security rules/IP bans, SMTP configuration, DNS checks, customizable email templates, and mail logs.
- **Built-in Web Interfaces & OpenAPI 3.0**
  - Landing Page (`/`), Interactive API Docs (`/docs`, `/openapi.yaml`), Hosted Form UI (`/f/{slug}`), and unified bilingual (EN/VI) Light/Dark **Dashboard UI** (`/dashboard/`).
  - Supports root or subdirectory deployment (e.g., `https://example.com/api`) via `base_path`.

---

## Quick Demo Usage (Using Free Cloud or Self-Hosted)

You can test these commands directly against the free cloud at **`https://hotrogiaiphapso.info`** (or replace `API_BASE` with your self-hosted domain):

### 1. Create a Domain-Whitelisted API Key

```bash
API_BASE="https://hotrogiaiphapso.info"

curl -X POST "$API_BASE/api-keys" \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "My Website",
    "allowed_domains": ["example.com", "*.example.com", "localhost"],
    "allowed_schemas": ["pageviews", "events"]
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

### 3. Zero-JS 1x1 Tracking Pixel

```html
<img src="https://hotrogiaiphapso.info/public/pixel.gif?api_key=ak_xxx&schema=pageviews&path=/pricing"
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

- **PHP** `>= 8.1` with extensions: `mongodb`, `json`, `mbstring`, `openssl`
- **Apache2** with `mod_rewrite` and `AllowOverride All` (or Nginx with equivalent front-controller rewrite)
- **Composer**
- **MongoDB** / **MongoDB Atlas**

### Installation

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

### Configuration (`config.inc.php`)

`config.inc.php` is the primary configuration file (`.env` is also supported as an optional override):

```php
<?php
return [
    'mongodb_uri' => 'mongodb+srv://<username>:<password>@<cluster>.mongodb.net/?retryWrites=true&w=majority',
    'mongodb_db'  => 'dynamic_api',
    'jwt_secret'  => 'replace-with-at-least-32-random-bytes', // openssl rand -hex 32
    'jwt_exp'     => 86400,
    'base_path'   => '',          // e.g. '/api' when deployed in a subdirectory
    'app_env'     => 'production',
    'app_debug'   => false,
];
```

### Apache Deployment Example (Root or Subdirectory)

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

### Public & Discovery

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/` | None | Landing page (HTML) or JSON service info |
| `GET` | `/health` | None | Health check |
| `GET` | `/docs`, `/openapi.yaml` | None | Interactive API Docs & OpenAPI 3.0 spec |
| `GET` | `/plans` | None | Available subscription/quota plans |
| `GET` | `/f/{slug}` | None | Hosted public form page |
| `POST` | `/public/collect` | API Key | Ingest a single event (`schema` + `data`) |
| `POST` | `/public/batch` | API Key | Batch ingest multiple events |
| `GET` / `POST` | `/public/data/{schema}` | API Key | Read (scoped) or write documents directly |
| `GET` | `/public/data/{schema}/{id}` | API Key | Read single public document by ID |
| `GET` | `/public/pixel.gif` | API Key | 1x1 transparent GIF tracking pixel |
| `GET` / `POST` | `/public/forms/{slug}` | None | Fetch form schema / submit public form |

### Authentication & Account (JWT)

| Method | Path | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/auth/challenge` | None | Anti-bot SVG CAPTCHA + SHA-256 PoW challenge |
| `POST` | `/register`, `/login` | None | Register account or sign in for JWT |
| `POST` | `/logout` | JWT | Revoke current JWT server-side |
| `GET` | `/me` | JWT | Current user profile & plan info |
| `POST` | `/me/password` | JWT | Change password & invalidate old sessions |

### Projects, Schemas, Data, Keys & Webhooks (JWT)

| Method | Path | Description |
| --- | --- | --- |
| `GET` / `POST` / `DELETE` | `/projects`, `/projects/{id}` | Manage isolated projects |
| `GET` / `POST` / `PUT` / `DELETE` | `/schemas`, `/schemas/{name}` | Manage optional JSON schemas |
| `GET` / `POST` / `PUT` / `PATCH` / `DELETE` | `/data/{schema}`, `/data/{schema}/{id}` | Full document CRUD |
| `POST` | `/data/{schema}/bulk-import`, `bulk-delete` | Bulk import & bulk delete documents |
| `GET` / `POST` / `PUT` / `DELETE` | `/api-keys`, `/api-keys/{id}`, `/api-keys/{id}/rotate` | Manage & rotate Public API Keys |
| `GET` / `POST` / `PUT` / `DELETE` | `/webhooks`, `/webhooks/{id}`, `/webhooks/{id}/test` | Manage & test outbound webhooks |
| `GET` | `/dashboard/summary`, `/analytics/overview`, `/events/recent` | Dashboard KPIs & analytics |
| `GET` / `POST` | `/plan-requests`, `/plan-requests/mine` | Submit & track plan upgrade requests |

### Admin Endpoints (Admin JWT)

| Path Prefix | Capabilities |
| --- | --- |
| `/admin/users` | List, update roles/plans/status, or delete users |
| `/admin/invites` | Generate, email, and revoke registration invites |
| `/admin/plan-requests` | Approve or reject user plan upgrade requests |
| `/admin/mail/*` | SMTP config, DNS check, test send, templates, mail logs |
| `/admin/security/*` | Security logs, IP bans, rate-limit & shield settings |
| `/admin/stats`, `/admin/plans` | System-wide metrics and plan definitions |

---

## Project Structure

```text
php-mongo-jwt-api/
├── Dockerfile                   # Multi-stage PHP 8.3 + Apache + ext-mongodb + GD + OPcache
├── docker-compose.yml           # Full stack: API + MongoDB 7 + optional Caddy/Mongo Express/Mailpit
├── docker/                      # Apache vhost, PHP production ini, Caddyfile, entrypoint.sh
├── .github/workflows/           # CI/CD: PHP lint, Compose smoke-test, multi-arch GHCR publish
├── config.inc.php.example       # Primary bare-metal config template
├── .env.example                 # Docker & environment variable template
├── composer.json                # Dependencies (mongodb/mongodb, firebase/php-jwt, phpdotenv)
├── openapi.yaml                 # OpenAPI 3.0 specification
├── docs/screenshots/            # Live UI screenshots
├── scripts/
│   └── init_indexes.php         # MongoDB index setup script
├── public/
│   ├── index.php                # Front controller & router
│   ├── .htaccess                # Apache rewrite rules
│   ├── landing.html             # Public landing page
│   ├── docs.html                # Interactive OpenAPI documentation viewer
│   ├── form.html                # Hosted public form renderer
│   ├── i18n.js                  # Localization strings (EN/VI)
│   └── dashboard/               # Mobile-friendly User & Admin Dashboard UI
└── src/
    ├── Config.php               # Config loader (config.inc.php + .env)
    ├── Database.php             # MongoDB Atlas connection & collections
    ├── Response.php             # Standardized JSON/CORS response helper
    ├── Auth/JwtService.php      # HS256 JWT encode/decode
    ├── Controllers/             # Auth, Data, Schema, ApiKey, Project, Form, Webhook, Analytics, Mail, Admin
    ├── Security/                # RateLimiter, TokenRevocation, SpamGuard, SecurityHeaders, InputSanitizer, SecurityLogger
    └── Services/                # SchemaValidator, WebhookService, QuotaService, MailerService, EmailTemplateService
```

---

## Related Projects

- **[antigravity-web-portal](https://github.com/sinhsac/antigravity-web-portal)** — Self-hosted web portal for Antigravity CLI (`agy`) using `php-mongo-jwt-api` for admin-only JWT authentication and conversation cloud sync.

---

## License

Released under the [MIT License](LICENSE).
