# PHP MongoDB JWT API — Dynamic REST API Platform & BaaS

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![PHP](https://img.shields.io/badge/PHP-8.1%2B-777BB4?logo=php&logoColor=white)](https://www.php.net/)
[![MongoDB](https://img.shields.io/badge/MongoDB-Atlas-47A248?logo=mongodb&logoColor=white)](https://www.mongodb.com/atlas)
[![OpenAPI](https://img.shields.io/badge/OpenAPI-3.0-6BA539?logo=openapiinitiative&logoColor=white)](openapi.yaml)
[![JWT Auth](https://img.shields.io/badge/Auth-JWT-000000?logo=jsonwebtokens&logoColor=white)](https://jwt.io/)

A lightweight, self-hosted **Dynamic REST API Platform & Backend-as-a-Service (BaaS)** built with **PHP 8.1+** and **MongoDB Atlas**. Create dynamic collections on the fly, enforce optional JSON schemas, issue domain-whitelisted Public API Keys for client-side event collection (Google Analytics style), trigger outbound webhooks, host public forms, and manage everything through a built-in mobile-friendly Dashboard UI.

---

## Key Features

- **Dynamic CRUD & Optional Schema Validation**
  - Store and query arbitrary JSON documents immediately via `/data/{schema}` with pagination, filtering, bulk import, and bulk delete.
  - Define optional validation schemas via `/schemas` to enforce field types and required attributes.
- **Multi-Project Isolation & Quotas**
  - Organize collections, API keys, webhooks, and analytics under isolated projects (`X-Project-Id`).
  - Built-in plan tiers (`/plans`), quota enforcement, and self-service upgrade requests (`/plan-requests`).
- **Google Analytics-Style Public API (No CORS Headaches)**
  - Issue scoped API Keys (`ak_...`, shown once on creation) with **domain whitelisting** (`example.com`, `*.example.com`, `localhost`) and optional schema restrictions.
  - Exact `Access-Control-Allow-Origin` reflection (never blind `*` on whitelisted origins).
  - Supports `navigator.sendBeacon` (`/public/collect`), batch ingestion (`/public/batch`), public read endpoints (`/public/data/{schema}` with hidden field sanitization), and a zero-JS 1x1 tracking pixel (`/public/pixel.gif`).
- **Hosted Public Forms & Webhooks**
  - Shareable public forms at `/f/{slug}` backed by `/public/forms/{slug}` with built-in spam protection.
  - Outbound webhooks (`/webhooks`) with delivery logs and one-click test firing.
- **Edge Security & Anti-DDoS Shield (Pre-Database)**
  - Runs **before** touching MongoDB: local IP banlist (< 0.5 ms file check), global & per-key burst rate limiting, automated strike-based banning, spam guard, and security audit logging.
  - Full JWT session lifecycle with server-side token revocation (`jti` + user-level invalidation on logout/password change) and live account status checks.
- **Admin Suite & Transactional Mailer**
  - First registered user automatically receives the **`admin`** role.
  - Manage users, invite codes, plan requests, security rules/IP bans, SMTP configuration, DNS checks, customizable email templates, and mail logs.
- **Built-in Web Interfaces & OpenAPI 3.0**
  - Landing Page (`/`), Interactive API Docs (`/docs`, `/openapi.yaml`), Hosted Form UI (`/f/{slug}`), and unified User/Admin **Dashboard UI** (`/dashboard/`).
  - Supports root or subdirectory deployment (e.g., `https://example.com/api`) via `base_path`.

---

## Requirements

- **PHP** `>= 8.1` with extensions: `mongodb`, `json`, `mbstring`, `openssl`
- **Apache2** with `mod_rewrite` and `AllowOverride All` (or Nginx with equivalent front-controller rewrite)
- **Composer**
- **MongoDB** / **MongoDB Atlas**

---

## Quick Start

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

## Public API Usage (Analytics & Client-Side Collection)

### 1. Create a Domain-Whitelisted API Key

```bash
curl -X POST https://api.example.com/api-keys \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Marketing Website",
    "allowed_domains": ["example.com", "*.example.com", "localhost"],
    "allowed_schemas": ["pageviews", "events"]
  }'
```

> The full key (`ak_...`) is returned **only once** upon creation — store it securely.

### 2. Send Events from Any Browser (`sendBeacon` / `fetch`)

```js
const API_BASE = 'https://api.example.com';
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
track('events', { name: 'signup_click', plan: 'pro' });
```

### 3. Zero-JS 1x1 Tracking Pixel

```html
<img src="https://api.example.com/public/pixel.gif?api_key=ak_xxx&schema=pageviews&path=/pricing"
     width="1" height="1" alt="" style="display:none" />
```

---

## API Endpoints Overview

Full interactive documentation is served at `/docs` and `/openapi.yaml`.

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
| `GET` | `/auth/challenge` | None | Anti-bot registration/login challenge |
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
├── config.inc.php.example       # Primary config template
├── .env.example                 # Optional environment override template
├── composer.json                # Dependencies (mongodb/mongodb, firebase/php-jwt, phpdotenv)
├── openapi.yaml                 # OpenAPI 3.0 specification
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
