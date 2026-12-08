# Dynamic PHP + MongoDB Atlas API (JWT + OpenAPI + Public API Key)

API động cho phép:

- Đăng ký / Đăng nhập → nhận JWT
- Sau khi có JWT có thể định nghĩa schema (tùy chọn) và CRUD dữ liệu tự do qua path param `{schema}`
- **Public API kiểu Google Analytics**: nhúng vào trang khác, không bị CORS chặn, bảo vệ bằng API Key + whitelist domain
- OpenAPI 3.0 spec sẵn
- Hỗ trợ deploy subdirectory (`abc.com/xyz`)

## Dashboard UI

Giao diện quản lý sáng, chuyên nghiệp, tối ưu mobile:

```
https://your-domain/xyz/dashboard/
```

- Login chung 1 màn hình cho User & Admin
- User: quản lý API Keys, xem dữ liệu
- Admin: thêm quản lý Users + thống kê hệ thống
- Role: user đăng ký đầu tiên sẽ là **admin**

## Cấu hình (config.inc.php – khuyến nghị)

Sao chép file mẫu:

```bash
cp config.inc.php.example config.inc.php
nano config.inc.php
```

```php
<?php
return [
    'mongodb_uri' => 'mongodb+srv://user:pass@cluster....mongodb.net/...',
    'mongodb_db'  => 'dynamic_api',
    'jwt_secret'  => 'chuỗi-dài-ít-nhất-32-ký-tự',   // openssl rand -hex 32
    'jwt_exp'     => 86400,
    'base_path'   => '',          // hoặc '/xyz' nếu deploy subdirectory
    'app_env'     => 'production',
    'app_debug'   => false,
];
```

`.env` vẫn được hỗ trợ (override) nếu bạn thích, nhưng **config.inc.php là chính**.

## Yêu cầu server

- PHP >= 8.1 + extension `mongodb`, `json`, `mbstring`, `openssl`
- Apache2 + `mod_rewrite` + `AllowOverride All`
- Composer
- MongoDB Atlas

```bash
composer install --no-dev --optimize-autoloader
```

## Deploy Apache (subdirectory ví dụ)

```apache
Alias /xyz /var/www/php-mongo-jwt-api/public
<Directory /var/www/php-mongo-jwt-api/public>
    AllowOverride All
    Require all granted
</Directory>
```

Trong `config.inc.php` set `'base_path' => '/xyz'` rồi restart Apache.

## API chính (JWT)

| Method | Path | Auth | Mô tả |
|--------|------|------|-------|
| POST | `/register` | No | Đăng ký |
| POST | `/login` | No | Đăng nhập → JWT |
| GET | `/me` | JWT | Profile |
| GET/POST | `/schemas` | JWT | List / tạo schema |
| GET/PUT/DELETE | `/schemas/{name}` | JWT | Schema detail |
| GET/POST | `/data/{schema}` | JWT | List / tạo document |
| GET/PUT/PATCH/DELETE | `/data/{schema}/{id}` | JWT | CRUD document |
| GET/POST | `/api-keys` | JWT | Quản lý API Key |
| GET/PUT/DELETE | `/api-keys/{id}` | JWT | Chi tiết / sửa / xóa key |
| GET | `/openapi.yaml` | No | OpenAPI spec |

## Public API (API Key + Domain whitelist) – kiểu Analytics

### 1. Tạo API Key (sau khi login)

```bash
curl -X POST https://your-domain/xyz/api-keys \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Website chính",
    "allowed_domains": ["example.com", "*.example.com", "localhost"],
    "allowed_schemas": null
  }'
```

Response sẽ trả **full key một lần duy nhất** (dạng `ak_xxxxx`). Hãy lưu lại ngay.

- `allowed_domains`: danh sách domain được phép gọi (hỗ trợ `*.domain.com` và `*`).
- `allowed_schemas`: `null` = mọi schema của bạn; hoặc `["pageviews", "events"]` để hạn chế.

### 2. Gọi Public API từ trang khác (không CORS issue)

**Cách 1 – fetch / sendBeacon (khuyến nghị)**

```js
// Nhúng vào trang của bạn
const API_BASE = 'https://your-domain/xyz';
const API_KEY  = 'ak_your_key_here';

function track(schema, data) {
  const payload = { schema, data, beacon: true };
  // sendBeacon không bị chặn khi đóng tab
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

// Ví dụ
track('pageviews', { path: location.pathname, title: document.title });
track('events', { name: 'click_buy', product_id: '123' });
```

**Cách 2 – Pixel 1x1 (cực kỳ nhẹ, không cần JS phức tạp)**

```html
<img src="https://your-domain/xyz/public/pixel.gif?api_key=ak_xxx&schema=pageviews&url=..."
     width="1" height="1" alt="" style="display:none" />
```

**Cách 3 – Header**

```
X-API-Key: ak_your_key_here
```

hoặc query `?api_key=ak_...`

Server sẽ:

1. Kiểm tra API Key hợp lệ + đang enabled
2. Kiểm tra `Origin` / `Referer` có nằm trong `allowed_domains` không
3. Nếu ok → set `Access-Control-Allow-Origin: <exact-origin>` (không dùng `*` lung tung)
4. Ghi document vào collection của **chủ key**, có gắn `source: public_api` và `api_key_id`

### Endpoint Public

| Method | Path | Mô tả |
|--------|------|-------|
| POST | `/public/collect` | Ghi event (body chứa schema + data) |
| POST | `/public/data/{schema}` | Ghi thẳng vào schema |
| GET  | `/public/pixel.gif` | Tracking pixel 1x1 |

## Ví dụ nhanh toàn bộ flow

```bash
BASE=https://abc.com/xyz

# 1. Register / Login
TOKEN=$(curl -s -X POST $BASE/login -H "Content-Type: application/json" \
  -d '{"username":"demo","password":"secret123"}' | jq -r .token)

# 2. Tạo API Key
curl -X POST $BASE/api-keys \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"name":"Blog","allowed_domains":["myblog.com","localhost"]}'

# 3. Từ trang myblog.com gọi public
curl -X POST "$BASE/public/collect?api_key=ak_xxx" \
  -H "Origin: https://myblog.com" \
  -H "Content-Type: application/json" \
  -d '{"schema":"pageviews","data":{"path":"/hello","title":"Hello"}}'
```

## Thiết kế hợp lý đã áp dụng

- **config.inc.php** làm chính (đúng thói quen PHP cổ điển), `.env` chỉ là optional override.
- Public API tách biệt hoàn toàn (`/public/*`), không dùng JWT.
- Domain whitelist + reflect exact Origin → vừa an toàn vừa tránh CORS.
- API Key chỉ hiện full một lần khi tạo (giống GitHub / Stripe).
- Data public vẫn thuộc về user sở hữu key (isolation giữ nguyên).
- Hỗ trợ cả sendBeacon, fetch CORS, và pixel cổ điển.

## Gợi ý index MongoDB

```js
db.api_keys.createIndex({ key: 1 }, { unique: true })
db.api_keys.createIndex({ user_id: 1 })
db.documents.createIndex({ user_id: 1, schema: 1, created_at: -1 })
db.documents.createIndex({ api_key_id: 1, created_at: -1 })
```

## Cấu trúc

```
php-mongo-jwt-api/
├── config.inc.php.example   ← copy thành config.inc.php
├── public/
│   ├── index.php
│   └── .htaccess
├── src/
│   ├── Config.php
│   ├── Database.php
│   ├── Response.php
│   ├── Auth/JwtService.php
│   └── Controllers/
│       ├── AuthController.php
│       ├── SchemaController.php
│       ├── DataController.php
│       └── ApiKeyController.php
├── openapi.yaml
├── composer.json
└── README.md
```

MIT License.
