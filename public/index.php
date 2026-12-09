<?php
declare(strict_types=1);

error_reporting(E_ALL);
ini_set('display_errors', '0');

$root = dirname(__DIR__);
require $root . '/vendor/autoload.php';

use App\Config;
use App\Database;
use App\Response;
use App\Auth\JwtService;
use App\Controllers\AuthController;
use App\Controllers\SchemaController;
use App\Controllers\DataController;
use App\Controllers\ApiKeyController;
use App\Controllers\AdminController;
use App\Controllers\ApprovalController;
use App\Controllers\ConfirmationController;
use App\Controllers\WebhookController;
use App\Controllers\AnalyticsController;
use App\Controllers\ProjectController;
use App\Controllers\InviteController;
use App\Controllers\FormController;
use App\Controllers\MailController;
use App\Controllers\OAuthController;
use App\Controllers\PasskeyController;
use App\Controllers\PlanRequestController;
use App\Security\ClientIp;
use App\Security\InputSanitizer;
use App\Security\RateLimiter;
use App\Security\SecurityHeaders;
use App\Security\SecurityLogger;
use App\Security\TokenRevocation;
use App\Services\QuotaService;
use App\Services\SchemaValidator;
use App\Services\SeoService;
use App\Services\WebhookService;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

try {
    Config::load($root);
} catch (Throwable $e) {
    http_response_code(500);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => 'Service configuration error']);
    exit;
}

// ---------- Early Edge Security & Anti-DDoS Shield (Runs BEFORE MongoDB!) ----------
$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
if (!in_array($method, ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'], true)) {
    SecurityHeaders::apply(false);
    http_response_code(405);
    exit;
}

$clientIp = ClientIp::get();

// ---------- Path resolution ----------
$basePath = Config::get('base_path', '');
$requestUri = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';

if ($basePath !== '' && str_starts_with($requestUri, $basePath)) {
    $path = substr($requestUri, strlen($basePath)) ?: '/';
} else {
    $path = $requestUri;
}
$path = '/' . trim($path, '/');
if ($path === '//') {
    $path = '/';
}

// Check IP banlist & global burst limit FIRST (even before OPTIONS preflight!)
RateLimiter::enforceNotBanned($clientIp);
RateLimiter::enforce('global', $clientIp, 180, 60, $clientIp);

// ---------- Global OPTIONS (preflight) ----------
if ($method === 'OPTIONS') {
    $origin = $_SERVER['HTTP_ORIGIN'] ?? null;
    if ($origin && preg_match('#^https?://[a-zA-Z0-9.\-:\[\]]+$#', $origin)) {
        header('Access-Control-Allow-Origin: ' . $origin);
        header('Vary: Origin');
    } else {
        header('Access-Control-Allow-Origin: *');
    }
    header('Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, Authorization, X-API-Key, X-Project-Id');
    header('Access-Control-Max-Age: 86400');
    http_response_code(204);
    exit;
}

// ---------- Helpers ----------
function getBearerToken(): ?string
{
    $header = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
    if (preg_match('/Bearer\s+(\S+)/i', $header, $m)) {
        return $m[1];
    }
    return null;
}

function getLiveUserStatus(string $userId): ?array
{
    return AuthController::getLiveUserStatus($userId);
}

function requireAuth(): array
{
    $token = getBearerToken();
    if (!$token) {
        Response::error('Missing or invalid Authorization header', 401);
    }
    $payload = JwtService::decode($token);
    if (!$payload || empty($payload['sub'])) {
        Response::error('Invalid or expired token', 401);
    }

    $sub = (string)$payload['sub'];
    $jti = isset($payload['jti']) ? (string)$payload['jti'] : null;
    $iat = (int)($payload['iat'] ?? 0);

    if (TokenRevocation::isTokenRevoked($jti) || TokenRevocation::isIssuedBeforeInvalidation($sub, $iat, $jti)) {
        Response::error('Session has been revoked. Please sign in again.', 401);
    }

    $live = getLiveUserStatus($sub);
    if (!$live) {
        Response::error('Account no longer exists', 401);
    }
    if (($live['status'] ?? 'active') !== 'active') {
        Response::error('Account is disabled', 403);
    }
    $payload['role'] = $live['role'];
    $payload['username'] = $live['username'];
    $payload['plan'] = $live['role'] === 'admin' ? 'business' : $live['plan'];

    return $payload;
}

function optionalAuth(): ?array
{
    $token = getBearerToken();
    if (!$token) {
        return null;
    }
    $payload = JwtService::decode($token);
    if (!$payload || empty($payload['sub'])) {
        return null;
    }
    $sub = (string)$payload['sub'];
    $jti = isset($payload['jti']) ? (string)$payload['jti'] : null;
    $iat = (int)($payload['iat'] ?? 0);
    if (TokenRevocation::isTokenRevoked($jti) || TokenRevocation::isIssuedBeforeInvalidation($sub, $iat, $jti)) {
        return null;
    }
    $live = getLiveUserStatus($sub);
    if (!$live || ($live['status'] ?? 'active') !== 'active') {
        return null;
    }
    $payload['role'] = $live['role'];
    $payload['username'] = $live['username'];
    $payload['plan'] = $live['role'] === 'admin' ? 'business' : $live['plan'];
    return $payload;
}

function getOrigin(): ?string
{
    return $_SERVER['HTTP_ORIGIN'] ?? null;
}

function getReferer(): ?string
{
    return $_SERVER['HTTP_REFERER'] ?? null;
}

function requirePublicApiKey(string $clientIp, string $requiredScope = 'collect'): array
{
    RateLimiter::enforce('public_ip', $clientIp, 120, 60, $clientIp);

    $apiKeyDoc = ApiKeyController::resolveFromRequest();
    if (!$apiKeyDoc) {
        SecurityLogger::log('invalid_key', $clientIp);
        RateLimiter::recordStrike($clientIp, 'invalid_api_key', 1);
        Response::error('Invalid or missing API Key. Use header X-API-Key or query api_key=', 401);
    }

    $owner = getLiveUserStatus((string)$apiKeyDoc['user_id']);
    if (!$owner || ($owner['status'] ?? 'active') !== 'active') {
        Response::error('API Key owner account is disabled or no longer exists', 403);
    }

    RateLimiter::enforce('public_key', $apiKeyDoc['id'], 600, 60, $clientIp);

    $scopes = is_array($apiKeyDoc['scopes'] ?? null) ? $apiKeyDoc['scopes'] : ['collect'];
    if (!in_array($requiredScope, $scopes, true)) {
        Response::error("API Key does not have '{$requiredScope}' scope permission.", 403);
    }

    $origin  = getOrigin();
    $referer = getReferer();

    if (!ApiKeyController::isDomainAllowed($apiKeyDoc, $origin, $referer)) {
        SecurityLogger::log('invalid_key', $clientIp, ['reason' => 'origin_denied', 'origin' => $origin]);
        Response::error('Origin/Referer not allowed for this API Key', 403);
    }

    if ($origin) {
        header('Access-Control-Allow-Origin: ' . $origin);
        header('Vary: Origin');
    } else {
        header('Access-Control-Allow-Origin: *');
    }
    header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type, X-API-Key, Authorization');
    header('Access-Control-Max-Age: 86400');
    Response::markCorsApplied();

    ApiKeyController::touchLastUsed($apiKeyDoc['id'], $apiKeyDoc['key_hash']);

    return $apiKeyDoc;
}

function sanitizePublicReadDoc(array $doc, array $hiddenFields, ?array $selectedFields = null): array
{
    $data = is_array($doc['data'] ?? null) ? $doc['data'] : [];
    unset($data['_meta']);
    foreach ($hiddenFields as $hf) {
        unset($data[$hf]);
    }
    if ($selectedFields !== null && !empty($selectedFields)) {
        $filtered = [];
        foreach ($selectedFields as $f) {
            if (array_key_exists($f, $data)) {
                $filtered[$f] = $data[$f];
            }
        }
        $data = $filtered;
    }
    return [
        'id'         => (string)$doc['_id'],
        'schema'     => (string)$doc['schema'],
        'data'       => empty($data) ? new \stdClass() : $data,
        'created_at' => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
        'updated_at' => isset($doc['updated_at']) ? $doc['updated_at']->toDateTime()->format(DATE_ATOM) : null,
    ];
}

// ---------- SEO Crawl Endpoints (robots.txt & sitemap.xml) ----------
if ($path === '/robots.txt' && ($method === 'GET' || $method === 'HEAD')) {
    SeoService::serveRobotsTxt($method);
}
if ($path === '/sitemap.xml' && ($method === 'GET' || $method === 'HEAD')) {
    SeoService::serveSitemapXml($method);
}

// ---------- Landing Page (Browsers & SEO/Social Bots on /) vs JSON Health Check ----------
if ($path === '/' && ($method === 'GET' || $method === 'HEAD')) {
    $accept = strtolower((string)($_SERVER['HTTP_ACCEPT'] ?? ''));
    $wantsJson = str_contains($accept, 'application/json') && !str_contains($accept, 'text/html');
    $landingFile = __DIR__ . '/landing.html';
    if (!$wantsJson && file_exists($landingFile)) {
        SeoService::renderLanding($landingFile, $method);
    }

    Response::json([
        'status'  => 'ok',
        'service' => 'dynamic-mongo-jwt-api',
        'version' => '3.2.0',
        'base'    => $basePath ?: '/',
    ]);
}

if ($path === '/health') {
    Response::json([
        'status'  => 'ok',
        'service' => 'dynamic-mongo-jwt-api',
        'version' => '3.2.0',
        'base'    => $basePath ?: '/',
    ]);
}

// ---------- Public Plans / Pricing Endpoint ----------
if ($method === 'GET' && $path === '/plans') {
    header('Cache-Control: public, max-age=15');
    Response::json([
        'plans' => QuotaService::getAllPlans(),
    ]);
}

// ---------- Interactive API Documentation (Scalar UI) ----------
if ($path === '/api-docs' && ($method === 'GET' || $method === 'HEAD')) {
    // 301 redirect duplicate alias to canonical /docs
    header('Location: ' . ($basePath ?: '') . '/docs', true, 301);
    exit;
}
if ($path === '/docs' && ($method === 'GET' || $method === 'HEAD')) {
    $docsFile = __DIR__ . '/docs.html';
    if (file_exists($docsFile)) {
        SeoService::renderDocs($docsFile, $method);
    }
    Response::error('Docs page not found', 404);
}

// ---------- Public Hosted Form Page (/f/{slug}) ----------
if (($method === 'GET' || $method === 'HEAD') && preg_match('#^/f/([a-z0-9][a-z0-9\-]{2,47})$#', $path)) {
    $formFile = __DIR__ . '/form.html';
    if (file_exists($formFile)) {
        SecurityHeaders::apply(true);
        header('X-Robots-Tag: noindex, nofollow');
        header('Content-Type: text/html; charset=utf-8');
        if ($method === 'GET') {
            readfile($formFile);
        }
        exit;
    }
    Response::error('Hosted form page not found', 404);
}

// ---------- OpenID Connect Discovery, JWKS & Android Digital Asset Links ----------
if ($path === '/.well-known/openid-configuration' && ($method === 'GET' || $method === 'HEAD')) {
    OAuthController::openidConfiguration();
}
if ($path === '/.well-known/jwks.json' && ($method === 'GET' || $method === 'HEAD')) {
    OAuthController::jwks();
}
if ($path === '/.well-known/assetlinks.json' && ($method === 'GET' || $method === 'HEAD')) {
    PasskeyController::assetLinks();
}

// ---------- Hosted OAuth 2.0 / OIDC SSO Login & Consent Page (/oauth/authorize) ----------
if ($path === '/oauth/authorize' && ($method === 'GET' || $method === 'HEAD')) {
    $oauthFile = __DIR__ . '/oauth.html';
    if (file_exists($oauthFile)) {
        SecurityHeaders::apply(true);
        header('X-Robots-Tag: noindex, nofollow');
        header('Content-Type: text/html; charset=utf-8');
        if ($method === 'GET') {
            readfile($oauthFile);
        }
        exit;
    }
    Response::error('OAuth authorize page not found', 404);
}

// ---------- OpenAPI ----------
if ($path === '/openapi.yaml' || $path === '/openapi.json') {
    SecurityHeaders::apply(false);
    header('Content-Type: application/yaml; charset=utf-8');
    header('Access-Control-Allow-Origin: *');
    readfile($root . '/openapi.yaml');
    exit;
}

// =====================================================
// PUBLIC API (Hosted Forms + API Key Collect/Batch/Read)
// =====================================================
if (str_starts_with($path, '/public/')) {
    try {
        // Hosted Form Config & Submission (/public/forms/{slug})
        if (preg_match('#^/public/forms/([a-z0-9][a-z0-9\-]{2,47})$#', $path, $m)) {
            $slug = $m[1];
            if ($method === 'GET')  FormController::getConfig($slug);
            if ($method === 'POST') FormController::submit($slug, InputSanitizer::readJsonBody(65536, 8));
        }

        // 1x1 transparent GIF pixel endpoint (collect scope)
        if ($path === '/public/pixel.gif' || $path === '/public/pixel') {
            $apiKeyDoc = requirePublicApiKey($clientIp, 'collect');
            $projectId = (string)($apiKeyDoc['project_id'] ?? ProjectController::DEFAULT_PROJECT);
            QuotaService::recordAndEnforcePublicRequest($apiKeyDoc['user_id'], 1);
            QuotaService::enforceResourceQuota($apiKeyDoc['user_id'], 'documents', 1);

            $schema = (string)($_GET['schema'] ?? 'pageviews');
            if (!preg_match('/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/', $schema)) {
                Response::error('Invalid schema name', 400);
            }

            $allowedSchemas = $apiKeyDoc['allowed_schemas'] ?? null;
            if (is_array($allowedSchemas) && !in_array($schema, $allowedSchemas, true)) {
                Response::error("Schema '{$schema}' is not allowed for this API Key", 403);
            }

            $data = array_filter([
                'url'   => isset($_GET['url']) ? mb_substr((string)$_GET['url'], 0, 1024) : getReferer(),
                'title' => isset($_GET['t']) ? mb_substr((string)$_GET['t'], 0, 256) : null,
                'ua'    => isset($_SERVER['HTTP_USER_AGENT']) ? mb_substr((string)$_SERVER['HTTP_USER_AGENT'], 0, 256) : null,
                'ip'    => $clientIp,
                'ts'    => gmdate('c'),
            ], fn($v) => $v !== null);

            SchemaValidator::enforce($apiKeyDoc['user_id'], $schema, $data, $projectId);

            $doc = [
                'user_id'    => $apiKeyDoc['user_id'],
                'project_id' => $projectId,
                'schema'     => $schema,
                'data'       => $data,
                'source'     => 'public_pixel',
                'api_key_id' => $apiKeyDoc['id'],
                'created_at' => new UTCDateTime(),
                'updated_at' => new UTCDateTime(),
            ];
            $expiresAt = SchemaValidator::getExpiresAt($apiKeyDoc['user_id'], $schema, $projectId);
            if ($expiresAt !== null) {
                $doc['expires_at'] = $expiresAt;
            }

            try {
                Database::documents()->insertOne($doc);
                QuotaService::adjustResourceCount($apiKeyDoc['user_id'], 'documents', 1);
            } catch (Throwable $e) {
                // still return pixel
            }

            SecurityHeaders::apply(false);
            header('Content-Type: image/gif');
            header('Cache-Control: no-store, no-cache, must-revalidate');
            echo base64_decode('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7');
            exit;
        }

        // Public Batch Ingest: POST /public/batch (up to 50 events)
        if ($method === 'POST' && $path === '/public/batch') {
            $apiKeyDoc = requirePublicApiKey($clientIp, 'collect');
            $projectId = (string)($apiKeyDoc['project_id'] ?? ProjectController::DEFAULT_PROJECT);
            $body = InputSanitizer::readJsonBody(131072, 12);

            $events = $body['events'] ?? [];
            if (!is_array($events) || empty($events)) {
                Response::error('events must be a non-empty array of {schema, data} items', 400);
            }
            if (count($events) > 50) {
                Response::error('Maximum 50 events per batch', 400);
            }

            QuotaService::recordAndEnforcePublicRequest($apiKeyDoc['user_id'], count($events));
            QuotaService::enforceResourceQuota($apiKeyDoc['user_id'], 'documents', count($events));

            $allowedSchemas = $apiKeyDoc['allowed_schemas'] ?? null;
            $now = new UTCDateTime();
            $meta = [
                'origin'  => getOrigin(),
                'referer' => getReferer(),
                'ua'      => isset($_SERVER['HTTP_USER_AGENT']) ? mb_substr((string)$_SERVER['HTTP_USER_AGENT'], 0, 256) : null,
                'ip'      => $clientIp,
            ];

            $docsToInsert = [];
            foreach ($events as $idx => $ev) {
                if (!is_array($ev)) {
                    Response::error("Event at index {$idx} must be an object", 400);
                }
                $schema = (string)($ev['schema'] ?? 'events');
                if (!preg_match('/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/', $schema)) {
                    Response::error("Invalid schema name at index {$idx}", 400);
                }
                if (is_array($allowedSchemas) && !in_array($schema, $allowedSchemas, true)) {
                    Response::error("Schema '{$schema}' is not allowed for this API Key", 403);
                }
                $data = is_array($ev['data'] ?? null) ? $ev['data'] : [];
                unset($data['_id'], $data['id'], $data['user_id'], $data['schema'], $data['project_id'], $data['api_key']);
                $data = InputSanitizer::sanitizeDocument($data);

                SchemaValidator::enforce($apiKeyDoc['user_id'], $schema, $data, $projectId);
                $data['_meta'] = $meta;

                $d = [
                    'user_id'    => $apiKeyDoc['user_id'],
                    'project_id' => $projectId,
                    'schema'     => $schema,
                    'data'       => $data,
                    'source'     => 'public_batch',
                    'api_key_id' => $apiKeyDoc['id'],
                    'created_at' => $now,
                    'updated_at' => $now,
                ];
                $expiresAt = SchemaValidator::getExpiresAt($apiKeyDoc['user_id'], $schema, $projectId);
                if ($expiresAt !== null) {
                    $d['expires_at'] = $expiresAt;
                }
                $docsToInsert[] = $d;
            }

            $res = Database::documents()->insertMany($docsToInsert);
            QuotaService::adjustResourceCount($apiKeyDoc['user_id'], 'documents', $res->getInsertedCount());
            if (isset($_GET['beacon']) || ($body['beacon'] ?? false)) {
                SecurityHeaders::apply(false);
                http_response_code(204);
                exit;
            }
            Response::json(['ok' => true, 'inserted' => $res->getInsertedCount()], 201);
        }

        // Public Read-Only Headless CMS: GET /public/data/{schema}
        if ($method === 'GET' && preg_match('#^/public/data/([a-zA-Z][a-zA-Z0-9_-]{0,63})$#', $path, $m)) {
            $apiKeyDoc = requirePublicApiKey($clientIp, 'read');
            $projectId = (string)($apiKeyDoc['project_id'] ?? ProjectController::DEFAULT_PROJECT);
            QuotaService::recordAndEnforcePublicRequest($apiKeyDoc['user_id'], 1);

            $schema = $m[1];
            $allowedSchemas = $apiKeyDoc['allowed_schemas'] ?? null;
            if (is_array($allowedSchemas) && !in_array($schema, $allowedSchemas, true)) {
                Response::error("Schema '{$schema}' is not allowed for this API Key", 403);
            }

            $limit = min(max((int)($_GET['limit'] ?? 20), 1), 50);
            $skip  = max((int)($_GET['skip'] ?? 0), 0);
            $sortOrder = strtolower((string)($_GET['order'] ?? 'desc')) === 'asc' ? 1 : -1;

            $baseFilter = array_merge(
                ['user_id' => $apiKeyDoc['user_id'], 'schema' => $schema],
                ProjectController::projectFilter($projectId)
            );
            $hiddenFields = is_array($apiKeyDoc['hidden_fields'] ?? null) ? $apiKeyDoc['hidden_fields'] : [];
            $filter = DataController::applyAdvancedFilters($baseFilter, $_GET, $apiKeyDoc['user_id'], $schema, $projectId, $hiddenFields);
            $selectedFields = DataController::parseFieldsParam(isset($_GET['fields']) ? (string)$_GET['fields'] : null);

            $cursor = Database::documents()->find($filter, [
                'limit'     => $limit,
                'skip'      => $skip,
                'sort'      => ['created_at' => $sortOrder],
                'maxTimeMS' => 3000,
            ]);

            $items = [];
            foreach ($cursor as $doc) {
                $items[] = sanitizePublicReadDoc($doc, $hiddenFields, $selectedFields);
            }
            $total = Database::documents()->countDocuments($filter, ['maxTimeMS' => 3000]);

            header('Cache-Control: public, max-age=15');
            Response::json([
                'data'  => $items,
                'count' => count($items),
                'total' => $total,
                'limit' => $limit,
                'skip'  => $skip,
            ]);
        }

        // Public Read-Only Single Document: GET /public/data/{schema}/{id}
        if ($method === 'GET' && preg_match('#^/public/data/([a-zA-Z][a-zA-Z0-9_-]{0,63})/([a-f0-9]{24})$#', $path, $m)) {
            $apiKeyDoc = requirePublicApiKey($clientIp, 'read');
            $projectId = (string)($apiKeyDoc['project_id'] ?? ProjectController::DEFAULT_PROJECT);
            QuotaService::recordAndEnforcePublicRequest($apiKeyDoc['user_id'], 1);

            $schema = $m[1];
            $id = $m[2];

            $allowedSchemas = $apiKeyDoc['allowed_schemas'] ?? null;
            if (is_array($allowedSchemas) && !in_array($schema, $allowedSchemas, true)) {
                Response::error("Schema '{$schema}' is not allowed for this API Key", 403);
            }

            $filter = array_merge(
                ['_id' => new ObjectId($id), 'user_id' => $apiKeyDoc['user_id'], 'schema' => $schema],
                ProjectController::projectFilter($projectId)
            );
            $doc = Database::documents()->findOne($filter);
            if (!$doc) {
                Response::error('Document not found', 404);
            }

            $hiddenFields = is_array($apiKeyDoc['hidden_fields'] ?? null) ? $apiKeyDoc['hidden_fields'] : [];
            $selectedFields = DataController::parseFieldsParam(isset($_GET['fields']) ? (string)$_GET['fields'] : null);
            header('Cache-Control: public, max-age=15');
            Response::json(['data' => sanitizePublicReadDoc($doc, $hiddenFields, $selectedFields)]);
        }

        // Public Collect / Write endpoint: POST /public/collect or POST /public/data/{schema}
        if ($method === 'POST' && ($path === '/public/collect' || preg_match('#^/public/data/([a-zA-Z][a-zA-Z0-9_-]{0,63})$#', $path, $m))) {
            $apiKeyDoc = requirePublicApiKey($clientIp, 'collect');
            $projectId = (string)($apiKeyDoc['project_id'] ?? ProjectController::DEFAULT_PROJECT);

            QuotaService::recordAndEnforcePublicRequest($apiKeyDoc['user_id'], 1);
            QuotaService::enforceResourceQuota($apiKeyDoc['user_id'], 'documents', 1);

            $schema = $m[1] ?? ($_GET['schema'] ?? null);
            $body   = InputSanitizer::readJsonBody(65536, 12);

            if (!$schema) {
                $schema = $body['schema'] ?? 'events';
            }
            if (!is_string($schema) || !preg_match('/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/', $schema)) {
                Response::error('Invalid schema name', 400);
            }

            $allowedSchemas = $apiKeyDoc['allowed_schemas'] ?? null;
            if (is_array($allowedSchemas) && !in_array($schema, $allowedSchemas, true)) {
                Response::error("Schema '{$schema}' is not allowed for this API Key", 403);
            }

            $data = $body['data'] ?? $body;
            if (!is_array($data)) {
                Response::error('data must be an object', 400);
            }
            unset($data['_id'], $data['id'], $data['user_id'], $data['schema'], $data['project_id'], $data['api_key'], $data['key'], $data['beacon'], $data['_meta']);
            $data = InputSanitizer::sanitizeDocument($data);

            SchemaValidator::enforce($apiKeyDoc['user_id'], $schema, $data, $projectId);

            // Always overwrite _meta server-side (prevents client spoofing of ip/origin/ua)
            $data['_meta'] = [
                'origin'  => getOrigin(),
                'referer' => getReferer(),
                'ua'      => isset($_SERVER['HTTP_USER_AGENT']) ? mb_substr((string)$_SERVER['HTTP_USER_AGENT'], 0, 256) : null,
                'ip'      => $clientIp,
            ];

            $doc = [
                'user_id'    => $apiKeyDoc['user_id'],
                'project_id' => $projectId,
                'schema'     => $schema,
                'data'       => $data,
                'source'     => 'public_api',
                'api_key_id' => $apiKeyDoc['id'],
                'created_at' => new UTCDateTime(),
                'updated_at' => new UTCDateTime(),
            ];
            $expiresAt = SchemaValidator::getExpiresAt($apiKeyDoc['user_id'], $schema, $projectId);
            if ($expiresAt !== null) {
                $doc['expires_at'] = $expiresAt;
            }

            $result = Database::documents()->insertOne($doc);
            $insertedId = (string)$result->getInsertedId();
            QuotaService::adjustResourceCount($apiKeyDoc['user_id'], 'documents', 1);

            WebhookService::dispatchDocumentEvent(
                $apiKeyDoc['user_id'],
                'document.created',
                $schema,
                $insertedId,
                $data,
                'public_api',
                $projectId
            );

            if (isset($_GET['beacon']) || ($body['beacon'] ?? false)) {
                SecurityHeaders::apply(false);
                http_response_code(204);
                exit;
            }

            Response::json([
                'ok'     => true,
                'id'     => $insertedId,
                'schema' => $schema,
            ], 201);
        }

        Response::error('Public endpoint not found', 404);
    } catch (Throwable $e) {
        if (Config::get('app_debug')) {
            Response::json(['error' => $e->getMessage()], 500);
        }
        Response::error('Internal server error', 500);
    }
}

// =====================================================
// AUTH & AUTHENTICATED ROUTES (JWT)
// =====================================================
try {
    if ($method === 'GET' && $path === '/auth/challenge') {
        AuthController::challenge();
    }

    // WebAuthn / FIDO2 Passkeys (Public Passwordless Login + Authenticated Management)
    if ($method === 'POST' && $path === '/auth/passkeys/login/options') {
        PasskeyController::loginOptions(InputSanitizer::readJsonBody(8192, 4));
    }
    if ($method === 'POST' && $path === '/auth/passkeys/login/verify') {
        PasskeyController::loginVerify(InputSanitizer::readJsonBody(32768, 6));
    }
    if ($method === 'GET' && $path === '/auth/passkeys') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 90, 60, $clientIp);
        PasskeyController::list($user);
    }
    if ($method === 'POST' && $path === '/auth/passkeys/register/options') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 30, 60, $clientIp);
        PasskeyController::registerOptions($user);
    }
    if ($method === 'POST' && $path === '/auth/passkeys/register/verify') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 30, 60, $clientIp);
        PasskeyController::registerVerify($user, InputSanitizer::readJsonBody(32768, 6));
    }
    if (preg_match('#^/auth/passkeys/([a-f0-9]{24})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 60, 60, $clientIp);
        if ($method === 'PATCH' || $method === 'PUT') {
            PasskeyController::rename($user, $m[1], InputSanitizer::readJsonBody(4096, 4));
        }
        if ($method === 'DELETE') {
            PasskeyController::delete($user, $m[1]);
        }
    }

    // FIDO2 Step-Up Request / Transaction Approval (HTTP 401 -> Biometric Sign -> Retry -> HTTP 200)
    if ($method === 'POST' && $path === '/approvals/execute') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 60, 60, $clientIp);
        ApprovalController::execute($user, InputSanitizer::readJsonBody(32768, 8));
    }
    if ($method === 'GET' && $path === '/approvals') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 90, 60, $clientIp);
        ApprovalController::list($user);
    }

    // Decoupled Out-of-Band FIDO2 Confirmations (Push Event -> Mobile App 401/Sign -> PATCH Callback)
    if ($path === '/confirmations') {
        if ($method === 'POST') {
            $callerUser = optionalAuth();
            $apiKeyOwner = null;
            if ($callerUser === null) {
                $apiKeyDoc = requirePublicApiKey($clientIp, 'collect');
                $allowedSchemas = $apiKeyDoc['allowed_schemas'] ?? null;
                if (is_array($allowedSchemas) && !in_array('confirmations', $allowedSchemas, true)) {
                    Response::error("API Key is not authorized for 'confirmations'.", 403);
                }
                RateLimiter::enforce('confirmations_api', (string)$apiKeyDoc['user_id'], 30, 60, $clientIp);
                $ownerLive = getLiveUserStatus((string)$apiKeyDoc['user_id']);
                // NEVER inherit 'admin' privilege from a Public API Key (prevents cross-tenant abuse)
                $apiKeyOwner = [
                    'sub'      => (string)$apiKeyDoc['user_id'],
                    'role'     => 'user',
                    'username' => (string)($ownerLive['username'] ?? ''),
                ];
            } else {
                RateLimiter::enforce('confirmations_api', $callerUser['sub'], 30, 60, $clientIp);
            }
            ConfirmationController::create($callerUser, InputSanitizer::readJsonBody(32768, 8), $apiKeyOwner);
        }
        if ($method === 'GET') {
            $user = requireAuth();
            RateLimiter::enforce('private_api', $user['sub'], 90, 60, $clientIp);
            ConfirmationController::list($user);
        }
    }
    if ($method === 'GET' && $path === '/confirmations/pending') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 180, 60, $clientIp);
        ConfirmationController::pending($user);
    }
    if ($method === 'POST' && preg_match('#^/confirmations/([a-zA-Z0-9_\-]{4,64})/confirm$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('fido2_confirm', $user['sub'], 30, 300, $clientIp);
        ConfirmationController::confirm($user, $m[1], InputSanitizer::readJsonBody(32768, 8));
    }
    if ($method === 'POST' && preg_match('#^/confirmations/([a-zA-Z0-9_\-]{4,64})/decline$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('fido2_confirm', $user['sub'], 30, 300, $clientIp);
        ConfirmationController::decline($user, $m[1], InputSanitizer::readJsonBody(8192, 4));
    }
    if ($method === 'GET' && preg_match('#^/confirmations/([a-zA-Z0-9_\-]{4,64})$#', $path, $m)) {
        $callerUser = optionalAuth();
        if ($callerUser === null) {
            $apiKeyDoc = requirePublicApiKey($clientIp, 'read');
            $allowedSchemas = $apiKeyDoc['allowed_schemas'] ?? null;
            if (is_array($allowedSchemas) && !in_array('confirmations', $allowedSchemas, true)) {
                Response::error("API Key is not authorized for 'confirmations'.", 403);
            }
            $ownerLive = getLiveUserStatus((string)$apiKeyDoc['user_id']);
            // NEVER inherit 'admin' privilege from a Public API Key
            $callerUser = [
                'sub'      => (string)$apiKeyDoc['user_id'],
                'role'     => 'user',
                'username' => (string)($ownerLive['username'] ?? ''),
            ];
        } else {
            RateLimiter::enforce('private_api', $callerUser['sub'], 120, 60, $clientIp);
        }
        ConfirmationController::get($callerUser, $m[1]);
    }

    // OAuth 2.0 & OpenID Connect (OIDC) SSO Protocol Endpoints
    if ($method === 'GET' && $path === '/oauth/authorize/context') {
        RateLimiter::enforce('oauth_authz', $clientIp, 60, 60, $clientIp);
        OAuthController::authorizeContext(optionalAuth());
    }
    if ($method === 'POST' && $path === '/oauth/authorize/approve') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 60, 60, $clientIp);
        OAuthController::authorizeApprove($user, InputSanitizer::readJsonBody(16384, 4));
    }
    if ($method === 'POST' && $path === '/oauth/authorize/deny') {
        RateLimiter::enforce('oauth_authz', $clientIp, 60, 60, $clientIp);
        OAuthController::authorizeDeny(InputSanitizer::readJsonBody(16384, 4));
    }
    if ($method === 'POST' && $path === '/oauth/token') {
        OAuthController::token();
    }
    if (($method === 'GET' || $method === 'POST') && $path === '/oauth/userinfo') {
        RateLimiter::enforce('oauth_userinfo', $clientIp, 120, 60, $clientIp);
        OAuthController::userinfo();
    }
    if ($method === 'POST' && $path === '/oauth/revoke') {
        RateLimiter::enforce('oauth_revoke', $clientIp, 60, 60, $clientIp);
        OAuthController::revoke();
    }
    if ($method === 'POST' && $path === '/oauth/introspect') {
        RateLimiter::enforce('oauth_introspect', $clientIp, 60, 60, $clientIp);
        OAuthController::introspect();
    }

    // OAuth Apps (Clients) & User Connected Apps (Consents) Management
    if ($path === '/oauth/clients') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 90, 60, $clientIp);
        if ($method === 'GET')  OAuthController::listClients($user);
        if ($method === 'POST') OAuthController::createClient($user, InputSanitizer::readJsonBody(32768));
    }
    if ($method === 'POST' && preg_match('#^/oauth/clients/([a-f0-9]{24})/rotate$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 30, 60, $clientIp);
        OAuthController::rotateClientSecret($user, $m[1]);
    }
    if (preg_match('#^/oauth/clients/([a-f0-9]{24})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 90, 60, $clientIp);
        if ($method === 'PUT' || $method === 'PATCH') OAuthController::updateClient($user, $m[1], InputSanitizer::readJsonBody(32768));
        if ($method === 'DELETE') OAuthController::deleteClient($user, $m[1]);
    }
    if ($method === 'GET' && $path === '/oauth/consents') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 90, 60, $clientIp);
        OAuthController::listConsents($user);
    }
    if ($method === 'DELETE' && preg_match('#^/oauth/consents/([a-zA-Z0-9_\-]{6,64})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 60, 60, $clientIp);
        OAuthController::revokeConsent($user, $m[1]);
    }

    if ($method === 'POST' && $path === '/register') {
        AuthController::register(InputSanitizer::readJsonBody(16384, 4));
    }
    if ($method === 'POST' && $path === '/login') {
        AuthController::login(InputSanitizer::readJsonBody(16384, 4));
    }
    if ($method === 'POST' && $path === '/logout') {
        AuthController::logout(requireAuth());
    }
    if ($method === 'GET' && $path === '/me') {
        AuthController::me(requireAuth());
    }
    if ($method === 'POST' && $path === '/me/password') {
        $user = requireAuth();
        RateLimiter::enforce('password_change', $user['sub'], 5, 900, $clientIp);
        AuthController::changePassword($user, InputSanitizer::readJsonBody(16384, 4));
    }

    // Projects / Workspaces
    if ($path === '/projects') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        QuotaService::recordPrivateRequest($user['sub'], 1);
        if ($method === 'GET')  ProjectController::list($user);
        if ($method === 'POST') ProjectController::create($user, InputSanitizer::readJsonBody(16384));
    }
    if ($method === 'DELETE' && preg_match('#^/projects/([a-z0-9][a-z0-9_-]{0,31})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 60, 60, $clientIp);
        QuotaService::recordPrivateRequest($user['sub'], 1);
        ProjectController::delete($user, $m[1]);
    }

    // Dashboard Summary, Analytics Charts, Live Event Monitor & Schema Discovery
    if ($method === 'GET' && $path === '/dashboard/summary') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        DataController::userSummary($user);
    }
    if ($method === 'GET' && $path === '/analytics/overview') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        AnalyticsController::overview($user);
    }
    if ($method === 'GET' && $path === '/events/recent') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        DataController::recentEvents($user);
    }
    if ($method === 'GET' && $path === '/data-schemas') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        DataController::listSchemas($user);
    }

    // Schemas
    if ($path === '/schemas') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        QuotaService::recordPrivateRequest($user['sub'], 1);
        if ($method === 'GET')  SchemaController::list($user);
        if ($method === 'POST') SchemaController::create($user, InputSanitizer::readJsonBody(131072));
    }
    if (preg_match('#^/schemas/([a-zA-Z][a-zA-Z0-9_-]{0,63})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        QuotaService::recordPrivateRequest($user['sub'], 1);
        $name = $m[1];
        if ($method === 'GET')    SchemaController::get($user, $name);
        if ($method === 'PUT' || $method === 'PATCH') SchemaController::update($user, $name, InputSanitizer::readJsonBody(131072));
        if ($method === 'DELETE') SchemaController::delete($user, $name);
    }

    // Data Bulk Operations
    if ($method === 'POST' && preg_match('#^/data/([a-zA-Z][a-zA-Z0-9_-]{0,63})/bulk-delete$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 60, 60, $clientIp);
        QuotaService::recordPrivateRequest($user['sub'], 1);
        DataController::bulkDelete($user, $m[1], InputSanitizer::readJsonBody(65536));
    }
    if ($method === 'POST' && preg_match('#^/data/([a-zA-Z][a-zA-Z0-9_-]{0,63})/bulk-import$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 30, 60, $clientIp);
        QuotaService::recordPrivateRequest($user['sub'], 1);
        DataController::bulkImport($user, $m[1], InputSanitizer::readJsonBody(262144));
    }

    // Data (private)
    if (preg_match('#^/data/([a-zA-Z][a-zA-Z0-9_-]{0,63})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        QuotaService::recordPrivateRequest($user['sub'], 1);
        $schema = $m[1];
        if ($method === 'GET')  DataController::list($user, $schema);
        if ($method === 'POST') DataController::create($user, $schema, InputSanitizer::readJsonBody(262144));
    }
    if (preg_match('#^/data/([a-zA-Z][a-zA-Z0-9_-]{0,63})/([a-f0-9]{24})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        QuotaService::recordPrivateRequest($user['sub'], 1);
        $schema = $m[1];
        $id = $m[2];
        if ($method === 'GET')    DataController::get($user, $schema, $id);
        if ($method === 'PUT')    DataController::update($user, $schema, $id, InputSanitizer::readJsonBody(262144), true);
        if ($method === 'PATCH')  DataController::update($user, $schema, $id, InputSanitizer::readJsonBody(262144), false);
        if ($method === 'DELETE') DataController::delete($user, $schema, $id);
    }

    // API Keys management
    if ($path === '/api-keys') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        QuotaService::recordPrivateRequest($user['sub'], 1);
        if ($method === 'GET')  ApiKeyController::list($user);
        if ($method === 'POST') ApiKeyController::create($user, InputSanitizer::readJsonBody(32768));
    }
    if (preg_match('#^/api-keys/([a-f0-9]{24})/rotate$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 30, 60, $clientIp);
        QuotaService::recordPrivateRequest($user['sub'], 1);
        if ($method === 'POST') ApiKeyController::rotate($user, $m[1]);
    }
    if (preg_match('#^/api-keys/([a-f0-9]{24})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        QuotaService::recordPrivateRequest($user['sub'], 1);
        $id = $m[1];
        if ($method === 'GET')    ApiKeyController::get($user, $id);
        if ($method === 'PUT' || $method === 'PATCH') ApiKeyController::update($user, $id, InputSanitizer::readJsonBody(32768));
        if ($method === 'DELETE') ApiKeyController::delete($user, $id);
    }

    // Webhooks & Telegram Alerts
    if ($path === '/webhooks') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        QuotaService::recordPrivateRequest($user['sub'], 1);
        if ($method === 'GET')  WebhookController::list($user);
        if ($method === 'POST') WebhookController::create($user, InputSanitizer::readJsonBody(32768));
    }
    if ($method === 'GET' && $path === '/webhooks/deliveries') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        WebhookController::deliveries($user);
    }
    if ($method === 'POST' && preg_match('#^/webhooks/([a-f0-9]{24})/test$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('webhook_test', $user['sub'], 15, 60, $clientIp);
        WebhookController::test($user, $m[1]);
    }
    if (preg_match('#^/webhooks/([a-f0-9]{24})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 120, 60, $clientIp);
        $id = $m[1];
        if ($method === 'PUT' || $method === 'PATCH') WebhookController::update($user, $id, InputSanitizer::readJsonBody(32768));
        if ($method === 'DELETE') WebhookController::delete($user, $id);
    }

    // Plan Upgrade / Subscription Requests (User)
    if ($method === 'GET' && $path === '/plan-requests/mine') {
        $user = requireAuth();
        RateLimiter::enforce('private_api', $user['sub'], 90, 60, $clientIp);
        PlanRequestController::mine($user);
    }
    if ($method === 'POST' && $path === '/plan-requests') {
        $user = requireAuth();
        RateLimiter::enforce('plan_request', $user['sub'], 10, 3600, $clientIp);
        PlanRequestController::create($user, InputSanitizer::readJsonBody(16384));
    }
    if (preg_match('#^/plan-requests/([a-f0-9]{24})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('plan_request', $user['sub'], 20, 3600, $clientIp);
        if ($method === 'PUT' || $method === 'PATCH') {
            PlanRequestController::updateMine($user, $m[1], InputSanitizer::readJsonBody(16384));
        }
        if ($method === 'DELETE') {
            PlanRequestController::cancelMine($user, $m[1]);
        }
    }

    // Admin routes
    if ($path === '/admin/users') {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 90, 60, $clientIp);
        if ($method === 'GET') AdminController::listUsers($user);
    }
    if (preg_match('#^/admin/users/([a-f0-9]{24})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 90, 60, $clientIp);
        $id = $m[1];
        if ($method === 'PUT' || $method === 'PATCH') AdminController::updateUser($user, $id, InputSanitizer::readJsonBody(16384));
        if ($method === 'DELETE') AdminController::deleteUser($user, $id);
    }
    if ($path === '/admin/invites') {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 90, 60, $clientIp);
        if ($method === 'GET')  InviteController::list($user);
        if ($method === 'POST') InviteController::create($user, InputSanitizer::readJsonBody(8192));
    }
    if ($method === 'POST' && preg_match('#^/admin/invites/([a-f0-9]{24})/send$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('admin_mail', $user['sub'], 30, 600, $clientIp);
        InviteController::sendEmail($user, $m[1], InputSanitizer::readJsonBody(8192));
    }
    if ($method === 'DELETE' && preg_match('#^/admin/invites/([a-f0-9]{24})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 90, 60, $clientIp);
        InviteController::delete($user, $m[1]);
    }

    // Admin Plan Requests
    if ($method === 'GET' && $path === '/admin/plan-requests') {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 90, 60, $clientIp);
        PlanRequestController::adminList($user);
    }
    if (($method === 'PATCH' || $method === 'PUT') && preg_match('#^/admin/plan-requests/([a-f0-9]{24})$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 60, 60, $clientIp);
        PlanRequestController::adminProcess($user, $m[1], InputSanitizer::readJsonBody(8192));
    }

    // Admin SMTP, DNS Check, Email Templates & Logs
    if ($path === '/admin/mail/config') {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 60, 60, $clientIp);
        if ($method === 'GET') MailController::getConfig($user);
        if ($method === 'PUT' || $method === 'PATCH') MailController::updateConfig($user, InputSanitizer::readJsonBody(32768));
    }
    if ($method === 'GET' && $path === '/admin/mail/dns-check') {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 30, 60, $clientIp);
        MailController::dnsCheck($user);
    }
    if ($method === 'POST' && $path === '/admin/mail/test') {
        $user = requireAuth();
        RateLimiter::enforce('admin_mail', $user['sub'], 15, 600, $clientIp);
        MailController::sendTest($user, InputSanitizer::readJsonBody(8192));
    }
    if ($method === 'GET' && $path === '/admin/mail/templates') {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 90, 60, $clientIp);
        MailController::listTemplates($user);
    }
    if ($method === 'POST' && preg_match('#^/admin/mail/templates/([a-z0-9_]+)/reset$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 60, 60, $clientIp);
        MailController::resetTemplate($user, $m[1]);
    }
    if (($method === 'PUT' || $method === 'PATCH') && preg_match('#^/admin/mail/templates/([a-z0-9_]+)$#', $path, $m)) {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 60, 60, $clientIp);
        MailController::updateTemplate($user, $m[1], InputSanitizer::readJsonBody(32768));
    }
    if ($method === 'GET' && $path === '/admin/mail/logs') {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 90, 60, $clientIp);
        MailController::logs($user);
    }
    if ($path === '/admin/stats') {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 90, 60, $clientIp);
        if ($method === 'GET') AdminController::stats($user);
    }
    if ($path === '/admin/security') {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 90, 60, $clientIp);
        if ($method === 'GET') AdminController::securityOverview($user);
    }
    if ($path === '/admin/security/demographics') {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 60, 60, $clientIp);
        if ($method === 'GET') AdminController::securityDemographics($user);
    }
    if ($path === '/admin/security/ban') {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 60, 60, $clientIp);
        if ($method === 'POST')   AdminController::banIp($user, InputSanitizer::readJsonBody(8192));
        if ($method === 'DELETE') AdminController::unbanIp($user);
    }
    if ($path === '/admin/security/settings') {
        $user = requireAuth();
        RateLimiter::enforce('admin_api', $user['sub'], 60, 60, $clientIp);
        if ($method === 'PUT' || $method === 'PATCH') {
            AdminController::updateSecuritySettings($user, InputSanitizer::readJsonBody(8192));
        }
    }
    if ($path === '/admin/plans') {
        $user = requireAuth();
        if (($user['role'] ?? '') !== 'admin') {
            Response::error('Admin access required', 403);
        }
        RateLimiter::enforce('admin_api', $user['sub'], 60, 60, $clientIp);
        if ($method === 'GET') {
            Response::json(['plans' => QuotaService::getAllPlans()]);
        }
        if ($method === 'PUT' || $method === 'PATCH') {
            AdminController::updatePlans($user, InputSanitizer::readJsonBody(16384));
        }
    }

    Response::error('Not found', 404);
} catch (Throwable $e) {
    $debug = Config::get('app_debug');
    if ($debug) {
        Response::json(['error' => $e->getMessage(), 'trace' => $e->getTraceAsString()], 500);
    }
    Response::error('Internal server error', 500);
}
