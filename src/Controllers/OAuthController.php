<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Auth\OidcKeyService;
use App\Auth\WebAuthnService;
use App\Config;
use App\Database;
use App\Response;
use App\Security\ClientIp;
use App\Security\RateLimiter;
use App\Security\SecurityLogger;
use App\Security\TokenRevocation;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

/**
 * Standards-Compliant OAuth 2.0 & OpenID Connect (OIDC) Identity Provider / SSO Controller.
 *
 * Implements:
 * - OIDC Discovery (`/.well-known/openid-configuration`) & RS256 JWKS (`/.well-known/jwks.json`)
 * - Authorization Code Flow + PKCE S256 (RFC 6749 + RFC 7636)
 * - Refresh Token Rotation with Reuse Detection + Client Credentials Grant
 * - UserInfo Endpoint (`/oauth/userinfo`), Token Revocation (RFC 7009), Introspection (RFC 7662)
 * - Developer OAuth Apps CRUD & User Connected Apps / Consent Management
 */
class OAuthController
{
    public const SUPPORTED_SCOPES = [
        'openid' => [
            'label_vi' => 'Xác thực danh tính (OpenID)',
            'label_en' => 'Verify your identity (OpenID)',
            'desc_vi'  => 'Cho phép ứng dụng biết mã định danh duy nhất (sub) của tài khoản bạn.',
        ],
        'profile' => [
            'label_vi' => 'Thông tin hồ sơ cơ bản',
            'label_en' => 'Basic profile information',
            'desc_vi'  => 'Xem tên đăng nhập (username) và vai trò (role) của bạn.',
        ],
        'email' => [
            'label_vi' => 'Địa chỉ Email',
            'label_en' => 'Email address',
            'desc_vi'  => 'Xem địa chỉ email gắn với tài khoản của bạn.',
        ],
        'plan' => [
            'label_vi' => 'Thông tin gói dịch vụ',
            'label_en' => 'Subscription plan tier',
            'desc_vi'  => 'Xem gói dịch vụ hiện tại (Free / Pro / Business).',
        ],
        'offline_access' => [
            'label_vi' => 'Duy trì đăng nhập (Refresh Token)',
            'label_en' => 'Stay signed in (Offline access)',
            'desc_vi'  => 'Cho phép ứng dụng tự động làm mới phiên đăng nhập mà không hỏi lại.',
        ],
    ];

    private const CODE_TTL_SEC          = 60;
    private const ACCESS_TOKEN_TTL_SEC  = 3600;     // 1 hour
    private const REFRESH_TOKEN_TTL_SEC = 2592000;  // 30 days
    private const CLIENT_LIMITS = [
        'free'     => 5,
        'pro'      => 20,
        'business' => 50,
    ];

    private static function issuer(): string
    {
        return rtrim(Config::appUrl(), '/');
    }

    private static function applyPublicCors(): void
    {
        header('Access-Control-Allow-Origin: *');
        header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
        header('Access-Control-Allow-Headers: Content-Type, Authorization');
        header('Access-Control-Max-Age: 86400');
        Response::markCorsApplied();
    }

    private static function oauthError(string $error, string $description, int $status = 400): never
    {
        self::applyPublicCors();
        header('Cache-Control: no-store');
        header('Pragma: no-cache');
        Response::json([
            'error'             => $error,
            'error_description' => $description,
        ], $status);
    }

    /**
     * GET /.well-known/openid-configuration
     */
    public static function openidConfiguration(): void
    {
        self::applyPublicCors();
        header('Cache-Control: public, max-age=300');
        $iss = self::issuer();

        Response::json([
            'issuer'                                => $iss,
            'authorization_endpoint'                => "{$iss}/oauth/authorize",
            'token_endpoint'                        => "{$iss}/oauth/token",
            'userinfo_endpoint'                     => "{$iss}/oauth/userinfo",
            'revocation_endpoint'                   => "{$iss}/oauth/revoke",
            'introspection_endpoint'                => "{$iss}/oauth/introspect",
            'jwks_uri'                              => "{$iss}/.well-known/jwks.json",
            'response_types_supported'              => ['code'],
            'subject_types_supported'               => ['public'],
            'id_token_signing_alg_values_supported' => ['RS256'],
            'scopes_supported'                      => array_keys(self::SUPPORTED_SCOPES),
            'token_endpoint_auth_methods_supported' => ['client_secret_basic', 'client_secret_post', 'none'],
            'grant_types_supported'                 => ['authorization_code', 'refresh_token', 'client_credentials'],
            'code_challenge_methods_supported'      => ['S256'],
            'claims_supported'                      => ['sub', 'iss', 'aud', 'exp', 'iat', 'nonce', 'preferred_username', 'name', 'email', 'role', 'plan'],
        ]);
    }

    /**
     * GET /.well-known/jwks.json
     */
    public static function jwks(): void
    {
        self::applyPublicCors();
        header('Cache-Control: public, max-age=300');
        Response::json(OidcKeyService::getJwks());
    }

    /**
     * Validate redirect_uri format (must be HTTPS, or http://localhost / http://127.0.0.1 for local dev).
     */
    private static function validateRedirectUris(mixed $input): array
    {
        if (!is_array($input) || empty($input)) {
            Response::error('At least one valid redirect_uri is required.', 400);
        }
        if (count($input) > 10) {
            Response::error('Maximum 10 redirect_uris allowed per OAuth app.', 400);
        }

        $clean = [];
        foreach ($input as $uri) {
            $uri = trim((string)$uri);
            if ($uri === '') {
                continue;
            }
            if (strlen($uri) > 512 || !filter_var($uri, FILTER_VALIDATE_URL)) {
                Response::error("Invalid redirect_uri: {$uri}", 400);
            }
            $parts = parse_url($uri);
            $scheme = strtolower((string)($parts['scheme'] ?? ''));
            $host   = strtolower((string)($parts['host'] ?? ''));
            if (!empty($parts['fragment'])) {
                Response::error("redirect_uri must not contain URL fragment (#): {$uri}", 400);
            }
            $isLocalDev = in_array($host, ['localhost', '127.0.0.1', '[::1]'], true);
            if ($scheme !== 'https' && !($scheme === 'http' && $isLocalDev)) {
                Response::error("redirect_uri must use https:// (or http://localhost for local dev): {$uri}", 400);
            }
            $clean[] = $uri;
        }
        $clean = array_values(array_unique($clean));
        if (empty($clean)) {
            Response::error('At least one valid redirect_uri is required.', 400);
        }
        return $clean;
    }

    private static function parseRequestedScopes(string $rawScope, array $allowedScopes): array
    {
        $parts = preg_split('/[\s,]+/', trim($rawScope)) ?: [];
        $out = [];
        foreach ($parts as $s) {
            $s = strtolower(trim($s));
            if ($s !== '' && isset(self::SUPPORTED_SCOPES[$s]) && in_array($s, $allowedScopes, true)) {
                $out[] = $s;
            }
        }
        $out = array_values(array_unique($out));
        if (empty($out)) {
            $out = in_array('openid', $allowedScopes, true) ? ['openid', 'profile'] : [$allowedScopes[0] ?? 'openid'];
        }
        return $out;
    }

    private static function appendQueryParams(string $uri, array $params): string
    {
        $sep = str_contains($uri, '?') ? '&' : '?';
        return $uri . $sep . http_build_query($params, '', '&', PHP_QUERY_RFC3986);
    }

    /**
     * Validate authorize parameters against a registered OAuth client.
     *
     * @return array{client: array, redirect_uri: string, scopes: string[], state: string, code_challenge: string, code_challenge_method: string, nonce: string}
     */
    private static function validateAuthorizeParams(array $params): array
    {
        $clientId     = trim((string)($params['client_id'] ?? ''));
        $redirectUri  = trim((string)($params['redirect_uri'] ?? ''));
        $responseType = trim((string)($params['response_type'] ?? 'code'));
        $scopeStr     = trim((string)($params['scope'] ?? 'openid profile'));
        $state        = mb_substr(trim((string)($params['state'] ?? '')), 0, 256);
        $challenge    = trim((string)($params['code_challenge'] ?? ''));
        $chMethod     = strtoupper(trim((string)($params['code_challenge_method'] ?? ($challenge !== '' ? 'S256' : ''))));
        $nonce        = mb_substr(trim((string)($params['nonce'] ?? '')), 0, 256);

        if ($clientId === '') {
            Response::error('Missing required parameter: client_id', 400);
        }
        if ($responseType !== 'code') {
            Response::error('Unsupported response_type. Only "code" is supported.', 400);
        }

        $client = Database::oauthClients()->findOne(['client_id' => $clientId, 'enabled' => true]);
        if (!$client) {
            Response::error('Unknown or disabled OAuth client_id.', 400);
        }

        $allowedRedirects = is_array($client['redirect_uris'] ?? null) ? $client['redirect_uris'] : [];
        if ($redirectUri === '' || !in_array($redirectUri, $allowedRedirects, true)) {
            Response::error('redirect_uri does not match any registered callback URL for this application.', 400);
        }

        $clientType = (string)($client['client_type'] ?? 'confidential');
        if ($clientType === 'public' && $challenge === '') {
            Response::error('PKCE code_challenge (S256) is required for public OAuth clients.', 400);
        }
        if ($challenge !== '') {
            if ($chMethod !== 'S256') {
                Response::error('Only PKCE code_challenge_method=S256 is supported.', 400);
            }
            if (!preg_match('/^[A-Za-z0-9\-_]{43,128}$/', $challenge)) {
                Response::error('Invalid PKCE code_challenge format.', 400);
            }
        }

        $allowedScopes = is_array($client['allowed_scopes'] ?? null) && !empty($client['allowed_scopes'])
            ? $client['allowed_scopes']
            : array_keys(self::SUPPORTED_SCOPES);
        $scopes = self::parseRequestedScopes($scopeStr, $allowedScopes);

        return [
            'client'                => $client,
            'redirect_uri'          => $redirectUri,
            'scopes'                => $scopes,
            'state'                 => $state,
            'code_challenge'        => $challenge,
            'code_challenge_method' => $chMethod,
            'nonce'                 => $nonce,
        ];
    }

    /**
     * GET /oauth/authorize/context
     * Used by hosted SSO page (/oauth/authorize) to validate client & render login/consent UI.
     */
    public static function authorizeContext(?array $user): void
    {
        $validated = self::validateAuthorizeParams($_GET);
        $client = $validated['client'];

        $scopeDetails = [];
        foreach ($validated['scopes'] as $s) {
            $meta = self::SUPPORTED_SCOPES[$s] ?? ['label_vi' => $s, 'label_en' => $s, 'desc_vi' => ''];
            $scopeDetails[] = [
                'id'       => $s,
                'label_vi' => $meta['label_vi'],
                'label_en' => $meta['label_en'],
                'desc_vi'  => $meta['desc_vi'],
            ];
        }

        $alreadyConsented = false;
        $userInfo = null;
        if ($user !== null) {
            $doc = Database::users()->findOne(['_id' => new ObjectId($user['sub'])]);
            if ($doc && ($doc['status'] ?? 'active') === 'active') {
                $role = (string)($doc['role'] ?? 'user');
                $userInfo = [
                    'id'       => (string)$doc['_id'],
                    'username' => (string)$doc['username'],
                    'email'    => $doc['email'] ?? null,
                    'role'     => $role,
                    'plan'     => $role === 'admin' ? 'business' : (string)($doc['plan'] ?? 'free'),
                ];
                $consent = Database::oauthConsents()->findOne([
                    'user_id'   => (string)$doc['_id'],
                    'client_id' => (string)$client['client_id'],
                ]);
                if ($consent && is_array($consent['scopes'] ?? null)) {
                    $missing = array_diff($validated['scopes'], $consent['scopes']);
                    $alreadyConsented = empty($missing);
                }
            }
        }

        $prompt = strtolower(trim((string)($_GET['prompt'] ?? '')));
        $trusted = !empty($client['trusted']);
        $autoApprove = $userInfo !== null && $prompt !== 'consent' && ($trusted || $alreadyConsented);

        Response::json([
            'client' => [
                'client_id'    => (string)$client['client_id'],
                'name'         => (string)$client['name'],
                'description'  => (string)($client['description'] ?? ''),
                'logo_url'     => (string)($client['logo_url'] ?? ''),
                'homepage_url' => (string)($client['homepage_url'] ?? ''),
                'client_type'  => (string)($client['client_type'] ?? 'confidential'),
                'trusted'      => $trusted,
            ],
            'redirect_uri'      => $validated['redirect_uri'],
            'redirect_host'     => (string)(parse_url($validated['redirect_uri'], PHP_URL_HOST) ?: ''),
            'scopes'            => $scopeDetails,
            'scope_string'      => implode(' ', $validated['scopes']),
            'state'             => $validated['state'],
            'authenticated'     => $userInfo !== null,
            'user'              => $userInfo,
            'already_consented' => $alreadyConsented,
            'auto_approve'      => $autoApprove,
        ]);
    }

    /**
     * POST /oauth/authorize/approve (requires authenticated user JWT)
     */
    public static function authorizeApprove(array $user, array $body): void
    {
        $validated = self::validateAuthorizeParams($body);
        $client = $validated['client'];

        $rawCode = 'ac_' . bin2hex(random_bytes(24));
        $now = time();

        Database::oauthCodes()->insertOne([
            'code_hash'             => hash('sha256', $rawCode),
            'client_id'             => (string)$client['client_id'],
            'user_id'               => $user['sub'],
            'redirect_uri'          => $validated['redirect_uri'],
            'scope'                 => implode(' ', $validated['scopes']),
            'code_challenge'        => $validated['code_challenge'],
            'code_challenge_method' => $validated['code_challenge_method'],
            'nonce'                 => $validated['nonce'],
            'created_at'            => new UTCDateTime($now * 1000),
            'expires_at'            => new UTCDateTime(($now + self::CODE_TTL_SEC) * 1000),
        ]);

        // Record / merge user consent for Connected Apps & future seamless SSO
        $existingConsent = Database::oauthConsents()->findOne([
            'user_id'   => $user['sub'],
            'client_id' => (string)$client['client_id'],
        ]);
        $mergedScopes = $validated['scopes'];
        if ($existingConsent && is_array($existingConsent['scopes'] ?? null)) {
            $mergedScopes = array_values(array_unique(array_merge($existingConsent['scopes'], $validated['scopes'])));
        }
        Database::oauthConsents()->updateOne(
            ['user_id' => $user['sub'], 'client_id' => (string)$client['client_id']],
            [
                '$set' => [
                    'scopes'       => $mergedScopes,
                    'last_used_at' => new UTCDateTime($now * 1000),
                ],
                '$setOnInsert' => [
                    'granted_at' => new UTCDateTime($now * 1000),
                ],
            ],
            ['upsert' => true]
        );

        SecurityLogger::log('oauth_authorize', ClientIp::get(), [
            'user_id'   => $user['sub'],
            'client_id' => (string)$client['client_id'],
            'scopes'    => $validated['scopes'],
        ]);

        $redirectParams = ['code' => $rawCode];
        if ($validated['state'] !== '') {
            $redirectParams['state'] = $validated['state'];
        }

        Response::json([
            'redirect_to'     => self::appendQueryParams($validated['redirect_uri'], $redirectParams),
            'code_expires_in' => self::CODE_TTL_SEC,
        ]);
    }

    /**
     * POST /oauth/authorize/deny
     */
    public static function authorizeDeny(array $body): void
    {
        $validated = self::validateAuthorizeParams($body);
        $params = [
            'error'             => 'access_denied',
            'error_description' => 'The user denied the authorization request.',
        ];
        if ($validated['state'] !== '') {
            $params['state'] = $validated['state'];
        }
        Response::json([
            'redirect_to' => self::appendQueryParams($validated['redirect_uri'], $params),
        ]);
    }

    /**
     * Read token endpoint body supporting both application/x-www-form-urlencoded (RFC 6749) and JSON
     * with strict 32 KB size limit and JSON depth guard.
     */
    private static function readTokenParams(): array
    {
        $maxBytes = 32768;
        $ct = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
        $stream = @fopen('php://input', 'rb');
        $raw = '';
        if ($stream !== false) {
            $raw = (string)stream_get_contents($stream, $maxBytes + 1);
            fclose($stream);
            if (strlen($raw) > $maxBytes) {
                self::oauthError('invalid_request', 'Request payload too large.', 413);
            }
        }
        if (str_contains($ct, 'application/json')) {
            if ($raw === '') {
                return [];
            }
            try {
                $decoded = json_decode($raw, true, 8, JSON_THROW_ON_ERROR);
                return is_array($decoded) ? $decoded : [];
            } catch (\JsonException $e) {
                self::oauthError('invalid_request', 'Invalid JSON body.');
            }
        }
        if (!empty($_POST)) {
            return $_POST;
        }
        $parsed = [];
        parse_str($raw, $parsed);
        return is_array($parsed) ? $parsed : [];
    }

    /**
     * Extract client_id and client_secret from HTTP Basic Auth header or request body (RFC 6749 §2.3).
     *
     * @return array{client_id: string, client_secret: string}
     */
    private static function extractClientCredentials(array $params): array
    {
        $authHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
        if (preg_match('/^Basic\s+(\S+)$/i', trim((string)$authHeader), $m)) {
            $decoded = base64_decode($m[1], true);
            if ($decoded !== false && str_contains($decoded, ':')) {
                [$cid, $csec] = explode(':', $decoded, 2);
                return [
                    'client_id'     => urldecode($cid),
                    'client_secret' => urldecode($csec),
                ];
            }
        }
        return [
            'client_id'     => trim((string)($params['client_id'] ?? '')),
            'client_secret' => trim((string)($params['client_secret'] ?? '')),
        ];
    }

    /**
     * Authenticate an OAuth client for token/introspect endpoints.
     */
    private static function authenticateClient(string $clientId, string $clientSecret, bool $requireConfidential = false): array
    {
        if ($clientId === '') {
            self::oauthError('invalid_client', 'Missing client_id.', 401);
        }
        $client = Database::oauthClients()->findOne(['client_id' => $clientId, 'enabled' => true]);
        if (!$client) {
            self::oauthError('invalid_client', 'Unknown or disabled OAuth client.', 401);
        }

        $clientType = (string)($client['client_type'] ?? 'confidential');
        if ($requireConfidential && $clientType !== 'confidential') {
            self::oauthError('unauthorized_client', 'Confidential client authentication is required.', 401);
        }

        if ($clientType === 'confidential') {
            $storedHash = (string)($client['client_secret_hash'] ?? '');
            if ($clientSecret === '' || $storedHash === '' || !hash_equals($storedHash, hash('sha256', $clientSecret))) {
                self::oauthError('invalid_client', 'Invalid client_secret.', 401);
            }
        }

        return $client;
    }

    /**
     * POST /oauth/token
     */
    public static function token(): void
    {
        self::applyPublicCors();
        $ip = ClientIp::get();
        RateLimiter::enforce('oauth_token', $ip, 60, 60, $ip);

        $params = self::readTokenParams();
        $grantType = trim((string)($params['grant_type'] ?? ''));
        $creds = self::extractClientCredentials($params);

        if ($grantType === 'authorization_code') {
            self::handleAuthorizationCodeGrant($params, $creds);
        }
        if ($grantType === 'refresh_token') {
            self::handleRefreshTokenGrant($params, $creds);
        }
        if ($grantType === 'client_credentials') {
            self::handleClientCredentialsGrant($params, $creds);
        }

        self::oauthError('unsupported_grant_type', 'Supported grant_types: authorization_code, refresh_token, client_credentials.');
    }

    private static function handleAuthorizationCodeGrant(array $params, array $creds): never
    {
        $code        = trim((string)($params['code'] ?? ''));
        $redirectUri = trim((string)($params['redirect_uri'] ?? ''));
        $verifier    = trim((string)($params['code_verifier'] ?? ''));

        if ($code === '') {
            self::oauthError('invalid_request', 'Missing authorization code.');
        }

        $client = self::authenticateClient($creds['client_id'], $creds['client_secret']);

        // Single-use atomic consumption of authorization code
        $codeDoc = Database::oauthCodes()->findOneAndDelete(['code_hash' => hash('sha256', $code)]);
        if (!$codeDoc) {
            self::oauthError('invalid_grant', 'Authorization code is invalid, expired, or already used.');
        }

        $expiresMs = isset($codeDoc['expires_at']) ? $codeDoc['expires_at']->toDateTime()->getTimestamp() : 0;
        if ($expiresMs > 0 && time() > $expiresMs) {
            self::oauthError('invalid_grant', 'Authorization code has expired.');
        }
        if ((string)$codeDoc['client_id'] !== (string)$client['client_id']) {
            self::oauthError('invalid_grant', 'Authorization code was issued to a different client.');
        }
        // RFC 6749 §4.1.3: redirect_uri MUST be included and MUST match the exact redirect_uri from authorization
        if ($redirectUri === '' || !hash_equals((string)$codeDoc['redirect_uri'], $redirectUri)) {
            self::oauthError('invalid_grant', 'Missing or mismatched redirect_uri.');
        }

        // Verify PKCE S256 (mandatory if code_challenge was provided or if client is public)
        $storedChallenge = (string)($codeDoc['code_challenge'] ?? '');
        if ($storedChallenge !== '' || ($client['client_type'] ?? '') === 'public') {
            if ($verifier === '' || !preg_match('/^[A-Za-z0-9\-._~]{43,128}$/', $verifier)) {
                self::oauthError('invalid_grant', 'Missing or invalid PKCE code_verifier.');
            }
            $computed = WebAuthnService::base64UrlEncode(hash('sha256', $verifier, true));
            if (!hash_equals($storedChallenge, $computed)) {
                self::oauthError('invalid_grant', 'PKCE code_verifier verification failed.');
            }
        }

        $userId = (string)$codeDoc['user_id'];
        $userDoc = Database::users()->findOne(['_id' => new ObjectId($userId)]);
        if (!$userDoc || ($userDoc['status'] ?? 'active') !== 'active') {
            self::oauthError('invalid_grant', 'User account is disabled or no longer exists.');
        }

        $scopeStr = (string)($codeDoc['scope'] ?? 'openid profile');
        $nonce    = (string)($codeDoc['nonce'] ?? '');
        self::issueUserTokenResponse($client, $userDoc, $scopeStr, $nonce);
    }

    private static function handleRefreshTokenGrant(array $params, array $creds): never
    {
        $refreshToken = trim((string)($params['refresh_token'] ?? ''));
        if ($refreshToken === '') {
            self::oauthError('invalid_request', 'Missing refresh_token.');
        }

        $client = self::authenticateClient($creds['client_id'], $creds['client_secret']);
        $hash = hash('sha256', $refreshToken);
        $clientIdStr = (string)$client['client_id'];

        // Atomic single-use rotation: prevents concurrent TOCTOU bypass of Refresh Token Reuse Detection
        $tokenDoc = Database::oauthTokens()->findOneAndUpdate(
            [
                'token_hash' => $hash,
                'token_type' => 'refresh',
                'client_id'  => $clientIdStr,
                'revoked'    => false,
            ],
            ['$set' => ['revoked' => true]],
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_BEFORE]
        );

        if (!$tokenDoc) {
            // Check if an already-revoked token is being replayed -> revoke entire token family!
            $existing = Database::oauthTokens()->findOne([
                'token_hash' => $hash,
                'token_type' => 'refresh',
                'client_id'  => $clientIdStr,
            ]);
            if ($existing && !empty($existing['revoked'])) {
                if (!empty($existing['family_id'])) {
                    Database::oauthTokens()->updateMany(
                        ['family_id' => (string)$existing['family_id']],
                        ['$set' => ['revoked' => true]]
                    );
                }
                SecurityLogger::log('brute_force', ClientIp::get(), [
                    'reason'    => 'oauth_refresh_token_reuse',
                    'client_id' => $clientIdStr,
                ]);
                self::oauthError('invalid_grant', 'Refresh token has been revoked.');
            }
            self::oauthError('invalid_grant', 'Invalid refresh_token.');
        }

        $expTs = isset($tokenDoc['expires_at']) ? $tokenDoc['expires_at']->toDateTime()->getTimestamp() : 0;
        if ($expTs > 0 && time() > $expTs) {
            self::oauthError('invalid_grant', 'Refresh token has expired.');
        }

        $userId = (string)$tokenDoc['user_id'];
        $userDoc = Database::users()->findOne(['_id' => new ObjectId($userId)]);
        if (!$userDoc || ($userDoc['status'] ?? 'active') !== 'active') {
            self::oauthError('invalid_grant', 'User account is disabled or no longer exists.');
        }

        $scopeStr = (string)($tokenDoc['scope'] ?? 'openid profile offline_access');
        $familyId = (string)($tokenDoc['family_id'] ?? bin2hex(random_bytes(12)));
        self::issueUserTokenResponse($client, $userDoc, $scopeStr, '', $familyId);
    }

    private static function handleClientCredentialsGrant(array $params, array $creds): never
    {
        $client = self::authenticateClient($creds['client_id'], $creds['client_secret'], true);
        $allowed = is_array($client['allowed_scopes'] ?? null) ? $client['allowed_scopes'] : ['openid'];
        $scopes = self::parseRequestedScopes((string)($params['scope'] ?? ''), $allowed);
        $now = time();

        $accessToken = OidcKeyService::signJwt([
            'iss'       => self::issuer(),
            'sub'       => (string)$client['client_id'],
            'aud'       => (string)$client['client_id'],
            'jti'       => bin2hex(random_bytes(16)),
            'iat'       => $now,
            'exp'       => $now + self::ACCESS_TOKEN_TTL_SEC,
            'scope'     => implode(' ', $scopes),
            'token_use' => 'client_credentials',
        ]);

        header('Cache-Control: no-store');
        header('Pragma: no-cache');
        Response::json([
            'access_token' => $accessToken,
            'token_type'   => 'Bearer',
            'expires_in'   => self::ACCESS_TOKEN_TTL_SEC,
            'scope'        => implode(' ', $scopes),
        ]);
    }

    private static function issueUserTokenResponse(
        array $client,
        array $userDoc,
        string $scopeStr,
        string $nonce = '',
        ?string $familyId = null
    ): never {
        $now      = time();
        $iss      = self::issuer();
        $userId   = (string)$userDoc['_id'];
        $clientId = (string)$client['client_id'];
        $scopes   = array_values(array_filter(explode(' ', trim($scopeStr))));
        $role     = (string)($userDoc['role'] ?? 'user');
        $plan     = $role === 'admin' ? 'business' : (string)($userDoc['plan'] ?? 'free');

        $accessToken = OidcKeyService::signJwt([
            'iss'       => $iss,
            'sub'       => $userId,
            'aud'       => $clientId,
            'jti'       => bin2hex(random_bytes(16)),
            'iat'       => $now,
            'exp'       => $now + self::ACCESS_TOKEN_TTL_SEC,
            'scope'     => implode(' ', $scopes),
            'token_use' => 'access',
        ]);

        $response = [
            'access_token' => $accessToken,
            'token_type'   => 'Bearer',
            'expires_in'   => self::ACCESS_TOKEN_TTL_SEC,
            'scope'        => implode(' ', $scopes),
        ];

        // OpenID Connect ID Token (when openid scope granted)
        if (in_array('openid', $scopes, true)) {
            $idClaims = [
                'iss' => $iss,
                'sub' => $userId,
                'aud' => $clientId,
                'iat' => $now,
                'exp' => $now + self::ACCESS_TOKEN_TTL_SEC,
            ];
            if ($nonce !== '') {
                $idClaims['nonce'] = $nonce;
            }
            if (in_array('profile', $scopes, true)) {
                $idClaims['preferred_username'] = (string)$userDoc['username'];
                $idClaims['name']               = (string)$userDoc['username'];
                $idClaims['role']               = $role;
            }
            if (in_array('email', $scopes, true) && !empty($userDoc['email'])) {
                $idClaims['email'] = (string)$userDoc['email'];
            }
            if (in_array('plan', $scopes, true)) {
                $idClaims['plan'] = $plan;
            }
            $response['id_token'] = OidcKeyService::signJwt($idClaims);
        }

        // Refresh Token (when offline_access scope granted)
        if (in_array('offline_access', $scopes, true)) {
            $rawRefresh = 'rt_' . bin2hex(random_bytes(32));
            Database::oauthTokens()->insertOne([
                'token_hash' => hash('sha256', $rawRefresh),
                'token_type' => 'refresh',
                'client_id'  => $clientId,
                'user_id'    => $userId,
                'scope'      => implode(' ', $scopes),
                'family_id'  => $familyId ?? bin2hex(random_bytes(12)),
                'revoked'    => false,
                'created_at' => new UTCDateTime($now * 1000),
                'expires_at' => new UTCDateTime(($now + self::REFRESH_TOKEN_TTL_SEC) * 1000),
            ]);
            $response['refresh_token'] = $rawRefresh;
        }

        header('Cache-Control: no-store');
        header('Pragma: no-cache');
        Response::json($response);
    }

    /**
     * GET / POST /oauth/userinfo (OIDC UserInfo Endpoint)
     */
    public static function userinfo(): void
    {
        self::applyPublicCors();
        $header = $_SERVER['HTTP_AUTHORIZATION'] ?? $_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? '';
        if (!preg_match('/Bearer\s+(\S+)/i', (string)$header, $m)) {
            self::oauthError('invalid_token', 'Missing Bearer access token.', 401);
        }
        $claims = OidcKeyService::verifyJwt($m[1]);
        if (!$claims || ($claims['token_use'] ?? '') !== 'access' || empty($claims['sub'])) {
            self::oauthError('invalid_token', 'Invalid or expired OAuth access token.', 401);
        }
        $jti = isset($claims['jti']) ? (string)$claims['jti'] : null;
        $iat = (int)($claims['iat'] ?? 0);
        if (TokenRevocation::isTokenRevoked($jti) || TokenRevocation::isIssuedBeforeInvalidation((string)$claims['sub'], $iat, $jti)) {
            self::oauthError('invalid_token', 'Token has been revoked.', 401);
        }

        $userDoc = Database::users()->findOne(['_id' => new ObjectId((string)$claims['sub'])]);
        if (!$userDoc || ($userDoc['status'] ?? 'active') !== 'active') {
            self::oauthError('invalid_token', 'User account is unavailable.', 401);
        }

        $scopes = array_values(array_filter(explode(' ', (string)($claims['scope'] ?? ''))));
        $role = (string)($userDoc['role'] ?? 'user');
        $plan = $role === 'admin' ? 'business' : (string)($userDoc['plan'] ?? 'free');

        $out = ['sub' => (string)$userDoc['_id']];
        if (in_array('profile', $scopes, true)) {
            $out['preferred_username'] = (string)$userDoc['username'];
            $out['name']               = (string)$userDoc['username'];
            $out['role']               = $role;
        }
        if (in_array('email', $scopes, true)) {
            $out['email'] = $userDoc['email'] ?? null;
        }
        if (in_array('plan', $scopes, true)) {
            $out['plan'] = $plan;
        }
        if (isset($userDoc['updated_at'])) {
            $out['updated_at'] = $userDoc['updated_at']->toDateTime()->getTimestamp();
        }

        Response::json($out);
    }

    /**
     * POST /oauth/revoke (RFC 7009 — enforces client authentication & token ownership)
     */
    public static function revoke(): void
    {
        self::applyPublicCors();
        $params = self::readTokenParams();
        $creds = self::extractClientCredentials($params);
        $client = self::authenticateClient($creds['client_id'], $creds['client_secret'], false);
        $clientIdStr = (string)$client['client_id'];

        $token = trim((string)($params['token'] ?? ''));
        if ($token === '') {
            Response::json(['revoked' => true]);
        }

        if (str_starts_with($token, 'rt_')) {
            Database::oauthTokens()->updateOne(
                ['token_hash' => hash('sha256', $token), 'client_id' => $clientIdStr],
                ['$set' => ['revoked' => true]]
            );
        } else {
            $claims = OidcKeyService::verifyJwt($token);
            if ($claims && !empty($claims['jti']) && (string)($claims['aud'] ?? '') === $clientIdStr) {
                TokenRevocation::revokeToken((string)$claims['jti'], (int)($claims['exp'] ?? (time() + 3600)));
            }
        }

        Response::json(['revoked' => true]);
    }

    /**
     * POST /oauth/introspect (RFC 7662 — confidential clients only)
     */
    public static function introspect(): void
    {
        self::applyPublicCors();
        $params = self::readTokenParams();
        $creds = self::extractClientCredentials($params);
        $client = self::authenticateClient($creds['client_id'], $creds['client_secret'], true);

        $token = trim((string)($params['token'] ?? ''));
        if ($token === '') {
            Response::json(['active' => false]);
        }

        if (str_starts_with($token, 'rt_')) {
            $doc = Database::oauthTokens()->findOne(['token_hash' => hash('sha256', $token), 'client_id' => (string)$client['client_id']]);
            if (!$doc || !empty($doc['revoked'])) {
                Response::json(['active' => false]);
            }
            $exp = isset($doc['expires_at']) ? $doc['expires_at']->toDateTime()->getTimestamp() : 0;
            if ($exp > 0 && time() > $exp) {
                Response::json(['active' => false]);
            }
            $owner = AuthController::getLiveUserStatus((string)$doc['user_id']);
            if (!$owner || ($owner['status'] ?? 'active') !== 'active') {
                Response::json(['active' => false]);
            }
            Response::json([
                'active'     => true,
                'token_type' => 'refresh_token',
                'sub'        => (string)$doc['user_id'],
                'client_id'  => (string)$doc['client_id'],
                'scope'      => (string)($doc['scope'] ?? ''),
                'exp'        => $exp,
            ]);
        }

        $claims = OidcKeyService::verifyJwt($token);
        if (!$claims || (string)($claims['aud'] ?? '') !== (string)$client['client_id']) {
            Response::json(['active' => false]);
        }
        $jti = isset($claims['jti']) ? (string)$claims['jti'] : null;
        $iat = (int)($claims['iat'] ?? 0);
        $sub = (string)($claims['sub'] ?? '');
        if (TokenRevocation::isTokenRevoked($jti)) {
            Response::json(['active' => false]);
        }
        if (($claims['token_use'] ?? '') !== 'client_credentials') {
            if ($sub === '' || TokenRevocation::isIssuedBeforeInvalidation($sub, $iat, $jti)) {
                Response::json(['active' => false]);
            }
            $owner = AuthController::getLiveUserStatus($sub);
            if (!$owner || ($owner['status'] ?? 'active') !== 'active') {
                Response::json(['active' => false]);
            }
        }

        Response::json([
            'active'     => true,
            'token_type' => 'Bearer',
            'sub'        => $sub,
            'client_id'  => (string)($claims['aud'] ?? ''),
            'scope'      => (string)($claims['scope'] ?? ''),
            'iss'        => (string)($claims['iss'] ?? ''),
            'iat'        => $iat,
            'exp'        => (int)($claims['exp'] ?? 0),
        ]);
    }

    // =========================================================================
    // DEVELOPER OAUTH APPS CRUD (Dashboard JWT)
    // =========================================================================

    private static function formatClient(array $doc, ?string $rawSecretOnce = null): array
    {
        $clientType = (string)($doc['client_type'] ?? 'confidential');
        $out = [
            'id'             => (string)$doc['_id'],
            'client_id'      => (string)$doc['client_id'],
            'name'           => (string)$doc['name'],
            'description'    => (string)($doc['description'] ?? ''),
            'logo_url'       => (string)($doc['logo_url'] ?? ''),
            'homepage_url'   => (string)($doc['homepage_url'] ?? ''),
            'client_type'    => $clientType,
            'redirect_uris'  => is_array($doc['redirect_uris'] ?? null) ? array_values($doc['redirect_uris']) : [],
            'allowed_scopes' => is_array($doc['allowed_scopes'] ?? null) ? array_values($doc['allowed_scopes']) : array_keys(self::SUPPORTED_SCOPES),
            'trusted'        => !empty($doc['trusted']),
            'enabled'        => (bool)($doc['enabled'] ?? true),
            'created_at'     => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
        ];
        if ($clientType === 'confidential') {
            $out['client_secret'] = $rawSecretOnce ?? (!empty($doc['client_secret_prefix']) ? ($doc['client_secret_prefix'] . '••••••••') : '••••••••');
        } else {
            $out['client_secret'] = null;
        }
        return $out;
    }

    /**
     * GET /oauth/clients
     */
    public static function listClients(array $user): void
    {
        $isAdminAll = (($user['role'] ?? 'user') === 'admin') && (($_GET['scope'] ?? '') === 'all');
        $filter = $isAdminAll ? [] : ['user_id' => $user['sub']];
        $cursor = Database::oauthClients()->find($filter, ['sort' => ['created_at' => -1]]);

        $items = [];
        foreach ($cursor as $doc) {
            $formatted = self::formatClient($doc);
            $formatted['users_count'] = Database::oauthConsents()->countDocuments(['client_id' => (string)$doc['client_id']]);
            $items[] = $formatted;
        }

        $iss = self::issuer();
        Response::json([
            'data'      => $items,
            'count'     => count($items),
            'endpoints' => [
                'issuer'        => $iss,
                'discovery'     => "{$iss}/.well-known/openid-configuration",
                'jwks'          => "{$iss}/.well-known/jwks.json",
                'authorize'     => "{$iss}/oauth/authorize",
                'token'         => "{$iss}/oauth/token",
                'userinfo'      => "{$iss}/oauth/userinfo",
                'revoke'        => "{$iss}/oauth/revoke",
                'introspect'    => "{$iss}/oauth/introspect",
            ],
        ]);
    }

    /**
     * POST /oauth/clients
     */
    public static function createClient(array $user, array $body): void
    {
        $name = trim((string)($body['name'] ?? ''));
        if ($name === '' || mb_strlen($name) > 80) {
            Response::error('name is required (max 80 chars)', 400);
        }

        $isAdmin = ($user['role'] ?? 'user') === 'admin';
        if (!$isAdmin) {
            $plan = (string)($user['plan'] ?? 'free');
            $limit = self::CLIENT_LIMITS[$plan] ?? 5;
            $current = Database::oauthClients()->countDocuments(['user_id' => $user['sub']]);
            if ($current >= $limit) {
                Response::error("OAuth App limit reached ({$current}/{$limit}) for your plan.", 403);
            }
        }

        $clientType = in_array($body['client_type'] ?? 'confidential', ['confidential', 'public'], true)
            ? (string)$body['client_type']
            : 'confidential';
        $redirectUris = self::validateRedirectUris($body['redirect_uris'] ?? []);

        $allowedScopes = array_keys(self::SUPPORTED_SCOPES);
        if (is_array($body['allowed_scopes'] ?? null) && !empty($body['allowed_scopes'])) {
            $filtered = [];
            foreach ($body['allowed_scopes'] as $s) {
                $s = strtolower(trim((string)$s));
                if (isset(self::SUPPORTED_SCOPES[$s])) {
                    $filtered[] = $s;
                }
            }
            if (!empty($filtered)) {
                $allowedScopes = array_values(array_unique($filtered));
            }
        }

        $description = mb_substr(trim((string)($body['description'] ?? '')), 0, 240);
        $homepageUrl = trim((string)($body['homepage_url'] ?? ''));
        if ($homepageUrl !== '' && (!filter_var($homepageUrl, FILTER_VALIDATE_URL) || !preg_match('#^https?://#i', $homepageUrl))) {
            Response::error('homepage_url must be a valid http/https URL.', 400);
        }
        $logoUrl = trim((string)($body['logo_url'] ?? ''));
        if ($logoUrl !== '' && (!filter_var($logoUrl, FILTER_VALIDATE_URL) || !preg_match('#^https?://#i', $logoUrl))) {
            Response::error('logo_url must be a valid http/https URL.', 400);
        }

        $trusted = $isAdmin && !empty($body['trusted']);
        $clientId = 'app_' . bin2hex(random_bytes(12));
        $rawSecret = $clientType === 'confidential' ? ('cs_' . bin2hex(random_bytes(24))) : null;

        $now = new UTCDateTime();
        $doc = [
            'user_id'              => $user['sub'],
            'client_id'            => $clientId,
            'client_secret_hash'   => $rawSecret !== null ? hash('sha256', $rawSecret) : null,
            'client_secret_prefix' => $rawSecret !== null ? substr($rawSecret, 0, 9) : null,
            'name'                 => $name,
            'description'          => $description,
            'logo_url'             => $logoUrl,
            'homepage_url'         => $homepageUrl,
            'client_type'          => $clientType,
            'redirect_uris'        => $redirectUris,
            'allowed_scopes'       => $allowedScopes,
            'trusted'              => $trusted,
            'enabled'              => true,
            'created_at'           => $now,
            'updated_at'           => $now,
        ];

        $res = Database::oauthClients()->insertOne($doc);
        $doc['_id'] = $res->getInsertedId();

        Response::json([
            'message' => 'OAuth App created',
            'data'    => self::formatClient($doc, $rawSecret),
        ], 201);
    }

    /**
     * PUT/PATCH /oauth/clients/{id}
     */
    public static function updateClient(array $user, string $id, array $body): void
    {
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $isAdmin = ($user['role'] ?? 'user') === 'admin';
        $filter = $isAdmin ? ['_id' => $oid] : ['_id' => $oid, 'user_id' => $user['sub']];
        $existing = Database::oauthClients()->findOne($filter);
        if (!$existing) {
            Response::error('OAuth App not found', 404);
        }

        $update = ['updated_at' => new UTCDateTime()];
        if (array_key_exists('name', $body)) {
            $name = trim((string)$body['name']);
            if ($name === '' || mb_strlen($name) > 80) {
                Response::error('name must be 1-80 chars', 400);
            }
            $update['name'] = $name;
        }
        if (array_key_exists('description', $body)) {
            $update['description'] = mb_substr(trim((string)$body['description']), 0, 240);
        }
        if (array_key_exists('homepage_url', $body)) {
            $hp = trim((string)$body['homepage_url']);
            if ($hp !== '' && (!filter_var($hp, FILTER_VALIDATE_URL) || !preg_match('#^https?://#i', $hp))) {
                Response::error('Invalid homepage_url', 400);
            }
            $update['homepage_url'] = $hp;
        }
        if (array_key_exists('logo_url', $body)) {
            $lu = trim((string)$body['logo_url']);
            if ($lu !== '' && (!filter_var($lu, FILTER_VALIDATE_URL) || !preg_match('#^https?://#i', $lu))) {
                Response::error('Invalid logo_url', 400);
            }
            $update['logo_url'] = $lu;
        }
        if (array_key_exists('redirect_uris', $body)) {
            $update['redirect_uris'] = self::validateRedirectUris($body['redirect_uris']);
        }
        if (array_key_exists('allowed_scopes', $body) && is_array($body['allowed_scopes'])) {
            $filtered = [];
            foreach ($body['allowed_scopes'] as $s) {
                $s = strtolower(trim((string)$s));
                if (isset(self::SUPPORTED_SCOPES[$s])) {
                    $filtered[] = $s;
                }
            }
            if (!empty($filtered)) {
                $update['allowed_scopes'] = array_values(array_unique($filtered));
            }
        }
        if (array_key_exists('enabled', $body)) {
            $update['enabled'] = (bool)$body['enabled'];
        }
        if ($isAdmin && array_key_exists('trusted', $body)) {
            $update['trusted'] = (bool)$body['trusted'];
        }

        $res = Database::oauthClients()->findOneAndUpdate(
            $filter,
            ['$set' => $update],
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );

        Response::json(['message' => 'OAuth App updated', 'data' => self::formatClient($res)]);
    }

    /**
     * POST /oauth/clients/{id}/rotate
     */
    public static function rotateClientSecret(array $user, string $id): void
    {
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $isAdmin = ($user['role'] ?? 'user') === 'admin';
        $filter = $isAdmin ? ['_id' => $oid] : ['_id' => $oid, 'user_id' => $user['sub']];
        $existing = Database::oauthClients()->findOne($filter);
        if (!$existing) {
            Response::error('OAuth App not found', 404);
        }
        if (($existing['client_type'] ?? 'confidential') !== 'confidential') {
            Response::error('Public (PKCE) OAuth apps do not use a client_secret.', 400);
        }

        $rawSecret = 'cs_' . bin2hex(random_bytes(24));
        $res = Database::oauthClients()->findOneAndUpdate(
            $filter,
            ['$set' => [
                'client_secret_hash'   => hash('sha256', $rawSecret),
                'client_secret_prefix' => substr($rawSecret, 0, 9),
                'updated_at'           => new UTCDateTime(),
            ]],
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );

        Response::json([
            'message' => 'Client secret rotated',
            'data'    => self::formatClient($res, $rawSecret),
        ]);
    }

    /**
     * DELETE /oauth/clients/{id}
     */
    public static function deleteClient(array $user, string $id): void
    {
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $isAdmin = ($user['role'] ?? 'user') === 'admin';
        $filter = $isAdmin ? ['_id' => $oid] : ['_id' => $oid, 'user_id' => $user['sub']];
        $existing = Database::oauthClients()->findOne($filter);
        if (!$existing) {
            Response::error('OAuth App not found', 404);
        }

        $cid = (string)$existing['client_id'];
        Database::oauthClients()->deleteOne(['_id' => $oid]);
        Database::oauthCodes()->deleteMany(['client_id' => $cid]);
        Database::oauthTokens()->deleteMany(['client_id' => $cid]);
        Database::oauthConsents()->deleteMany(['client_id' => $cid]);

        Response::json(['message' => 'OAuth App deleted']);
    }

    // =========================================================================
    // USER CONNECTED APPS / CONSENTS (Profile Page)
    // =========================================================================

    /**
     * GET /oauth/consents
     */
    public static function listConsents(array $user): void
    {
        $cursor = Database::oauthConsents()->find(
            ['user_id' => $user['sub']],
            ['sort' => ['last_used_at' => -1]]
        );

        $items = [];
        foreach ($cursor as $doc) {
            $cid = (string)($doc['client_id'] ?? '');
            $client = $cid !== '' ? Database::oauthClients()->findOne(['client_id' => $cid]) : null;
            if (!$client) {
                continue;
            }
            $items[] = [
                'client_id'    => $cid,
                'app_name'     => (string)($client['name'] ?? $cid),
                'homepage_url' => (string)($client['homepage_url'] ?? ''),
                'trusted'      => !empty($client['trusted']),
                'scopes'       => is_array($doc['scopes'] ?? null) ? array_values($doc['scopes']) : [],
                'granted_at'   => isset($doc['granted_at']) ? $doc['granted_at']->toDateTime()->format(DATE_ATOM) : null,
                'last_used_at' => isset($doc['last_used_at']) ? $doc['last_used_at']->toDateTime()->format(DATE_ATOM) : null,
            ];
        }

        Response::json(['data' => $items, 'count' => count($items)]);
    }

    /**
     * DELETE /oauth/consents/{clientId}
     */
    public static function revokeConsent(array $user, string $clientId): void
    {
        Database::oauthConsents()->deleteOne([
            'user_id'   => $user['sub'],
            'client_id' => $clientId,
        ]);
        Database::oauthTokens()->updateMany(
            ['user_id' => $user['sub'], 'client_id' => $clientId],
            ['$set' => ['revoked' => true]]
        );
        Response::json(['message' => 'App access revoked']);
    }
}
