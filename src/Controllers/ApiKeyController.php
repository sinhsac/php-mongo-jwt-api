<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Database;
use App\Response;
use App\Security\InputSanitizer;
use App\Services\QuotaService;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

class ApiKeyController
{
    private const KEY_CACHE_TTL = 15; // seconds
    private const LAST_USED_THROTTLE = 60; // update DB last_used_at at most once per 60s
    private const ALLOWED_SCOPES = ['collect', 'read'];

    private static function cacheDir(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/cache/apikeys';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir;
    }

    private static function generateKey(): string
    {
        return 'ak_' . bin2hex(random_bytes(24)); // ak_ + 48 hex chars
    }

    private static function hashKey(string $rawKey): string
    {
        return hash('sha256', $rawKey);
    }

    private static function validateDomains(mixed $domains): array
    {
        if (!is_array($domains) || empty($domains)) {
            Response::error('allowed_domains must be a non-empty array of domains (e.g. ["example.com", "*.example.com"])', 400);
        }
        if (count($domains) > 50) {
            Response::error('Maximum 50 allowed domains per API key', 400);
        }
        $clean = [];
        foreach ($domains as $d) {
            $d = strtolower(trim((string)$d));
            if ($d === '' || strlen($d) > 255) {
                continue;
            }
            $clean[] = $d;
        }
        $clean = array_values(array_unique($clean));
        if (empty($clean)) {
            Response::error('allowed_domains must contain at least one valid domain', 400);
        }
        return $clean;
    }

    private static function validateSchemas(mixed $schemas): ?array
    {
        if ($schemas === null || $schemas === '') {
            return null;
        }
        if (!is_array($schemas)) {
            Response::error('allowed_schemas must be an array of schema names or null', 400);
        }
        if (empty($schemas)) {
            return null;
        }
        $clean = [];
        foreach ($schemas as $s) {
            $s = trim((string)$s);
            if ($s === '') {
                continue;
            }
            if (!preg_match('/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/', $s)) {
                Response::error("Invalid schema name in allowed_schemas: {$s}", 400);
            }
            $clean[] = $s;
        }
        return empty($clean) ? null : array_values(array_unique($clean));
    }

    private static function validateScopes(mixed $scopes): array
    {
        if ($scopes === null || $scopes === '') {
            return ['collect'];
        }
        if (!is_array($scopes)) {
            Response::error('scopes must be an array containing "collect" and/or "read"', 400);
        }
        $clean = [];
        foreach ($scopes as $s) {
            $s = strtolower(trim((string)$s));
            if (in_array($s, self::ALLOWED_SCOPES, true)) {
                $clean[] = $s;
            }
        }
        $clean = array_values(array_unique($clean));
        if (empty($clean)) {
            Response::error('At least one valid scope ("collect" or "read") is required', 400);
        }
        return $clean;
    }

    private static function validateHiddenFields(mixed $fields): array
    {
        if (!is_array($fields) || empty($fields)) {
            return [];
        }
        $clean = [];
        foreach ($fields as $f) {
            $f = trim((string)$f);
            if ($f !== '' && preg_match('/^[a-zA-Z0-9_.\-]{1,64}$/', $f)) {
                $clean[] = $f;
            }
        }
        return array_values(array_unique($clean));
    }

    private static function format(array $doc, ?string $rawKeyOnce = null): array
    {
        $prefix = $doc['key_prefix'] ?? (isset($doc['key']) ? substr((string)$doc['key'], 0, 10) : 'ak_*******');
        $last4  = $doc['key_last4']  ?? (isset($doc['key']) ? substr((string)$doc['key'], -4) : '****');
        $masked = $prefix . '...' . $last4;

        return [
            'id'              => (string)$doc['_id'],
            'project_id'      => (string)($doc['project_id'] ?? ProjectController::DEFAULT_PROJECT),
            'name'            => $doc['name'] ?? '',
            'key'             => $rawKeyOnce ?? $masked,
            'key_prefix'      => $prefix,
            'allowed_domains' => $doc['allowed_domains'] ?? [],
            'allowed_schemas' => $doc['allowed_schemas'] ?? null,
            'scopes'          => $doc['scopes'] ?? ['collect'],
            'hidden_fields'   => $doc['hidden_fields'] ?? [],
            'enabled'         => (bool)($doc['enabled'] ?? true),
            'created_at'      => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
            'last_used_at'    => isset($doc['last_used_at']) ? $doc['last_used_at']->toDateTime()->format(DATE_ATOM) : null,
        ];
    }

    public static function list(array $user): void
    {
        $projectId = ProjectController::resolveProjectId($user['sub']);
        $filter = array_merge(['user_id' => $user['sub']], ProjectController::projectFilter($projectId));
        $cursor = Database::apiKeys()->find(
            $filter,
            ['sort' => ['created_at' => -1]]
        );
        $data = [];
        foreach ($cursor as $doc) {
            $data[] = self::format($doc);
        }
        Response::json(['data' => $data, 'count' => count($data)]);
    }

    public static function create(array $user, array $body): void
    {
        $name = trim((string)($body['name'] ?? ''));
        if ($name === '' || mb_strlen($name) > 80) {
            Response::error('name is required (max 80 chars)', 400);
        }

        QuotaService::enforceResourceQuota($user['sub'], 'api_keys', 1, $user['role'] ?? null);
        $projectId = ProjectController::resolveProjectId($user['sub']);

        $domains = self::validateDomains($body['allowed_domains'] ?? []);
        $schemas = self::validateSchemas($body['allowed_schemas'] ?? null);
        $scopes  = self::validateScopes($body['scopes'] ?? ['collect']);
        $hidden  = self::validateHiddenFields($body['hidden_fields'] ?? []);

        $rawKey = self::generateKey();
        $keyHash = self::hashKey($rawKey);

        $doc = [
            'user_id'         => $user['sub'],
            'project_id'      => $projectId,
            'name'            => $name,
            'key_hash'        => $keyHash,
            'key_prefix'      => substr($rawKey, 0, 10),
            'key_last4'       => substr($rawKey, -4),
            'allowed_domains' => $domains,
            'allowed_schemas' => $schemas,
            'scopes'          => $scopes,
            'hidden_fields'   => $hidden,
            'enabled'         => true,
            'created_at'      => new UTCDateTime(),
            'last_used_at'    => null,
        ];

        $result = Database::apiKeys()->insertOne($doc);
        $doc['_id'] = $result->getInsertedId();
        QuotaService::adjustResourceCount($user['sub'], 'api_keys', 1);

        Response::json([
            'message' => 'API Key created. Store the full key now – it will not be shown again.',
            'data'    => self::format($doc, $rawKey),
        ], 201);
    }

    public static function get(array $user, string $id): void
    {
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $doc = Database::apiKeys()->findOne([
            '_id'     => $oid,
            'user_id' => $user['sub'],
        ]);
        if (!$doc) {
            Response::error('API Key not found', 404);
        }
        Response::json(['data' => self::format($doc)]);
    }

    public static function update(array $user, string $id, array $body): void
    {
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $update = ['updated_at' => new UTCDateTime()];

        if (array_key_exists('name', $body)) {
            $name = trim((string)$body['name']);
            if ($name === '' || mb_strlen($name) > 80) {
                Response::error('name must be 1-80 characters', 400);
            }
            $update['name'] = $name;
        }
        if (array_key_exists('allowed_domains', $body)) {
            $update['allowed_domains'] = self::validateDomains($body['allowed_domains']);
        }
        if (array_key_exists('allowed_schemas', $body)) {
            $update['allowed_schemas'] = self::validateSchemas($body['allowed_schemas']);
        }
        if (array_key_exists('scopes', $body)) {
            $update['scopes'] = self::validateScopes($body['scopes']);
        }
        if (array_key_exists('hidden_fields', $body)) {
            $update['hidden_fields'] = self::validateHiddenFields($body['hidden_fields']);
        }
        if (array_key_exists('enabled', $body)) {
            $update['enabled'] = (bool)$body['enabled'];
        }

        $result = Database::apiKeys()->findOneAndUpdate(
            ['_id' => $oid, 'user_id' => $user['sub']],
            ['$set' => $update],
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );

        if (!$result) {
            Response::error('API Key not found', 404);
        }

        self::invalidateCacheForDoc($result);
        Response::json(['message' => 'Updated', 'data' => self::format($result)]);
    }

    public static function rotate(array $user, string $id): void
    {
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $existing = Database::apiKeys()->findOne(['_id' => $oid, 'user_id' => $user['sub']]);
        if (!$existing) {
            Response::error('API Key not found', 404);
        }

        self::invalidateCacheForDoc($existing);

        $rawKey = self::generateKey();
        $keyHash = self::hashKey($rawKey);

        $result = Database::apiKeys()->findOneAndUpdate(
            ['_id' => $oid, 'user_id' => $user['sub']],
            [
                '$set' => [
                    'key_hash'   => $keyHash,
                    'key_prefix' => substr($rawKey, 0, 10),
                    'key_last4'  => substr($rawKey, -4),
                    'updated_at' => new UTCDateTime(),
                ],
                '$unset' => ['key' => ''],
            ],
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );

        Response::json([
            'message' => 'API Key rotated. Store the new key now – the previous key is revoked immediately.',
            'data'    => self::format($result, $rawKey),
        ]);
    }

    public static function delete(array $user, string $id): void
    {
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $existing = Database::apiKeys()->findOne(['_id' => $oid, 'user_id' => $user['sub']]);
        if (!$existing) {
            Response::error('API Key not found', 404);
        }

        Database::apiKeys()->deleteOne(['_id' => $oid, 'user_id' => $user['sub']]);
        self::invalidateCacheForDoc($existing);
        QuotaService::adjustResourceCount($user['sub'], 'api_keys', -1);

        Response::json(['message' => 'API Key deleted']);
    }

    public static function resolveFromRequest(): ?array
    {
        $key = null;

        $header = $_SERVER['HTTP_X_API_KEY'] ?? $_SERVER['HTTP_API_KEY'] ?? '';
        if ($header !== '') {
            $key = trim((string)$header);
        }

        if ($key === null || $key === '') {
            $key = $_GET['api_key'] ?? $_GET['key'] ?? null;
        }

        if (($key === null || $key === '') && ($_SERVER['REQUEST_METHOD'] ?? '') !== 'GET') {
            $json = InputSanitizer::readJsonBody(65536);
            $key = $json['api_key'] ?? $json['key'] ?? null;
        }

        if (!$key || !is_string($key) || strlen($key) > 128 || !str_starts_with($key, 'ak_')) {
            return null;
        }

        $keyHash = self::hashKey($key);
        $cacheFile = self::cacheDir() . '/' . $keyHash . '.json';

        if (file_exists($cacheFile)) {
            $mtime = @filemtime($cacheFile);
            if ($mtime !== false && (time() - $mtime) < self::KEY_CACHE_TTL) {
                $cached = json_decode((string)@file_get_contents($cacheFile), true);
                if (is_array($cached)) {
                    if (!empty($cached['_miss'])) {
                        return null;
                    }
                    return $cached;
                }
            }
        }

        $doc = Database::apiKeys()->findOne([
            '$or' => [
                ['key_hash' => $keyHash],
                ['key'      => $key],
            ],
            'enabled' => true,
        ]);

        if (!$doc) {
            // Do NOT cache invalid/missing keys to disk (prevents Inode/Disk DoS from random invalid keys)
            return null;
        }

        $normalized = [
            'id'              => (string)$doc['_id'],
            'user_id'         => (string)$doc['user_id'],
            'project_id'      => (string)($doc['project_id'] ?? ProjectController::DEFAULT_PROJECT),
            'name'            => (string)($doc['name'] ?? ''),
            'allowed_domains' => $doc['allowed_domains'] ?? [],
            'allowed_schemas' => $doc['allowed_schemas'] ?? null,
            'scopes'          => $doc['scopes'] ?? ['collect'],
            'hidden_fields'   => $doc['hidden_fields'] ?? [],
            'enabled'         => (bool)($doc['enabled'] ?? true),
            'key_hash'        => $keyHash,
        ];

        @file_put_contents($cacheFile, json_encode($normalized), LOCK_EX);
        if (mt_rand(1, 200) === 1) {
            self::gcCache();
        }
        return $normalized;
    }

    private static function gcCache(): void
    {
        $dir = self::cacheDir();
        $files = array_merge(@glob($dir . '/*.json') ?: [], @glob($dir . '/touch_*.ts') ?: []);
        $cutoff = time() - 3600;
        foreach ($files as $f) {
            $mt = @filemtime($f);
            if ($mt !== false && $mt < $cutoff) {
                @unlink($f);
            }
        }
    }

    public static function touchLastUsed(string $keyId, string $keyHash): void
    {
        $touchFile = self::cacheDir() . '/touch_' . $keyHash . '.ts';
        $now = time();
        if (file_exists($touchFile)) {
            $last = (int)@file_get_contents($touchFile);
            if (($now - $last) < self::LAST_USED_THROTTLE) {
                return;
            }
        }
        @file_put_contents($touchFile, (string)$now, LOCK_EX);
        try {
            Database::apiKeys()->updateOne(
                ['_id' => new ObjectId($keyId)],
                ['$set' => ['last_used_at' => new UTCDateTime()]]
            );
        } catch (\Throwable $e) {
            // ignore
        }
    }

    private static function invalidateCacheForDoc(array $doc): void
    {
        $hashes = [];
        if (!empty($doc['key_hash'])) {
            $hashes[] = (string)$doc['key_hash'];
        }
        if (!empty($doc['key'])) {
            $hashes[] = self::hashKey((string)$doc['key']);
        }
        foreach ($hashes as $h) {
            @unlink(self::cacheDir() . '/' . $h . '.json');
        }
    }

    /**
     * Invalidate all cached API keys belonging to a user (or a specific project of that user).
     */
    public static function invalidateUserKeysCache(string $userId, ?string $projectId = null): void
    {
        try {
            $filter = ['user_id' => $userId];
            if ($projectId !== null) {
                $filter['project_id'] = $projectId;
            }
            $cursor = Database::apiKeys()->find($filter, ['projection' => ['key_hash' => 1, 'key' => 1]]);
            foreach ($cursor as $doc) {
                self::invalidateCacheForDoc($doc);
            }
        } catch (\Throwable $e) {
            // best-effort cache invalidation
        }
    }

    public static function isDomainAllowed(array $apiKeyDoc, ?string $origin, ?string $referer): bool
    {
        $allowed = $apiKeyDoc['allowed_domains'] ?? [];
        if (empty($allowed)) {
            return false;
        }

        // Strict Origin precedence: if Origin header is sent by browser, ONLY evaluate Origin
        // (prevents bypassing a disallowed Origin by attaching an arbitrary Referer).
        $targetHost = null;
        if ($origin !== null && trim($origin) !== '') {
            $parsedScheme = strtolower((string)(parse_url($origin, PHP_URL_SCHEME) ?? ''));
            $host = parse_url($origin, PHP_URL_HOST);
            if (!in_array($parsedScheme, ['http', 'https'], true) || !$host) {
                return false;
            }
            $targetHost = strtolower($host);
        } elseif ($referer !== null && trim($referer) !== '') {
            $parsedScheme = strtolower((string)(parse_url($referer, PHP_URL_SCHEME) ?? ''));
            $host = parse_url($referer, PHP_URL_HOST);
            if (in_array($parsedScheme, ['http', 'https'], true) && $host) {
                $targetHost = strtolower($host);
            }
        }

        if ($targetHost === null) {
            return in_array('*', $allowed, true);
        }

        foreach ($allowed as $rule) {
            $rule = strtolower(trim((string)$rule));
            if ($rule === '*') {
                return true;
            }
            if (str_starts_with($rule, 'http://') || str_starts_with($rule, 'https://')) {
                $ruleHost = parse_url($rule, PHP_URL_HOST);
                if ($ruleHost && strtolower($ruleHost) === $targetHost) {
                    return true;
                }
                continue;
            }
            if (str_starts_with($rule, '*.')) {
                $baseDomain = substr($rule, 2);
                $suffix = '.' . $baseDomain;
                if ($baseDomain !== '' && ($targetHost === $baseDomain || str_ends_with($targetHost, $suffix))) {
                    return true;
                }
                continue;
            }
            if ($rule === $targetHost) {
                return true;
            }
        }

        return false;
    }
}
