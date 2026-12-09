<?php
declare(strict_types=1);

namespace App;

class Config
{
    private static array $config = [];

    public static function load(string $rootDir): void
    {
        $cfg = [];

        // 1. Primary: config.inc.php
        $incFile = $rootDir . '/config.inc.php';
        if (file_exists($incFile)) {
            $loaded = include $incFile;
            if (is_array($loaded)) {
                $cfg = $loaded;
            }
        }

        // 2. Optional: load .env file if present
        if (file_exists($rootDir . '/.env') && class_exists(\Dotenv\Dotenv::class)) {
            $dotenv = \Dotenv\Dotenv::createImmutable($rootDir);
            $dotenv->safeLoad();
        }

        // 3. Environment variable overrides (Docker / Kubernetes / .env support)
        $envMap = [
            'mongodb_uri'      => 'MONGODB_URI',
            'mongodb_db'       => 'MONGODB_DB',
            'jwt_secret'       => 'JWT_SECRET',
            'jwt_exp'          => 'JWT_EXP',
            'base_path'        => 'BASE_PATH',
            'app_env'          => 'APP_ENV',
            'app_debug'        => 'APP_DEBUG',
            'app_url'          => 'APP_URL',
            'allow_local_smtp' => 'ALLOW_LOCAL_SMTP',
        ];
        foreach ($envMap as $key => $envKey) {
            $val = $_ENV[$envKey] ?? getenv($envKey);
            if ($val !== false && $val !== null && $val !== '') {
                $cfg[$key] = $val;
            }
        }

        $csvEnvMap = [
            'trusted_proxies' => 'TRUSTED_PROXIES',
            'cors_origins'    => 'CORS_ORIGINS',
            'allowed_hosts'   => 'ALLOWED_HOSTS',
        ];
        foreach ($csvEnvMap as $key => $envKey) {
            $val = $_ENV[$envKey] ?? getenv($envKey);
            if ($val !== false && $val !== null && trim((string)$val) !== '') {
                $cfg[$key] = array_values(array_filter(
                    array_map('trim', explode(',', (string)$val)),
                    static fn(string $item): bool => $item !== ''
                ));
            }
        }

        // Defaults
        self::$config = array_merge([
            'mongodb_uri'      => '',
            'mongodb_db'       => 'dynamic_api',
            'jwt_secret'       => '',
            'jwt_exp'          => 86400,
            'base_path'        => '',
            'app_env'          => 'production',
            'app_debug'        => false,
            // Reverse proxy IPs/CIDRs trusted for X-Forwarded-For / CF-Connecting-IP (e.g. ['127.0.0.1'])
            'trusted_proxies'  => [],
            // Allowed origins for private JWT endpoints (empty = same-origin / non-browser clients allowed; ['*'] = allow all)
            'cors_origins'     => [],
            // Optional canonical public base URL (e.g. 'https://hotrogiaiphapso.info') to prevent Host Header Injection
            'app_url'          => '',
            // Optional allowlist of valid Host headers (e.g. ['hotrogiaiphapso.info'])
            'allowed_hosts'    => [],
            // Set true only if using a local MTA (127.0.0.1) for SMTP
            'allow_local_smtp' => false,
        ], $cfg);

        // Normalize
        self::$config['base_path']        = rtrim((string)self::$config['base_path'], '/');
        self::$config['jwt_exp']          = (int)self::$config['jwt_exp'];
        self::$config['app_debug']        = filter_var(self::$config['app_debug'], FILTER_VALIDATE_BOOLEAN);
        self::$config['allow_local_smtp'] = filter_var(self::$config['allow_local_smtp'], FILTER_VALIDATE_BOOLEAN);

        if (empty(self::$config['mongodb_uri'])) {
            throw new \RuntimeException('mongodb_uri is required. Create config.inc.php from config.inc.php.example');
        }
        if (empty(self::$config['jwt_secret']) || strlen(self::$config['jwt_secret']) < 32) {
            throw new \RuntimeException('jwt_secret must be set and at least 32 characters');
        }
    }

    public static function get(string $key, mixed $default = null): mixed
    {
        return self::$config[$key] ?? $default;
    }

    /**
     * Resolve safe canonical application base URL (prevents Host Header Injection in emails, canonicals & sitemaps).
     */
    public static function appUrl(): string
    {
        $configured = rtrim(trim((string)(self::$config['app_url'] ?? '')), '/');
        if ($configured !== '' && filter_var($configured, FILTER_VALIDATE_URL)) {
            return $configured;
        }

        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
            || ((int)($_SERVER['SERVER_PORT'] ?? 80) === 443);
        $scheme = $isHttps ? 'https' : 'http';

        $serverName = strtolower(trim((string)($_SERVER['SERVER_NAME'] ?? '')));
        $rawHost = strtolower(trim((string)($_SERVER['HTTP_HOST'] ?? $serverName ?: 'localhost')));
        $hostOnly = preg_replace('/:\d+$/', '', $rawHost) ?? '';

        $allowedHosts = self::$config['allowed_hosts'] ?? [];
        if (is_array($allowedHosts) && !empty($allowedHosts)) {
            $normalizedAllowed = array_map(static fn($h) => strtolower(trim((string)$h)), $allowedHosts);
            if (!in_array($hostOnly, $normalizedAllowed, true) && !in_array($rawHost, $normalizedAllowed, true)) {
                $rawHost = $normalizedAllowed[0];
            }
        } elseif (!preg_match('/^[a-z0-9][a-z0-9.\-]{0,252}(?::\d{1,5})?$/', $rawHost)) {
            $rawHost = preg_match('/^[a-z0-9][a-z0-9.\-]{0,252}$/', $serverName) ? $serverName : 'localhost';
        }

        $basePath = rtrim((string)(self::$config['base_path'] ?? ''), '/');
        return "{$scheme}://{$rawHost}{$basePath}";
    }
}
