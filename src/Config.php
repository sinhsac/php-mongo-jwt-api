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

        // 2. Optional: .env overrides (if dotenv available and .env exists)
        if (file_exists($rootDir . '/.env') && class_exists(\Dotenv\Dotenv::class)) {
            $dotenv = \Dotenv\Dotenv::createImmutable($rootDir);
            $dotenv->safeLoad();
            $envMap = [
                'mongodb_uri' => 'MONGODB_URI',
                'mongodb_db'  => 'MONGODB_DB',
                'jwt_secret'  => 'JWT_SECRET',
                'jwt_exp'     => 'JWT_EXP',
                'base_path'   => 'BASE_PATH',
                'app_env'     => 'APP_ENV',
                'app_debug'   => 'APP_DEBUG',
            ];
            foreach ($envMap as $key => $envKey) {
                $val = $_ENV[$envKey] ?? getenv($envKey);
                if ($val !== false && $val !== null && $val !== '') {
                    $cfg[$key] = $val;
                }
            }
        }

        // Defaults
        self::$config = array_merge([
            'mongodb_uri'     => '',
            'mongodb_db'      => 'dynamic_api',
            'jwt_secret'      => '',
            'jwt_exp'         => 86400,
            'base_path'       => '',
            'app_env'         => 'production',
            'app_debug'       => false,
            // Reverse proxy IPs/CIDRs trusted for X-Forwarded-For / CF-Connecting-IP (e.g. ['127.0.0.1'])
            'trusted_proxies' => [],
            // Allowed origins for private JWT endpoints (empty = same-origin / non-browser clients allowed; ['*'] = allow all)
            'cors_origins'    => [],
        ], $cfg);

        // Normalize
        self::$config['base_path'] = rtrim((string)self::$config['base_path'], '/');
        self::$config['jwt_exp']   = (int)self::$config['jwt_exp'];
        self::$config['app_debug'] = filter_var(self::$config['app_debug'], FILTER_VALIDATE_BOOLEAN);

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
}
