<?php
declare(strict_types=1);

namespace App;

use App\Security\SecurityHeaders;

class Response
{
    private static bool $corsSet = false;

    /**
     * Mark that CORS headers have already been configured (e.g. by requirePublicApiKey).
     */
    public static function markCorsApplied(): void
    {
        self::$corsSet = true;
    }

    /**
     * Apply safe CORS headers for private API endpoints if not already set.
     */
    public static function applyPrivateCors(): void
    {
        if (self::$corsSet || headers_sent()) {
            return;
        }

        $origin = $_SERVER['HTTP_ORIGIN'] ?? null;
        $host = $_SERVER['HTTP_HOST'] ?? '';
        $allowedOrigins = Config::get('cors_origins', []);

        if ($origin && preg_match('#^https?://[a-zA-Z0-9.\-:\[\]]+$#', $origin)) {
            $originScheme = strtolower((string)(parse_url($origin, PHP_URL_SCHEME) ?? ''));
            $originHost = parse_url($origin, PHP_URL_HOST);
            $originPort = parse_url($origin, PHP_URL_PORT);
            $originFullHost = $originHost . ($originPort ? ':' . $originPort : '');

            $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
                || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
                || ((int)($_SERVER['SERVER_PORT'] ?? 80) === 443);
            $expectedScheme = $isHttps ? 'https' : 'http';

            // Always allow exact same-origin (matching both scheme AND host[:port])
            if ($host !== '' && $originScheme === $expectedScheme && strcasecmp($originFullHost, $host) === 0) {
                header('Access-Control-Allow-Origin: ' . $origin);
                header('Vary: Origin');
            } elseif (is_array($allowedOrigins) && (in_array('*', $allowedOrigins, true) || in_array($origin, $allowedOrigins, true))) {
                header('Access-Control-Allow-Origin: ' . $origin);
                header('Vary: Origin');
            }
        }

        header('Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS');
        header('Access-Control-Allow-Headers: Content-Type, Authorization, X-API-Key, X-Project-Id');
        self::$corsSet = true;
    }

    public static function json(mixed $data, int $status = 200): void
    {
        SecurityHeaders::apply(false);
        self::applyPrivateCors();

        http_response_code($status);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }

    public static function error(string $message, int $status = 400, array $extra = []): void
    {
        self::json(array_merge(['error' => $message], $extra), $status);
    }
}
