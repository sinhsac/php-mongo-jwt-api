<?php
declare(strict_types=1);

namespace App\Security;

/**
 * Lightweight local JSONL security event logger with automatic rotation.
 * Keeps security auditing fast and independent of MongoDB Atlas during attacks.
 */
class SecurityLogger
{
    private const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2MB

    private static function logPath(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/logs';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir . '/security.jsonl';
    }

    public static function log(string $event, string $ip, array $meta = []): void
    {
        $path = self::logPath();

        // Simple size-based rotation
        if (file_exists($path) && @filesize($path) > self::MAX_FILE_BYTES) {
            @rename($path, $path . '.1');
        }

        $entry = [
            'ts'     => gmdate('c'),
            'event'  => $event,
            'ip'     => $ip,
            'method' => $_SERVER['REQUEST_METHOD'] ?? 'CLI',
            'path'   => parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/',
            'ua'     => mb_substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 160),
            'meta'   => $meta,
        ];

        $line = json_encode($entry, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n";
        @file_put_contents($path, $line, FILE_APPEND | LOCK_EX);
    }

    /**
     * Read the latest N security events (newest first).
     */
    public static function recent(int $limit = 100, ?string $eventFilter = null): array
    {
        $path = self::logPath();
        if (!file_exists($path)) {
            return [];
        }

        $lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if (!is_array($lines)) {
            return [];
        }

        $lines = array_reverse($lines);
        $out = [];
        foreach ($lines as $line) {
            $decoded = json_decode($line, true);
            if (!is_array($decoded)) {
                continue;
            }
            if ($eventFilter && ($decoded['event'] ?? '') !== $eventFilter) {
                continue;
            }
            $out[] = $decoded;
            if (count($out) >= $limit) {
                break;
            }
        }
        return $out;
    }

    /**
     * Aggregate event counts over the last 24 hours.
     */
    public static function summary24h(): array
    {
        $events = self::recent(1000);
        $cutoff = time() - 86400;
        $counts = [
            'total'          => 0,
            'rate_limit'     => 0,
            'ip_banned'      => 0,
            'spam_register'  => 0,
            'honeypot'       => 0,
            'brute_force'    => 0,
            'invalid_key'    => 0,
        ];

        foreach ($events as $ev) {
            $ts = isset($ev['ts']) ? strtotime((string)$ev['ts']) : 0;
            if ($ts < $cutoff) {
                continue;
            }
            $counts['total']++;
            $type = (string)($ev['event'] ?? '');
            if (isset($counts[$type])) {
                $counts[$type]++;
            }
        }
        return $counts;
    }
}
