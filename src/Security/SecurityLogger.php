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

        $geoHint = GeoIpService::fromProxyHeaders();
        if (!empty($geoHint)) {
            $entry['geo_hint'] = $geoHint;
        }

        $line = json_encode($entry, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . "\n";
        @file_put_contents($path, $line, FILE_APPEND | LOCK_EX);
    }

    /**
     * Read the latest N security events (newest first) using a bounded 256KB tail read
     * to keep memory usage constant regardless of log size.
     */
    public static function recent(int $limit = 100, ?string $eventFilter = null): array
    {
        $path = self::logPath();
        if (!file_exists($path)) {
            return [];
        }

        $fp = @fopen($path, 'rb');
        if ($fp === false) {
            return [];
        }
        $size = (int)@filesize($path);
        $maxRead = 262144; // 256 KB tail
        $truncated = false;
        if ($size > $maxRead) {
            fseek($fp, -$maxRead, SEEK_END);
            $truncated = true;
        }
        $chunk = (string)stream_get_contents($fp);
        fclose($fp);

        $lines = explode("\n", trim($chunk));
        if ($truncated && count($lines) > 1) {
            array_shift($lines); // drop partial first line
        }

        $lines = array_reverse($lines);
        $out = [];
        foreach ($lines as $line) {
            if ($line === '') {
                continue;
            }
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

    /**
     * Read security events within a given time window (in hours; 0 = all available).
     * Reads up to 1MB tail from the active log (and rotated .1 archive when needed).
     */
    public static function eventsInWindow(
        int $hours = 24,
        ?string $eventFilter = null,
        int $maxEvents = 5000,
        bool $excludeAdminAudit = true
    ): array {
        $path = self::logPath();
        $files = [];
        if (file_exists($path)) {
            $files[] = $path;
        }
        // Include rotated log archive for multi-day / full history views
        $rotated = $path . '.1';
        if (($hours <= 0 || $hours > 24) && file_exists($rotated)) {
            $files[] = $rotated;
        }
        if (empty($files)) {
            return [];
        }

        $cutoff = $hours > 0 ? (time() - ($hours * 3600)) : 0;
        $out = [];
        $maxReadPerFile = 1048576; // 1 MB bounded read per file

        foreach ($files as $file) {
            $fp = @fopen($file, 'rb');
            if ($fp === false) {
                continue;
            }
            $size = (int)@filesize($file);
            $truncated = false;
            if ($size > $maxReadPerFile) {
                fseek($fp, -$maxReadPerFile, SEEK_END);
                $truncated = true;
            }
            $chunk = (string)stream_get_contents($fp);
            fclose($fp);

            $lines = explode("\n", trim($chunk));
            if ($truncated && count($lines) > 1) {
                array_shift($lines);
            }

            $lines = array_reverse($lines);
            foreach ($lines as $line) {
                if ($line === '') {
                    continue;
                }
                $decoded = json_decode($line, true);
                if (!is_array($decoded)) {
                    continue;
                }

                $ts = isset($decoded['ts']) ? strtotime((string)$decoded['ts']) : 0;
                if ($cutoff > 0 && $ts > 0 && $ts < $cutoff) {
                    // Log lines are chronological; once below cutoff we can stop scanning this file
                    break;
                }

                $evType = (string)($decoded['event'] ?? '');
                if ($excludeAdminAudit && $evType === 'settings_updated' && $eventFilter !== 'settings_updated') {
                    continue;
                }
                if ($eventFilter !== null && $eventFilter !== '' && $evType !== $eventFilter) {
                    continue;
                }

                $out[] = $decoded;
                if (count($out) >= $maxEvents) {
                    return $out;
                }
            }
        }

        return $out;
    }
}
