<?php
declare(strict_types=1);

namespace App\Security;

use App\Response;

/**
 * Pre-MongoDB local file-backed Sliding-Window Rate Limiter & Auto-Ban Engine.
 * Rejects flooded traffic and banned IPs in <1ms without touching MongoDB Atlas.
 */
class RateLimiter
{
    private static function baseDir(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/ratelimit';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir;
    }

    private static function banDir(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/bans';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir;
    }

    private static function banFile(string $ip): string
    {
        return self::banDir() . '/' . hash('sha256', $ip) . '.json';
    }

    /**
     * Check if an IP is currently banned. Returns ban record or null.
     */
    public static function getBan(string $ip): ?array
    {
        $file = self::banFile($ip);
        if (!file_exists($file)) {
            return null;
        }
        $data = json_decode((string)@file_get_contents($file), true);
        if (!is_array($data)) {
            @unlink($file);
            return null;
        }
        $expiresAt = (int)($data['expires_at'] ?? 0);
        if ($expiresAt > 0 && time() >= $expiresAt) {
            @unlink($file);
            return null;
        }
        return $data;
    }

    /**
     * Immediately reject request if IP is banned.
     */
    public static function enforceNotBanned(string $ip): void
    {
        $ban = self::getBan($ip);
        if ($ban !== null) {
            $retryAfter = max(1, (int)$ban['expires_at'] - time());
            header('Retry-After: ' . $retryAfter);
            Response::error(
                'Access temporarily blocked due to suspicious activity. Please retry later.',
                403,
                ['retry_after' => $retryAfter, 'reason' => $ban['reason'] ?? 'blocked']
            );
        }
    }

    /**
     * Ban an IP for $minutes (0 = permanent until manually unbanned).
     */
    public static function banIp(string $ip, int $minutes = 30, string $reason = 'auto_ban'): array
    {
        $now = time();
        $record = [
            'ip'         => $ip,
            'reason'     => $reason,
            'banned_at'  => gmdate('c', $now),
            'expires_at' => $minutes > 0 ? ($now + $minutes * 60) : 0,
            'permanent'  => $minutes <= 0,
        ];
        @file_put_contents(self::banFile($ip), json_encode($record), LOCK_EX);
        SecurityLogger::log('ip_banned', $ip, ['reason' => $reason, 'minutes' => $minutes]);
        return $record;
    }

    public static function unbanIp(string $ip): bool
    {
        $file = self::banFile($ip);
        if (file_exists($file)) {
            return @unlink($file);
        }
        return false;
    }

    /**
     * List all active bans for Admin Dashboard.
     */
    public static function listBans(): array
    {
        $dir = self::banDir();
        $files = @glob($dir . '/*.json') ?: [];
        $now = time();
        $bans = [];

        foreach ($files as $file) {
            $data = json_decode((string)@file_get_contents($file), true);
            if (!is_array($data)) {
                @unlink($file);
                continue;
            }
            $exp = (int)($data['expires_at'] ?? 0);
            if ($exp > 0 && $now >= $exp) {
                @unlink($file);
                continue;
            }
            $data['remaining_seconds'] = $exp > 0 ? max(0, $exp - $now) : null;
            $bans[] = $data;
        }

        usort($bans, fn($a, $b) => strcmp((string)($b['banned_at'] ?? ''), (string)($a['banned_at'] ?? '')));
        return $bans;
    }

    /**
     * Sliding-window rate limit check.
     * Returns ['allowed' => bool, 'remaining' => int, 'limit' => int, 'retry_after' => int]
     */
    public static function hit(string $bucket, string $identifier, int $maxRequests, int $windowSeconds): array
    {
        // Under Attack Mode tightens limits by 50% (minimum 2)
        if (SettingsStore::get('under_attack_mode', false)) {
            $maxRequests = max(2, (int)floor($maxRequests * 0.5));
        }

        $key = hash('sha256', $bucket . '|' . $identifier);
        $shard = substr($key, 0, 2);
        $dir = self::baseDir() . '/' . $shard;
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        $file = $dir . '/' . $key . '.rl';

        $now = time();
        $cutoff = $now - $windowSeconds;
        $timestamps = [];

        $fp = @fopen($file, 'c+');
        if ($fp === false) {
            // Fail open if filesystem cannot be opened
            return ['allowed' => true, 'remaining' => $maxRequests, 'limit' => $maxRequests, 'retry_after' => 0];
        }

        $allowed = true;
        $retryAfter = 0;

        if (flock($fp, LOCK_EX)) {
            $raw = stream_get_contents($fp);
            if ($raw) {
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    foreach ($decoded as $ts) {
                        if ((int)$ts > $cutoff) {
                            $timestamps[] = (int)$ts;
                        }
                    }
                }
            }

            if (count($timestamps) >= $maxRequests) {
                $allowed = false;
                $oldest = min($timestamps);
                $retryAfter = max(1, ($oldest + $windowSeconds) - $now);
            } else {
                $timestamps[] = $now;
            }

            ftruncate($fp, 0);
            rewind($fp);
            fwrite($fp, json_encode($timestamps));
            fflush($fp);
            flock($fp, LOCK_UN);
        }
        fclose($fp);

        // Occasional probabilistic GC (1 in 250 calls)
        if (mt_rand(1, 250) === 1) {
            self::gc($shard);
        }

        return [
            'allowed'     => $allowed,
            'remaining'   => max(0, $maxRequests - count($timestamps)),
            'limit'       => $maxRequests,
            'retry_after' => $retryAfter,
        ];
    }

    /**
     * Enforce a rate limit and send standard X-RateLimit-* headers.
     * Records progressive strikes and auto-bans repeat offenders.
     */
    public static function enforce(
        string $bucket,
        string $identifier,
        int $maxRequests,
        int $windowSeconds,
        ?string $ipForStrike = null
    ): void {
        $result = self::hit($bucket, $identifier, $maxRequests, $windowSeconds);

        if (!headers_sent()) {
            header('X-RateLimit-Limit: ' . $result['limit']);
            header('X-RateLimit-Remaining: ' . $result['remaining']);
        }

        if (!$result['allowed']) {
            $ip = $ipForStrike ?? ClientIp::get();
            SecurityLogger::log('rate_limit', $ip, [
                'bucket'      => $bucket,
                'retry_after' => $result['retry_after'],
            ]);

            if (SettingsStore::get('auto_ban_enabled', true)) {
                self::recordStrike($ip, 'rate_limit:' . $bucket);
            }

            header('Retry-After: ' . $result['retry_after']);
            Response::error(
                'Too many requests. Please slow down and try again shortly.',
                429,
                ['retry_after' => $result['retry_after']]
            );
        }
    }

    /**
     * Record a security strike against an IP. After 6 strikes in 10 minutes, auto-ban!
     */
    public static function recordStrike(string $ip, string $reason, int $weight = 1): void
    {
        if (!SettingsStore::get('auto_ban_enabled', true)) {
            return;
        }
        $strikeLimit = SettingsStore::get('under_attack_mode', false) ? 4 : 6;
        for ($i = 0; $i < $weight; $i++) {
            $res = self::hit('strikes', $ip, $strikeLimit, 600);
            if (!$res['allowed']) {
                $minutes = (int)SettingsStore::get('auto_ban_minutes', 30);
                self::banIp($ip, $minutes, $reason);
                return;
            }
        }
    }

    /**
     * Read-only check if a bucket is already over its limit (without recording a hit).
     */
    public static function peek(string $bucket, string $identifier, int $maxRequests, int $windowSeconds): array
    {
        if (SettingsStore::get('under_attack_mode', false)) {
            $maxRequests = max(2, (int)floor($maxRequests * 0.5));
        }
        $key = hash('sha256', $bucket . '|' . $identifier);
        $file = self::baseDir() . '/' . substr($key, 0, 2) . '/' . $key . '.rl';
        if (!file_exists($file)) {
            return ['allowed' => true, 'remaining' => $maxRequests, 'retry_after' => 0];
        }
        $now = time();
        $cutoff = $now - $windowSeconds;
        $decoded = json_decode((string)@file_get_contents($file), true);
        $timestamps = [];
        if (is_array($decoded)) {
            foreach ($decoded as $ts) {
                if ((int)$ts > $cutoff) {
                    $timestamps[] = (int)$ts;
                }
            }
        }
        if (count($timestamps) >= $maxRequests) {
            return [
                'allowed'     => false,
                'remaining'   => 0,
                'retry_after' => max(1, (min($timestamps) + $windowSeconds) - $now),
            ];
        }
        return [
            'allowed'     => true,
            'remaining'   => max(0, $maxRequests - count($timestamps)),
            'retry_after' => 0,
        ];
    }

    /**
     * Reset a rate limit bucket (e.g., login failure counter on successful login).
     */
    public static function reset(string $bucket, string $identifier): void
    {
        $key = hash('sha256', $bucket . '|' . $identifier);
        $file = self::baseDir() . '/' . substr($key, 0, 2) . '/' . $key . '.rl';
        if (file_exists($file)) {
            @unlink($file);
        }
    }

    private static function gc(string $shard): void
    {
        $dir = self::baseDir() . '/' . $shard;
        $files = @glob($dir . '/*.rl') ?: [];
        $staleCutoff = time() - 86400;
        foreach ($files as $f) {
            $mt = @filemtime($f);
            if ($mt !== false && $mt < $staleCutoff) {
                @unlink($f);
            }
        }
    }
}
