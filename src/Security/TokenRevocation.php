<?php
declare(strict_types=1);

namespace App\Security;

/**
 * Fast local JWT revocation & user status cache.
 * Supports immediate logout (jti blacklist) and immediate kickout when password changes or user is disabled.
 */
class TokenRevocation
{
    private static function dir(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/revoked';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir;
    }

    public static function revokeToken(string $jti, int $expiresAt): void
    {
        if ($jti === '') {
            return;
        }
        $file = self::dir() . '/jti_' . hash('sha256', $jti) . '.exp';
        @file_put_contents($file, (string)$expiresAt, LOCK_EX);
        if (mt_rand(1, 100) === 1) {
            self::gcExpired();
        }
    }

    private static function gcExpired(): void
    {
        $files = @glob(self::dir() . '/jti_*.exp') ?: [];
        $now = time();
        foreach ($files as $f) {
            $exp = (int)@file_get_contents($f);
            if ($exp > 0 && $now > $exp) {
                @unlink($f);
            }
        }
    }

    public static function isTokenRevoked(?string $jti): bool
    {
        if (!$jti) {
            return false;
        }
        $file = self::dir() . '/jti_' . hash('sha256', $jti) . '.exp';
        if (!file_exists($file)) {
            return false;
        }
        $exp = (int)@file_get_contents($file);
        if ($exp > 0 && time() > $exp) {
            @unlink($file);
            return false;
        }
        return true;
    }

    /**
     * Invalidate all tokens issued at or before $timestamp for a given userId (e.g. password change or disable).
     * Optionally exempts a single freshly issued $exemptJti (e.g. the new token returned by changePassword).
     */
    public static function invalidateUserTokens(string $userId, ?int $timestamp = null, ?string $exemptJti = null): void
    {
        $ts = $timestamp ?? time();
        $file = self::dir() . '/usr_' . hash('sha256', $userId) . '.ts';
        $payload = $exemptJti !== null ? json_encode(['ts' => $ts, 'exempt_jti' => $exemptJti]) : (string)$ts;
        @file_put_contents($file, (string)$payload, LOCK_EX);
    }

    public static function isIssuedBeforeInvalidation(string $userId, int $iat, ?string $jti = null): bool
    {
        $file = self::dir() . '/usr_' . hash('sha256', $userId) . '.ts';
        if (!file_exists($file)) {
            return false;
        }
        $raw = trim((string)@file_get_contents($file));
        $invalidAt = 0;
        $exemptJti = null;
        if (str_starts_with($raw, '{')) {
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                $invalidAt = (int)($decoded['ts'] ?? 0);
                $exemptJti = isset($decoded['exempt_jti']) ? (string)$decoded['exempt_jti'] : null;
            }
        } else {
            $invalidAt = (int)$raw;
        }
        if ($exemptJti !== null && $jti !== null && hash_equals($exemptJti, $jti)) {
            return false;
        }
        return $iat <= $invalidAt;
    }
}
