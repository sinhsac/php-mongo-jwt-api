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
     * Invalidate all tokens issued before $timestamp for a given userId (e.g. password change or disable).
     */
    public static function invalidateUserTokens(string $userId, ?int $timestamp = null): void
    {
        $ts = $timestamp ?? time();
        $file = self::dir() . '/usr_' . hash('sha256', $userId) . '.ts';
        @file_put_contents($file, (string)$ts, LOCK_EX);
    }

    public static function isIssuedBeforeInvalidation(string $userId, int $iat): bool
    {
        $file = self::dir() . '/usr_' . hash('sha256', $userId) . '.ts';
        if (!file_exists($file)) {
            return false;
        }
        $invalidBefore = (int)@file_get_contents($file);
        return $iat < $invalidBefore;
    }
}
