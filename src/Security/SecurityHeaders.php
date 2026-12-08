<?php
declare(strict_types=1);

namespace App\Security;

/**
 * Applies hardened HTTP security headers to API, HTML, and Interactive Docs responses.
 */
class SecurityHeaders
{
    public static function apply(bool $isHtml = false, bool $isDocs = false): void
    {
        if (headers_sent()) {
            return;
        }

        header_remove('X-Powered-By');
        header('X-Content-Type-Options: nosniff');
        header('X-Frame-Options: DENY');
        header('Referrer-Policy: strict-origin-when-cross-origin');
        header('Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()');
        header('Cross-Origin-Opener-Policy: same-origin');

        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
            || ((int)($_SERVER['SERVER_PORT'] ?? 80) === 443);

        if ($isHttps) {
            header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        }

        if ($isDocs) {
            // Scalar interactive API docs needs CDN assets, styles, fonts, and live API testing
            header(
                "Content-Security-Policy: default-src 'self'; " .
                "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.jsdelivr.net; " .
                "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; " .
                "font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net data:; " .
                "img-src 'self' data: blob: https:; " .
                "connect-src 'self' https:; " .
                "frame-ancestors 'none'; base-uri 'self'"
            );
        } elseif ($isHtml) {
            header(
                "Content-Security-Policy: default-src 'self'; " .
                "script-src 'self' 'unsafe-inline' 'unsafe-eval' https://cdn.tailwindcss.com https://cdn.jsdelivr.net; " .
                "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; " .
                "font-src 'self' https://fonts.gstatic.com data:; " .
                "img-src 'self' data: blob:; " .
                "connect-src 'self'; " .
                "frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
            );
        } else {
            header("Content-Security-Policy: default-src 'none'; frame-ancestors 'none'");
            header('Cache-Control: no-store, no-cache, must-revalidate, private');
            header('X-Robots-Tag: noindex, nofollow');
        }
    }
}
