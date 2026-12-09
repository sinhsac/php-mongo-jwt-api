<?php
declare(strict_types=1);

namespace App\Security;

use App\Config;

/**
 * Safely resolves the real client IP address, preventing header spoofing.
 * Only trusts proxy headers (CF-Connecting-IP, X-Forwarded-For, X-Real-IP)
 * when REMOTE_ADDR is explicitly listed in config['trusted_proxies'].
 */
class ClientIp
{
    public static function get(): string
    {
        $remote = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
        $trusted = Config::get('trusted_proxies', []);

        if (!is_array($trusted) || empty($trusted)) {
            return self::normalize($remote);
        }

        if (!self::isTrustedProxy($remote, $trusted)) {
            return self::normalize($remote);
        }

        // Cloudflare header takes priority when behind Cloudflare
        if (!empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
            $cfIp = trim((string)$_SERVER['HTTP_CF_CONNECTING_IP']);
            if (filter_var($cfIp, FILTER_VALIDATE_IP)) {
                return $cfIp;
            }
        }

        // Standard X-Forwarded-For (right-most non-trusted valid IP to prevent client header spoofing)
        if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
            $parts = array_map('trim', explode(',', (string)$_SERVER['HTTP_X_FORWARDED_FOR']));
            foreach (array_reverse($parts) as $ip) {
                if (filter_var($ip, FILTER_VALIDATE_IP) && !self::isTrustedProxy($ip, $trusted)) {
                    return $ip;
                }
            }
        }

        if (!empty($_SERVER['HTTP_X_REAL_IP'])) {
            $realIp = trim((string)$_SERVER['HTTP_X_REAL_IP']);
            if (filter_var($realIp, FILTER_VALIDATE_IP)) {
                return $realIp;
            }
        }

        return self::normalize($remote);
    }

    public static function isFromTrustedProxy(): bool
    {
        $remote = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
        $trusted = Config::get('trusted_proxies', []);
        return is_array($trusted) && !empty($trusted) && self::isTrustedProxy($remote, $trusted);
    }

    private static function normalize(string $ip): string
    {
        return filter_var($ip, FILTER_VALIDATE_IP) ? $ip : '0.0.0.0';
    }

    private static function isTrustedProxy(string $ip, array $trusted): bool
    {
        foreach ($trusted as $rule) {
            $rule = trim((string)$rule);
            if ($rule === '*' || $rule === $ip) {
                return true;
            }
            if (str_contains($rule, '/') && self::ipInCidr($ip, $rule)) {
                return true;
            }
        }
        return false;
    }

    private static function ipInCidr(string $ip, string $cidr): bool
    {
        [$subnet, $bits] = explode('/', $cidr, 2);
        $bits = (int)$bits;

        $ipBin = @inet_pton($ip);
        $subBin = @inet_pton($subnet);
        if ($ipBin === false || $subBin === false || strlen($ipBin) !== strlen($subBin)) {
            return false;
        }

        $maxBits = strlen($ipBin) * 8;
        if ($bits < 0 || $bits > $maxBits) {
            return false;
        }

        $bytes = intdiv($bits, 8);
        $rem = $bits % 8;

        if ($bytes > 0 && substr($ipBin, 0, $bytes) !== substr($subBin, 0, $bytes)) {
            return false;
        }
        if ($rem > 0) {
            $mask = (~((1 << (8 - $rem)) - 1)) & 0xFF;
            if ((ord($ipBin[$bytes]) & $mask) !== (ord($subBin[$bytes]) & $mask)) {
                return false;
            }
        }
        return true;
    }
}
