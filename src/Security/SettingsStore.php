<?php
declare(strict_types=1);

namespace App\Security;

use App\Database;
use MongoDB\BSON\UTCDateTime;

/**
 * Runtime security settings with local file cache (15s TTL) + MongoDB persistence.
 * Allows Admin to toggle registration, Under Attack Mode, PoW difficulty, etc.
 * without opening a MongoDB connection on every incoming request.
 */
class SettingsStore
{
    private const CACHE_TTL = 15;

    private static function cachePath(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/cache';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir . '/security_settings.json';
    }

    public static function defaults(): array
    {
        return [
            'registration_enabled'      => true,
            'registration_mode'         => 'open', // open | invite_only | closed
            'require_email_on_register' => false,
            'under_attack_mode'         => false,
            'pow_difficulty'            => 14, // ~16k SHA-256 hashes (~50-150ms in browser)
            'captcha_enabled'           => true,
            'auto_ban_enabled'          => true,
            'auto_ban_minutes'          => 30,
            'android_passkey_apps'      => [], // [['package_name' => 'com.example.app', 'sha256_cert_fingerprints' => ['AA:BB:...']]]
        ];
    }

    public static function getAll(): array
    {
        $path = self::cachePath();
        if (file_exists($path)) {
            $mtime = @filemtime($path);
            if ($mtime !== false && (time() - $mtime) < self::CACHE_TTL) {
                $cached = json_decode((string)@file_get_contents($path), true);
                if (is_array($cached)) {
                    return array_merge(self::defaults(), $cached);
                }
            }
        }

        $settings = self::defaults();
        try {
            $doc = Database::getDb()->selectCollection('settings')->findOne(['_id' => 'security']);
            if (is_array($doc)) {
                unset($doc['_id'], $doc['updated_at']);
                $settings = array_merge($settings, $doc);
            }
        } catch (\Throwable $e) {
            // Fail gracefully to defaults if DB unreachable during pre-check
        }

        @file_put_contents($path, json_encode($settings), LOCK_EX);
        return $settings;
    }

    public static function get(string $key, mixed $fallback = null): mixed
    {
        $all = self::getAll();
        return $all[$key] ?? $fallback;
    }

    public static function update(array $patch): array
    {
        $current = self::getAll();
        $allowed = self::defaults();

        $next = $current;
        if (array_key_exists('registration_mode', $patch) && in_array($patch['registration_mode'], ['open', 'invite_only', 'closed'], true)) {
            $next['registration_mode'] = (string)$patch['registration_mode'];
            $next['registration_enabled'] = $next['registration_mode'] !== 'closed';
        } elseif (array_key_exists('registration_enabled', $patch)) {
            $next['registration_enabled'] = (bool)$patch['registration_enabled'];
            if (!$next['registration_enabled']) {
                $next['registration_mode'] = 'closed';
            } elseif (($next['registration_mode'] ?? 'closed') === 'closed') {
                $next['registration_mode'] = 'open';
            }
        }
        if (array_key_exists('require_email_on_register', $patch)) {
            $next['require_email_on_register'] = (bool)$patch['require_email_on_register'];
        }
        if (array_key_exists('under_attack_mode', $patch)) {
            $next['under_attack_mode'] = (bool)$patch['under_attack_mode'];
        }
        if (array_key_exists('captcha_enabled', $patch)) {
            $next['captcha_enabled'] = (bool)$patch['captcha_enabled'];
        }
        if (array_key_exists('auto_ban_enabled', $patch)) {
            $next['auto_ban_enabled'] = (bool)$patch['auto_ban_enabled'];
        }
        if (array_key_exists('pow_difficulty', $patch)) {
            $next['pow_difficulty'] = max(0, min(20, (int)$patch['pow_difficulty']));
        }
        if (array_key_exists('auto_ban_minutes', $patch)) {
            $next['auto_ban_minutes'] = max(5, min(1440, (int)$patch['auto_ban_minutes']));
        }
        if (array_key_exists('android_passkey_apps', $patch) && is_array($patch['android_passkey_apps'])) {
            $cleanApps = [];
            foreach (array_slice($patch['android_passkey_apps'], 0, 20) as $app) {
                if (!is_array($app)) continue;
                $pkg = trim((string)($app['package_name'] ?? ''));
                if (!preg_match('/^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$/', $pkg)) continue;
                $fps = [];
                foreach ((array)($app['sha256_cert_fingerprints'] ?? []) as $fp) {
                    $fp = strtoupper(trim((string)$fp));
                    if (preg_match('/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/', $fp)) {
                        $fps[] = $fp;
                    }
                }
                if (!empty($fps)) {
                    $cleanApps[] = [
                        'package_name'             => $pkg,
                        'sha256_cert_fingerprints' => array_values(array_unique($fps)),
                    ];
                }
            }
            $next['android_passkey_apps'] = $cleanApps;
        }

        // Only keep known keys
        $clean = array_intersect_key($next, $allowed);

        Database::getDb()->selectCollection('settings')->updateOne(
            ['_id' => 'security'],
            ['$set' => array_merge($clean, ['updated_at' => new UTCDateTime()])],
            ['upsert' => true]
        );

        @file_put_contents(self::cachePath(), json_encode($clean), LOCK_EX);
        return $clean;
    }
}
