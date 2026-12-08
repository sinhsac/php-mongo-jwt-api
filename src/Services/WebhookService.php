<?php
declare(strict_types=1);

namespace App\Services;

use App\Controllers\ProjectController;
use App\Database;
use MongoDB\BSON\UTCDateTime;

/**
 * SSRF-hardened Webhook & Telegram Alert Dispatcher.
 * - Pins resolved public IP into cURL via CURLOPT_RESOLVE (blocks DNS Rebinding SSRF)
 * - Blocks private, loopback, link-local, metadata, and IPv6-mapped IPv4 ranges
 * - Enforces per-event 3.5s total wall-clock budget to prevent slow-tarpit worker exhaustion DoS
 * - Scopes webhooks strictly to the active project_id
 * - Transparently decrypts AES-256-GCM webhook secrets & Telegram bot tokens
 */
class WebhookService
{
    private const MAX_HOOKS_PER_EVENT    = 5;
    private const CONNECT_TIMEOUT_SEC    = 1;
    private const TOTAL_TIMEOUT_SEC      = 2;
    private const DISPATCH_BUDGET_SEC    = 3.5;

    /**
     * Check if a single IPv4 or IPv6 (including IPv4-mapped IPv6 ::ffff:a.b.c.d) is strictly public.
     */
    public static function isPublicIp(string $ip): bool
    {
        $ip = trim($ip, "[] \t\r\n");
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            return false;
        }
        // Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1)
        if (str_contains($ip, ':')) {
            $bin = @inet_pton($ip);
            if ($bin !== false && strlen($bin) === 16 && substr($bin, 0, 12) === "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff") {
                $v4 = @inet_ntop(substr($bin, 12, 4));
                if ($v4 === false) {
                    return false;
                }
                $ip = $v4;
            }
        }
        return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
    }

    /**
     * Validate and resolve a webhook URL once, returning ['error' => ?string, 'host' => string, 'port' => int, 'ip' => string].
     */
    public static function validateAndResolvePublicUrl(string $url): array
    {
        $url = trim($url);
        if (strlen($url) > 512 || !filter_var($url, FILTER_VALIDATE_URL)) {
            return ['error' => 'Invalid URL format.', 'host' => '', 'port' => 0, 'ip' => ''];
        }

        $parts = parse_url($url);
        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        if (!in_array($scheme, ['http', 'https'], true)) {
            return ['error' => 'Only http:// and https:// URLs are allowed.', 'host' => '', 'port' => 0, 'ip' => ''];
        }

        if (!empty($parts['user']) || !empty($parts['pass'])) {
            return ['error' => 'Credentials in webhook URL are not allowed.', 'host' => '', 'port' => 0, 'ip' => ''];
        }

        $port = isset($parts['port']) ? (int)$parts['port'] : ($scheme === 'https' ? 443 : 80);
        if (!in_array($port, [80, 443, 8080, 8443], true)) {
            return ['error' => 'Webhook port must be 80, 443, 8080, or 8443.', 'host' => '', 'port' => 0, 'ip' => ''];
        }

        $host = strtolower(trim((string)($parts['host'] ?? ''), '[]'));
        if (
            $host === ''
            || $host === 'localhost'
            || str_ends_with($host, '.local')
            || str_ends_with($host, '.internal')
            || str_ends_with($host, '.localhost')
        ) {
            return ['error' => 'Private or local hostnames are not allowed.', 'host' => '', 'port' => 0, 'ip' => ''];
        }

        $ips = [];
        if (filter_var($host, FILTER_VALIDATE_IP)) {
            $ips[] = $host;
        } else {
            $v4 = @gethostbynamel($host);
            if (is_array($v4)) {
                $ips = array_merge($ips, $v4);
            }
            $aaaa = @dns_get_record($host, DNS_AAAA);
            if (is_array($aaaa)) {
                foreach ($aaaa as $rec) {
                    if (!empty($rec['ipv6'])) {
                        $ips[] = (string)$rec['ipv6'];
                    }
                }
            }
        }

        if (empty($ips)) {
            return ['error' => 'Could not resolve webhook hostname.', 'host' => '', 'port' => 0, 'ip' => ''];
        }

        $pinnedIp = null;
        foreach ($ips as $ip) {
            if (!self::isPublicIp($ip)) {
                return ['error' => 'Webhook URL resolves to a restricted/private IP address.', 'host' => '', 'port' => 0, 'ip' => ''];
            }
            // Prefer IPv4 for CURLOPT_RESOLVE compatibility
            if ($pinnedIp === null || (!str_contains($ip, ':') && str_contains($pinnedIp, ':'))) {
                $pinnedIp = $ip;
            }
        }

        return ['error' => null, 'host' => $host, 'port' => $port, 'ip' => (string)$pinnedIp];
    }

    /**
     * Backwards-compatible helper returning null if valid or error message string.
     */
    public static function validatePublicUrl(string $url): ?string
    {
        return self::validateAndResolvePublicUrl($url)['error'];
    }

    public static function resolveSecret(array $hook): string
    {
        if (!empty($hook['secret_enc'])) {
            return MailerService::decryptSecret((string)$hook['secret_enc']);
        }
        return (string)($hook['secret'] ?? '');
    }

    public static function resolveTelegramToken(array $hook): string
    {
        if (!empty($hook['telegram_bot_token_enc'])) {
            return MailerService::decryptSecret((string)$hook['telegram_bot_token_enc']);
        }
        return (string)($hook['telegram_bot_token'] ?? '');
    }

    /**
     * Dispatch all matching active webhooks for a user's document event within a strict time budget.
     */
    public static function dispatchDocumentEvent(
        string $userId,
        string $event,
        string $schema,
        string $documentId,
        array $data,
        string $source = 'private_api',
        string $projectId = 'default'
    ): void {
        try {
            $filter = array_merge(
                [
                    'user_id' => $userId,
                    'enabled' => true,
                    'events'  => $event,
                ],
                ProjectController::projectFilter($projectId)
            );

            $cursor = Database::webhooks()->find($filter, ['limit' => self::MAX_HOOKS_PER_EVENT]);

            $hooks = [];
            foreach ($cursor as $hook) {
                $schemas = $hook['schemas'] ?? null;
                if (is_array($schemas) && !empty($schemas) && !in_array($schema, $schemas, true)) {
                    continue;
                }
                $hooks[] = $hook;
            }

            if (empty($hooks)) {
                return;
            }

            $cleanData = $data;
            unset($cleanData['_meta']);

            $payload = [
                'event'       => $event,
                'project_id'  => $projectId,
                'schema'      => $schema,
                'document_id' => $documentId,
                'source'      => $source,
                'data'        => $cleanData,
                'timestamp'   => gmdate('c'),
            ];

            $startTime = microtime(true);
            foreach ($hooks as $hook) {
                if ((microtime(true) - $startTime) >= self::DISPATCH_BUDGET_SEC) {
                    break;
                }
                self::deliver($hook, $payload);
            }
        } catch (\Throwable $e) {
            // Never disrupt main API call
        }
    }

    /**
     * Execute a single webhook or Telegram delivery and log the outcome.
     */
    public static function deliver(array $hook, array $payload): array
    {
        $type = (string)($hook['type'] ?? 'http');
        $t0 = microtime(true);
        $deliveryId = bin2hex(random_bytes(8));

        if ($type === 'telegram') {
            $result = self::sendTelegram($hook, $payload);
        } else {
            $result = self::sendHttp($hook, $payload, $deliveryId);
        }

        $durationMs = (int)round((microtime(true) - $t0) * 1000);

        $logEntry = [
            'user_id'     => (string)$hook['user_id'],
            'webhook_id'  => (string)$hook['_id'],
            'name'        => (string)($hook['name'] ?? ''),
            'type'        => $type,
            'event'       => (string)($payload['event'] ?? 'test'),
            'schema'      => (string)($payload['schema'] ?? ''),
            'status_code' => $result['status_code'],
            'success'     => $result['success'],
            'duration_ms' => $durationMs,
            'error'       => $result['error'],
            'created_at'  => new UTCDateTime(),
        ];

        try {
            Database::webhookDeliveries()->insertOne($logEntry);
            Database::webhooks()->updateOne(
                ['_id' => $hook['_id']],
                ['$set' => [
                    'last_triggered_at' => new UTCDateTime(),
                    'last_status'       => $result['status_code'],
                    'last_success'      => $result['success'],
                ]]
            );
        } catch (\Throwable $e) {
            // ignore logging failure
        }

        return array_merge($result, ['duration_ms' => $durationMs]);
    }

    private static function sendHttp(array $hook, array $payload, string $deliveryId): array
    {
        $url = (string)($hook['url'] ?? '');
        $resolved = self::validateAndResolvePublicUrl($url);
        if ($resolved['error'] !== null) {
            return ['success' => false, 'status_code' => 0, 'error' => 'Blocked: ' . $resolved['error']];
        }

        $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $secret = self::resolveSecret($hook);
        $sig = hash_hmac('sha256', (string)$json, $secret);

        $ch = curl_init($url);
        $opts = [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $json,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false, // SSRF protection: no redirects
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_TIMEOUT_SEC,
            CURLOPT_TIMEOUT        => self::TOTAL_TIMEOUT_SEC,
            CURLOPT_MAXREDIRS      => 0,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_HTTPHEADER     => [
                'Content-Type: application/json',
                'User-Agent: DynamicAPI-Webhook/2.0',
                'X-Webhook-Event: ' . ($payload['event'] ?? 'document.created'),
                'X-Webhook-Delivery: ' . $deliveryId,
                'X-Webhook-Signature: sha256=' . $sig,
            ],
        ];

        // Pin exact resolved public IP into cURL to eliminate DNS Rebinding TOCTOU SSRF
        if (!filter_var($resolved['host'], FILTER_VALIDATE_IP) && $resolved['ip'] !== '') {
            $opts[CURLOPT_RESOLVE] = ["{$resolved['host']}:{$resolved['port']}:{$resolved['ip']}"];
        }

        curl_setopt_array($ch, $opts);
        curl_exec($ch);
        $err = curl_error($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($err !== '') {
            return ['success' => false, 'status_code' => $code, 'error' => mb_substr($err, 0, 200)];
        }
        $ok = $code >= 200 && $code < 300;
        return [
            'success'     => $ok,
            'status_code' => $code,
            'error'       => $ok ? null : "Remote returned HTTP {$code}",
        ];
    }

    private static function sendTelegram(array $hook, array $payload): array
    {
        $botToken = self::resolveTelegramToken($hook);
        $chatId   = (string)($hook['telegram_chat_id'] ?? '');
        if ($botToken === '' || $chatId === '') {
            return ['success' => false, 'status_code' => 0, 'error' => 'Missing Telegram bot token or chat_id'];
        }

        $schema = htmlspecialchars((string)($payload['schema'] ?? 'unknown'), ENT_QUOTES, 'UTF-8');
        $event  = htmlspecialchars((string)($payload['event'] ?? 'event'), ENT_QUOTES, 'UTF-8');
        $source = htmlspecialchars((string)($payload['source'] ?? 'api'), ENT_QUOTES, 'UTF-8');

        $lines = [
            "<b>Dynamic API Alert</b>",
            "<b>Event:</b> <code>{$event}</code>",
            "<b>Schema:</b> <code>{$schema}</code> ({$source})",
        ];

        $data = is_array($payload['data'] ?? null) ? $payload['data'] : [];
        if (!empty($data)) {
            $pretty = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            if (mb_strlen((string)$pretty) > 1200) {
                $pretty = mb_substr((string)$pretty, 0, 1200) . "\n...";
            }
            $lines[] = "<pre>" . htmlspecialchars((string)$pretty, ENT_QUOTES, 'UTF-8') . "</pre>";
        }

        $endpoint = "https://api.telegram.org/bot{$botToken}/sendMessage";
        $body = json_encode([
            'chat_id'                  => $chatId,
            'text'                     => implode("\n", $lines),
            'parse_mode'               => 'HTML',
            'disable_web_page_preview' => true,
        ], JSON_UNESCAPED_UNICODE);

        $ch = curl_init($endpoint);
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $body,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_TIMEOUT_SEC,
            CURLOPT_TIMEOUT        => self::TOTAL_TIMEOUT_SEC,
            CURLOPT_HTTPHEADER     => ['Content-Type: application/json'],
        ]);

        $resp = curl_exec($ch);
        $err  = curl_error($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($err !== '') {
            return ['success' => false, 'status_code' => $code, 'error' => mb_substr($err, 0, 200)];
        }
        $decoded = json_decode((string)$resp, true);
        $ok = $code === 200 && !empty($decoded['ok']);
        return [
            'success'     => $ok,
            'status_code' => $code,
            'error'       => $ok ? null : (string)($decoded['description'] ?? "Telegram HTTP {$code}"),
        ];
    }
}
