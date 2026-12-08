<?php
declare(strict_types=1);

namespace App\Services;

use App\Database;
use MongoDB\BSON\UTCDateTime;

/**
 * SSRF-hardened Webhook & Telegram Alert Dispatcher.
 * Fires signed HTTP POST webhooks or formatted Telegram Bot alerts on document events.
 */
class WebhookService
{
    private const MAX_HOOKS_PER_EVENT = 5;
    private const CONNECT_TIMEOUT_SEC = 2;
    private const TOTAL_TIMEOUT_SEC   = 4;

    /**
     * Validate that a webhook URL is strictly public HTTP(S) and does not resolve
     * to private, loopback, link-local, or cloud metadata IPs (SSRF protection).
     */
    public static function validatePublicUrl(string $url): ?string
    {
        $url = trim($url);
        if (strlen($url) > 512 || !filter_var($url, FILTER_VALIDATE_URL)) {
            return 'Invalid URL format.';
        }

        $parts = parse_url($url);
        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        if (!in_array($scheme, ['http', 'https'], true)) {
            return 'Only http:// and https:// URLs are allowed.';
        }

        if (isset($parts['port']) && !in_array((int)$parts['port'], [80, 443, 8080, 8443], true)) {
            return 'Webhook port must be 80, 443, 8080, or 8443.';
        }

        $host = strtolower((string)($parts['host'] ?? ''));
        if ($host === '' || $host === 'localhost' || str_ends_with($host, '.local') || str_ends_with($host, '.internal')) {
            return 'Private or local hostnames are not allowed.';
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
                        $ips[] = $rec['ipv6'];
                    }
                }
            }
        }

        if (empty($ips)) {
            return 'Could not resolve webhook hostname.';
        }

        foreach ($ips as $ip) {
            $isPublic = filter_var(
                $ip,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
            );
            if ($isPublic === false) {
                return 'Webhook URL resolves to a restricted/private IP address.';
            }
        }

        return null; // valid
    }

    /**
     * Dispatch all matching active webhooks for a user's document event.
     * Fails gracefully and never throws into the main API response.
     */
    public static function dispatchDocumentEvent(
        string $userId,
        string $event,
        string $schema,
        string $documentId,
        array $data,
        string $source = 'private_api'
    ): void {
        try {
            $cursor = Database::webhooks()->find(
                [
                    'user_id' => $userId,
                    'enabled' => true,
                    'events'  => $event,
                ],
                ['limit' => self::MAX_HOOKS_PER_EVENT]
            );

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
                'schema'      => $schema,
                'document_id' => $documentId,
                'source'      => $source,
                'data'        => $cleanData,
                'timestamp'   => gmdate('c'),
            ];

            foreach ($hooks as $hook) {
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
        $urlErr = self::validatePublicUrl($url);
        if ($urlErr !== null) {
            return ['success' => false, 'status_code' => 0, 'error' => 'Blocked: ' . $urlErr];
        }

        $json = json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $secret = (string)($hook['secret'] ?? '');
        $sig = hash_hmac('sha256', (string)$json, $secret);

        $ch = curl_init($url);
        curl_setopt_array($ch, [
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
        ]);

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
        $botToken = (string)($hook['telegram_bot_token'] ?? '');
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
