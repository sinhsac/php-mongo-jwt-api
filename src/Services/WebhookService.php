<?php
declare(strict_types=1);

namespace App\Services;

use App\Controllers\ProjectController;
use App\Database;
use MongoDB\BSON\UTCDateTime;

/**
 * SSRF-hardened Multi-Provider Webhook & Alert Dispatcher.
 *
 * Supported providers:
 * - http        : Generic HTTP POST/PUT/PATCH with HMAC-SHA256 signature, encrypted Custom Headers & JSON Payload Template
 * - telegram    : Telegram Bot API (HTML formatted)
 * - slack       : Slack Incoming Webhook (Block Kit + text fallback)
 * - discord     : Discord Webhook (Rich Embed)
 * - teams       : Microsoft Teams / Power Automate (Adaptive Card 1.4)
 * - lark        : Lark / Feishu Custom Bot (Interactive Card + optional HMAC signature)
 * - google_chat : Google Chat Incoming Webhook
 *
 * Security guarantees:
 * - Pins resolved public IP into cURL via CURLOPT_RESOLVE (blocks DNS Rebinding SSRF)
 * - Blocks private, loopback, link-local, metadata, and IPv6-mapped IPv4 ranges
 * - Enforces per-event 3.5s total wall-clock budget to prevent slow-tarpit worker exhaustion DoS
 * - Scopes webhooks strictly to the active project_id
 * - Transparently decrypts AES-256-GCM webhook secrets, custom headers & Telegram/Lark secrets
 */
class WebhookService
{
    private const MAX_HOOKS_PER_EVENT = 5;
    private const CONNECT_TIMEOUT_SEC = 1;
    private const TOTAL_TIMEOUT_SEC   = 2;
    private const DISPATCH_BUDGET_SEC = 3.5;

    public const FORBIDDEN_CUSTOM_HEADERS = [
        'host',
        'content-length',
        'transfer-encoding',
        'connection',
        'keep-alive',
        'te',
        'trailer',
        'upgrade',
        'proxy-authorization',
        'proxy-connection',
    ];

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
        if (strlen($url) > 1024 || !filter_var($url, FILTER_VALIDATE_URL)) {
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

    public static function resolveLarkSecret(array $hook): string
    {
        if (!empty($hook['lark_secret_enc'])) {
            return MailerService::decryptSecret((string)$hook['lark_secret_enc']);
        }
        return '';
    }

    /**
     * Decrypt custom HTTP headers stored as AES-256-GCM JSON map.
     *
     * @return array<string, string>
     */
    public static function resolveCustomHeaders(array $hook): array
    {
        if (!empty($hook['custom_headers_enc'])) {
            $raw = MailerService::decryptSecret((string)$hook['custom_headers_enc']);
            $decoded = json_decode($raw, true);
            if (is_array($decoded)) {
                $out = [];
                foreach ($decoded as $k => $v) {
                    $k = trim((string)$k);
                    if ($k !== '' && is_scalar($v)) {
                        $out[$k] = (string)$v;
                    }
                }
                return $out;
            }
        }
        return [];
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
     * Execute a single webhook / chat provider delivery and log the outcome.
     */
    public static function deliver(array $hook, array $payload): array
    {
        $type = (string)($hook['type'] ?? 'http');
        $t0 = microtime(true);
        $deliveryId = bin2hex(random_bytes(8));

        $result = match ($type) {
            'telegram'    => self::sendTelegram($hook, $payload),
            'slack'       => self::sendSlack($hook, $payload),
            'discord'     => self::sendDiscord($hook, $payload),
            'teams'       => self::sendTeams($hook, $payload),
            'lark'        => self::sendLark($hook, $payload),
            'google_chat' => self::sendGoogleChat($hook, $payload),
            default       => self::sendHttp($hook, $payload, $deliveryId),
        };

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

    /**
     * Render a custom JSON payload template with safe token interpolation.
     *
     * Supported tokens:
     * - {{event}}, {{project_id}}, {{schema}}, {{document_id}}, {{source}}, {{timestamp}}, {{summary}}
     * - {{data.field}} / {{data.nested.field}} (dot-path lookup in payload.data)
     * - {{data_json}} (JSON string of data)
     * - {{data_raw}}  (raw JSON object when placed unquoted as a JSON value, e.g. "record": {{data_raw}})
     */
    public static function renderPayloadTemplate(string $template, array $payload): string
    {
        $template = trim($template);
        if ($template === '') {
            return (string)json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        }

        $data = is_array($payload['data'] ?? null) ? $payload['data'] : [];
        $dataJson = (string)json_encode(
            empty($data) ? new \stdClass() : $data,
            JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES
        );
        $summary = sprintf(
            '[%s] %s (%s) #%s',
            (string)($payload['event'] ?? 'event'),
            (string)($payload['schema'] ?? 'unknown'),
            (string)($payload['source'] ?? 'api'),
            (string)($payload['document_id'] ?? '')
        );

        $lookupToken = static function (string $expr) use ($payload, $data, $dataJson, $summary): array {
            $expr = trim($expr);
            if ($expr === 'data_raw') {
                return ['raw' => true, 'value' => $dataJson];
            }
            if ($expr === 'data_json') {
                return ['raw' => false, 'value' => $dataJson];
            }
            if ($expr === 'summary') {
                return ['raw' => false, 'value' => $summary];
            }
            if (in_array($expr, ['event', 'project_id', 'schema', 'document_id', 'source', 'timestamp'], true)) {
                return ['raw' => false, 'value' => (string)($payload[$expr] ?? '')];
            }
            if (str_starts_with($expr, 'data.')) {
                $path = explode('.', substr($expr, 5));
                $cur = $data;
                foreach ($path as $seg) {
                    if (is_array($cur) && array_key_exists($seg, $cur)) {
                        $cur = $cur[$seg];
                    } else {
                        return ['raw' => false, 'value' => ''];
                    }
                }
                if (is_scalar($cur)) {
                    return ['raw' => false, 'value' => is_bool($cur) ? ($cur ? 'true' : 'false') : (string)$cur];
                }
                if ($cur === null) {
                    return ['raw' => false, 'value' => ''];
                }
                return ['raw' => false, 'value' => (string)json_encode($cur, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)];
            }
            return ['raw' => false, 'value' => ''];
        };

        // 1. Replace quoted placeholders that represent raw JSON objects: "{{data_raw}}" -> {...}
        $rendered = preg_replace_callback('/"\{\{\s*(data_raw)\s*\}\}"/', static function () use ($dataJson): string {
            return $dataJson;
        }, $template) ?? $template;

        // 2. Replace placeholders inside JSON string literals safely (escape quotes/newlines/backslashes)
        //    and unquoted placeholders (e.g., {{data_raw}}) directly.
        $rendered = preg_replace_callback('/\{\{\s*([a-zA-Z0-9_.\-]+)\s*\}\}/', static function (array $m) use ($lookupToken): string {
            $resolved = $lookupToken($m[1]);
            if ($resolved['raw']) {
                return $resolved['value'];
            }
            // JSON-escape inner string content (strip surrounding quotes from json_encode)
            $encoded = (string)json_encode($resolved['value'], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            return substr($encoded, 1, -1);
        }, $rendered) ?? $rendered;

        return $rendered;
    }

    /**
     * Format data preview JSON truncated to a safe max character length for chat providers.
     */
    private static function prettyData(array $payload, int $maxLen = 1200): string
    {
        $data = is_array($payload['data'] ?? null) ? $payload['data'] : [];
        if (empty($data)) {
            return '{}';
        }
        $pretty = (string)json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        if (mb_strlen($pretty) > $maxLen) {
            return mb_substr($pretty, 0, $maxLen) . "\n...";
        }
        return $pretty;
    }

    /**
     * Shared SSRF-hardened, DNS-pinned HTTP delivery helper.
     */
    private static function sendPinnedHttp(
        string $url,
        string $body,
        string $method = 'POST',
        array $headers = []
    ): array {
        $resolved = self::validateAndResolvePublicUrl($url);
        if ($resolved['error'] !== null) {
            return ['success' => false, 'status_code' => 0, 'error' => 'Blocked: ' . $resolved['error'], 'body' => ''];
        }

        $method = in_array(strtoupper($method), ['POST', 'PUT', 'PATCH'], true) ? strtoupper($method) : 'POST';

        $respBuf = '';
        $maxRespBytes = 16384;
        $ch = curl_init($url);
        $opts = [
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_POSTFIELDS     => $body,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_WRITEFUNCTION  => static function ($ch, string $chunk) use (&$respBuf, $maxRespBytes): int {
                $len = strlen($chunk);
                if (strlen($respBuf) < $maxRespBytes) {
                    $respBuf .= substr($chunk, 0, $maxRespBytes - strlen($respBuf));
                }
                return strlen($respBuf) >= $maxRespBytes && $len > 0 ? 0 : $len;
            },
            CURLOPT_FOLLOWLOCATION => false, // SSRF protection: no redirects
            CURLOPT_CONNECTTIMEOUT => self::CONNECT_TIMEOUT_SEC,
            CURLOPT_TIMEOUT        => self::TOTAL_TIMEOUT_SEC,
            CURLOPT_MAXREDIRS      => 0,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_HTTPHEADER     => $headers,
        ];

        // Pin exact resolved public IP into cURL to eliminate DNS Rebinding TOCTOU SSRF
        if (!filter_var($resolved['host'], FILTER_VALIDATE_IP) && $resolved['ip'] !== '') {
            $opts[CURLOPT_RESOLVE] = ["{$resolved['host']}:{$resolved['port']}:{$resolved['ip']}"];
        }

        curl_setopt_array($ch, $opts);
        curl_exec($ch);
        $errNo = curl_errno($ch);
        $err   = curl_error($ch);
        $code  = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if ($err !== '' && $errNo !== CURLE_WRITE_ERROR) {
            return ['success' => false, 'status_code' => $code, 'error' => mb_substr($err, 0, 200), 'body' => ''];
        }
        $respStr = $respBuf;
        $ok = $code >= 200 && $code < 300;
        $errDetail = null;
        if (!$ok) {
            $snippet = trim(mb_substr(preg_replace('/\s+/', ' ', $respStr) ?? '', 0, 140));
            $errDetail = "HTTP {$code}" . ($snippet !== '' ? ": {$snippet}" : '');
        }
        return [
            'success'     => $ok,
            'status_code' => $code,
            'error'       => $errDetail,
            'body'        => $respStr,
        ];
    }

    private static function sendHttp(array $hook, array $payload, string $deliveryId): array
    {
        $url = (string)($hook['url'] ?? '');
        $method = strtoupper((string)($hook['http_method'] ?? 'POST'));
        if (!in_array($method, ['POST', 'PUT', 'PATCH'], true)) {
            $method = 'POST';
        }

        $template = trim((string)($hook['payload_template'] ?? ''));
        $json = $template !== ''
            ? self::renderPayloadTemplate($template, $payload)
            : (string)json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        $secret = self::resolveSecret($hook);
        $sig = hash_hmac('sha256', $json, $secret);

        $customHeaders = self::resolveCustomHeaders($hook);
        $hasContentType = false;
        $headerLines = [
            'User-Agent: DynamicAPI-Webhook/3.0',
            'X-Webhook-Event: ' . ($payload['event'] ?? 'document.created'),
            'X-Webhook-Delivery: ' . $deliveryId,
            'X-Webhook-Signature: sha256=' . $sig,
        ];

        foreach ($customHeaders as $hk => $hv) {
            $cleanKey = preg_replace('/[\r\n:]/', '', trim($hk)) ?? '';
            $cleanVal = preg_replace('/[\r\n]/', '', trim($hv)) ?? '';
            if ($cleanKey === '' || in_array(strtolower($cleanKey), self::FORBIDDEN_CUSTOM_HEADERS, true)) {
                continue;
            }
            if (strtolower($cleanKey) === 'content-type') {
                $hasContentType = true;
            }
            $headerLines[] = "{$cleanKey}: {$cleanVal}";
        }
        if (!$hasContentType) {
            array_unshift($headerLines, 'Content-Type: application/json');
        }

        $res = self::sendPinnedHttp($url, $json, $method, $headerLines);
        return [
            'success'     => $res['success'],
            'status_code' => $res['status_code'],
            'error'       => $res['error'],
        ];
    }

    /**
     * Slack Incoming Webhook (Block Kit + text fallback).
     */
    private static function sendSlack(array $hook, array $payload): array
    {
        $url = (string)($hook['url'] ?? '');
        $event     = (string)($payload['event'] ?? 'document.created');
        $schema    = (string)($payload['schema'] ?? 'unknown');
        $projectId = (string)($payload['project_id'] ?? 'default');
        $source    = (string)($payload['source'] ?? 'api');
        $docId     = (string)($payload['document_id'] ?? '');
        $ts        = (string)($payload['timestamp'] ?? gmdate('c'));
        $pretty    = self::prettyData($payload, 1500);

        $body = (string)json_encode([
            'text'   => "[{$event}] Schema: {$schema} (project: {$projectId}, source: {$source})",
            'blocks' => [
                [
                    'type' => 'header',
                    'text' => [
                        'type'  => 'plain_text',
                        'text'  => "Dynamic API • {$event}",
                        'emoji' => true,
                    ],
                ],
                [
                    'type'   => 'section',
                    'fields' => [
                        ['type' => 'mrkdwn', 'text' => "*Schema:*\n`{$schema}`"],
                        ['type' => 'mrkdwn', 'text' => "*Project:*\n`{$projectId}`"],
                        ['type' => 'mrkdwn', 'text' => "*Source:*\n`{$source}`"],
                        ['type' => 'mrkdwn', 'text' => "*Document ID:*\n`{$docId}`"],
                    ],
                ],
                [
                    'type' => 'section',
                    'text' => [
                        'type' => 'mrkdwn',
                        'text' => "```\n{$pretty}\n```",
                    ],
                ],
                [
                    'type'     => 'context',
                    'elements' => [
                        ['type' => 'mrkdwn', 'text' => "Timestamp: `{$ts}`"],
                    ],
                ],
            ],
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        $res = self::sendPinnedHttp($url, $body, 'POST', [
            'Content-Type: application/json',
            'User-Agent: DynamicAPI-Webhook/3.0',
        ]);
        return [
            'success'     => $res['success'],
            'status_code' => $res['status_code'],
            'error'       => $res['error'],
        ];
    }

    /**
     * Discord Incoming Webhook (Rich Embed).
     */
    private static function sendDiscord(array $hook, array $payload): array
    {
        $url = (string)($hook['url'] ?? '');
        $event     = (string)($payload['event'] ?? 'document.created');
        $schema    = (string)($payload['schema'] ?? 'unknown');
        $projectId = (string)($payload['project_id'] ?? 'default');
        $source    = (string)($payload['source'] ?? 'api');
        $docId     = (string)($payload['document_id'] ?? '');
        $ts        = (string)($payload['timestamp'] ?? gmdate('c'));
        $pretty    = self::prettyData($payload, 950); // Discord embed field max 1024 chars

        $color = match ($event) {
            'document.created' => 0x10B981, // emerald
            'document.updated' => 0xF59E0B, // amber
            'document.deleted' => 0xEF4444, // rose
            default            => 0x4F46E5, // indigo
        };

        $body = (string)json_encode([
            'username' => 'Dynamic API',
            'embeds'   => [[
                'title'     => "Dynamic API • {$event}",
                'color'     => $color,
                'fields'    => [
                    ['name' => 'Schema',  'value' => "`{$schema}`",    'inline' => true],
                    ['name' => 'Project', 'value' => "`{$projectId}`", 'inline' => true],
                    ['name' => 'Source',  'value' => "`{$source}`",    'inline' => true],
                    ['name' => 'Data',    'value' => "```json\n{$pretty}\n```", 'inline' => false],
                ],
                'footer'    => ['text' => "ID: {$docId}"],
                'timestamp' => $ts,
            ]],
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        $res = self::sendPinnedHttp($url, $body, 'POST', [
            'Content-Type: application/json',
            'User-Agent: DynamicAPI-Webhook/3.0',
        ]);
        return [
            'success'     => $res['success'],
            'status_code' => $res['status_code'],
            'error'       => $res['error'],
        ];
    }

    /**
     * Microsoft Teams / Power Automate Workflows Webhook (Adaptive Card 1.4).
     */
    private static function sendTeams(array $hook, array $payload): array
    {
        $url = (string)($hook['url'] ?? '');
        $event     = (string)($payload['event'] ?? 'document.created');
        $schema    = (string)($payload['schema'] ?? 'unknown');
        $projectId = (string)($payload['project_id'] ?? 'default');
        $source    = (string)($payload['source'] ?? 'api');
        $docId     = (string)($payload['document_id'] ?? '');
        $ts        = (string)($payload['timestamp'] ?? gmdate('c'));
        $pretty    = self::prettyData($payload, 1400);

        $body = (string)json_encode([
            'type'        => 'message',
            'attachments' => [[
                'contentType' => 'application/vnd.microsoft.card.adaptive',
                'contentUrl'  => null,
                'content'     => [
                    '$schema' => 'http://adaptivecards.io/schemas/adaptive-card.json',
                    'type'    => 'AdaptiveCard',
                    'version' => '1.4',
                    'body'    => [
                        [
                            'type'   => 'TextBlock',
                            'text'   => "Dynamic API • {$event}",
                            'weight' => 'Bolder',
                            'size'   => 'Medium',
                            'wrap'   => true,
                        ],
                        [
                            'type'  => 'FactSet',
                            'facts' => [
                                ['title' => 'Schema',      'value' => $schema],
                                ['title' => 'Project',     'value' => $projectId],
                                ['title' => 'Source',      'value' => $source],
                                ['title' => 'Document ID', 'value' => $docId],
                                ['title' => 'Timestamp',   'value' => $ts],
                            ],
                        ],
                        [
                            'type'     => 'TextBlock',
                            'text'     => $pretty,
                            'fontType' => 'Monospace',
                            'wrap'     => true,
                            'spacing'  => 'Medium',
                        ],
                    ],
                ],
            ]],
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        $res = self::sendPinnedHttp($url, $body, 'POST', [
            'Content-Type: application/json',
            'User-Agent: DynamicAPI-Webhook/3.0',
        ]);
        return [
            'success'     => $res['success'],
            'status_code' => $res['status_code'],
            'error'       => $res['error'],
        ];
    }

    /**
     * Lark / Feishu Custom Bot Webhook (Interactive Card + optional HMAC-SHA256 signature).
     */
    private static function sendLark(array $hook, array $payload): array
    {
        $url = (string)($hook['url'] ?? '');
        $event     = (string)($payload['event'] ?? 'document.created');
        $schema    = (string)($payload['schema'] ?? 'unknown');
        $projectId = (string)($payload['project_id'] ?? 'default');
        $source    = (string)($payload['source'] ?? 'api');
        $docId     = (string)($payload['document_id'] ?? '');
        $ts        = (string)($payload['timestamp'] ?? gmdate('c'));
        $pretty    = self::prettyData($payload, 1400);

        $headerTemplate = match ($event) {
            'document.created' => 'green',
            'document.updated' => 'orange',
            'document.deleted' => 'red',
            default            => 'blue',
        };

        $req = [
            'msg_type' => 'interactive',
            'card'     => [
                'header'   => [
                    'title'    => ['tag' => 'plain_text', 'content' => "Dynamic API • {$event}"],
                    'template' => $headerTemplate,
                ],
                'elements' => [
                    [
                        'tag'  => 'div',
                        'text' => [
                            'tag'     => 'lark_md',
                            'content' => "**Schema:** `{$schema}` | **Project:** `{$projectId}` | **Source:** `{$source}`\n**Document ID:** `{$docId}` | **Time:** `{$ts}`",
                        ],
                    ],
                    [
                        'tag'  => 'div',
                        'text' => [
                            'tag'     => 'lark_md',
                            'content' => "```json\n{$pretty}\n```",
                        ],
                    ],
                ],
            ],
        ];

        $larkSecret = self::resolveLarkSecret($hook);
        if ($larkSecret !== '') {
            $unixTs = (string)time();
            $stringToSign = $unixTs . "\n" . $larkSecret;
            $req['timestamp'] = $unixTs;
            $req['sign']      = base64_encode(hash_hmac('sha256', '', $stringToSign, true));
        }

        $body = (string)json_encode($req, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $res = self::sendPinnedHttp($url, $body, 'POST', [
            'Content-Type: application/json',
            'User-Agent: DynamicAPI-Webhook/3.0',
        ]);

        if ($res['success'] && $res['body'] !== '') {
            $decoded = json_decode($res['body'], true);
            if (is_array($decoded) && isset($decoded['code']) && (int)$decoded['code'] !== 0) {
                return [
                    'success'     => false,
                    'status_code' => $res['status_code'],
                    'error'       => (string)($decoded['msg'] ?? ('Lark error code ' . $decoded['code'])),
                ];
            }
        }

        return [
            'success'     => $res['success'],
            'status_code' => $res['status_code'],
            'error'       => $res['error'],
        ];
    }

    /**
     * Google Chat Incoming Webhook.
     */
    private static function sendGoogleChat(array $hook, array $payload): array
    {
        $url = (string)($hook['url'] ?? '');
        $event     = (string)($payload['event'] ?? 'document.created');
        $schema    = (string)($payload['schema'] ?? 'unknown');
        $projectId = (string)($payload['project_id'] ?? 'default');
        $source    = (string)($payload['source'] ?? 'api');
        $docId     = (string)($payload['document_id'] ?? '');
        $ts        = (string)($payload['timestamp'] ?? gmdate('c'));
        $pretty    = self::prettyData($payload, 1400);

        $text = implode("\n", [
            "*Dynamic API • {$event}*",
            "• *Schema:* `{$schema}` | *Project:* `{$projectId}` | *Source:* `{$source}`",
            "• *Document ID:* `{$docId}` | *Time:* `{$ts}`",
            "```\n{$pretty}\n```",
        ]);

        $body = (string)json_encode(['text' => $text], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $res = self::sendPinnedHttp($url, $body, 'POST', [
            'Content-Type: application/json',
            'User-Agent: DynamicAPI-Webhook/3.0',
        ]);
        return [
            'success'     => $res['success'],
            'status_code' => $res['status_code'],
            'error'       => $res['error'],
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
            $pretty = self::prettyData($payload, 1200);
            $lines[] = "<pre>" . htmlspecialchars($pretty, ENT_QUOTES, 'UTF-8') . "</pre>";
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
