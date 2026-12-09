<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Database;
use App\Response;
use App\Services\MailerService;
use App\Services\QuotaService;
use App\Services\WebhookService;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

class WebhookController
{
    private const ALLOWED_TYPES   = ['http', 'telegram', 'slack', 'discord', 'teams', 'lark', 'google_chat'];
    private const ALLOWED_EVENTS  = ['document.created', 'document.updated', 'document.deleted'];
    private const ALLOWED_METHODS = ['POST', 'PUT', 'PATCH'];
    private const MAX_CUSTOM_HEADERS = 10;
    private const MAX_TEMPLATE_LEN   = 8192;

    private static function isSensitiveHeader(string $key): bool
    {
        return (bool)preg_match('/(auth|token|key|secret|pass|cookie|sign|credential)/i', $key);
    }

    private static function maskValue(string $val): string
    {
        $len = strlen($val);
        if ($len <= 6) {
            return '••••••';
        }
        return '••••••' . substr($val, -4);
    }

    private static function format(array $doc, ?string $rawSecretOnce = null): array
    {
        $type = (string)($doc['type'] ?? 'http');
        $out = [
            'id'                => (string)$doc['_id'],
            'name'              => (string)($doc['name'] ?? ''),
            'type'              => $type,
            'events'            => is_array($doc['events'] ?? null) && !empty($doc['events']) ? array_values($doc['events']) : ['document.created'],
            'schemas'           => $doc['schemas'] ?? null,
            'enabled'           => (bool)($doc['enabled'] ?? true),
            'last_triggered_at' => isset($doc['last_triggered_at']) ? $doc['last_triggered_at']->toDateTime()->format(DATE_ATOM) : null,
            'last_status'       => $doc['last_status'] ?? null,
            'last_success'      => $doc['last_success'] ?? null,
            'created_at'        => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
        ];

        if ($type === 'telegram') {
            $tok = WebhookService::resolveTelegramToken($doc);
            $out['telegram_chat_id'] = (string)($doc['telegram_chat_id'] ?? '');
            $out['telegram_bot_masked'] = $tok !== '' ? (substr($tok, 0, 8) . '••••' . substr($tok, -4)) : '';
        } else {
            $out['url'] = (string)($doc['url'] ?? '');

            if ($type === 'http') {
                $sec = WebhookService::resolveSecret($doc);
                $out['secret'] = $rawSecretOnce ?? ($sec !== '' ? ('whsec_' . substr($sec, 0, 6) . '••••') : '');
                $out['http_method'] = strtoupper((string)($doc['http_method'] ?? 'POST'));
                $tpl = (string)($doc['payload_template'] ?? '');
                $out['payload_template'] = $tpl;
                $out['has_payload_template'] = $tpl !== '';

                $rawHeaders = WebhookService::resolveCustomHeaders($doc);
                $formattedHeaders = [];
                foreach ($rawHeaders as $hk => $hv) {
                    $sensitive = self::isSensitiveHeader($hk);
                    $formattedHeaders[] = [
                        'key'       => $hk,
                        'value'     => $sensitive ? self::maskValue($hv) : $hv,
                        'sensitive' => $sensitive,
                    ];
                }
                $out['custom_headers'] = $formattedHeaders;
                $out['custom_headers_count'] = count($formattedHeaders);
            } elseif ($type === 'lark') {
                $out['has_lark_secret'] = WebhookService::resolveLarkSecret($doc) !== '';
            }
        }

        return $out;
    }

    private static function validateSchemas(mixed $schemas): ?array
    {
        if ($schemas === null || $schemas === '') {
            return null;
        }
        if (!is_array($schemas) || empty($schemas)) {
            return null;
        }
        $clean = [];
        foreach ($schemas as $s) {
            $s = trim((string)$s);
            if ($s === '') {
                continue;
            }
            if (!preg_match('/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/', $s)) {
                Response::error("Invalid schema name: {$s}", 400);
            }
            $clean[] = $s;
        }
        return empty($clean) ? null : array_values(array_unique($clean));
    }

    private static function validateEvents(mixed $events): array
    {
        if ($events === null || $events === '') {
            return ['document.created'];
        }
        if (!is_array($events)) {
            Response::error('events must be an array', 400);
        }
        $clean = [];
        foreach ($events as $ev) {
            $ev = trim((string)$ev);
            if (in_array($ev, self::ALLOWED_EVENTS, true)) {
                $clean[] = $ev;
            }
        }
        $clean = array_values(array_unique($clean));
        if (empty($clean)) {
            Response::error('At least one valid event is required (' . implode(', ', self::ALLOWED_EVENTS) . ')', 400);
        }
        return $clean;
    }

    /**
     * Validate and normalize custom HTTP headers (supports list of {key, value} or associative map).
     * When updating an existing webhook, masked values ('••••••...') preserve the previously encrypted value.
     *
     * @param array<string, string> $existingHeaders
     * @return array<string, string>
     */
    private static function validateCustomHeaders(mixed $input, array $existingHeaders = []): array
    {
        if ($input === null || $input === '' || $input === []) {
            return [];
        }
        if (!is_array($input)) {
            Response::error('custom_headers must be an array or object', 400);
        }

        $existingLower = [];
        foreach ($existingHeaders as $ek => $ev) {
            $existingLower[strtolower($ek)] = $ev;
        }

        $pairs = [];
        if (array_is_list($input)) {
            foreach ($input as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $k = trim((string)($row['key'] ?? ''));
                $v = trim((string)($row['value'] ?? ''));
                if ($k === '') {
                    continue;
                }
                $pairs[$k] = $v;
            }
        } else {
            foreach ($input as $k => $v) {
                $k = trim((string)$k);
                $v = is_scalar($v) ? trim((string)$v) : '';
                if ($k === '') {
                    continue;
                }
                $pairs[$k] = $v;
            }
        }

        if (count($pairs) > self::MAX_CUSTOM_HEADERS) {
            Response::error('Maximum ' . self::MAX_CUSTOM_HEADERS . ' custom headers allowed', 400);
        }

        $clean = [];
        foreach ($pairs as $k => $v) {
            if (!preg_match('/^[A-Za-z0-9\-_]{1,64}$/', $k)) {
                Response::error("Invalid header name: {$k}", 400);
            }
            $lower = strtolower($k);
            if (in_array($lower, WebhookService::FORBIDDEN_CUSTOM_HEADERS, true)) {
                Response::error("Header '{$k}' is not allowed for security reasons", 400);
            }
            if (preg_match('/[\r\n]/', $v)) {
                Response::error("Invalid newline characters in header '{$k}'", 400);
            }
            if (strlen($v) > 512) {
                Response::error("Header value for '{$k}' exceeds 512 characters", 400);
            }
            // Preserve existing secret header if user left masked placeholder untouched on edit
            if (($v === '' || str_starts_with($v, '••••')) && isset($existingLower[$lower])) {
                $v = $existingLower[$lower];
            }
            if ($v === '') {
                Response::error("Header value for '{$k}' cannot be empty", 400);
            }
            $clean[$k] = $v;
        }

        return $clean;
    }

    private static function validatePayloadTemplate(mixed $input): string
    {
        if ($input === null) {
            return '';
        }
        $tpl = trim((string)$input);
        if ($tpl === '') {
            return '';
        }
        if (strlen($tpl) > self::MAX_TEMPLATE_LEN) {
            Response::error('payload_template must not exceed ' . self::MAX_TEMPLATE_LEN . ' bytes', 400);
        }
        // Validate by rendering against a sample payload to ensure resulting JSON is valid
        $sample = [
            'event'       => 'document.created',
            'project_id'  => 'default',
            'schema'      => 'sample',
            'document_id' => '000000000000000000000000',
            'source'      => 'validation',
            'data'        => ['example' => 'value'],
            'timestamp'   => gmdate('c'),
        ];
        $rendered = WebhookService::renderPayloadTemplate($tpl, $sample);
        json_decode($rendered, true);
        if (json_last_error() !== JSON_ERROR_NONE) {
            Response::error('payload_template must produce valid JSON: ' . json_last_error_msg(), 400);
        }
        return $tpl;
    }

    public static function list(array $user): void
    {
        $projectId = ProjectController::resolveProjectId($user['sub']);
        $filter = array_merge(['user_id' => $user['sub']], ProjectController::projectFilter($projectId));
        $cursor = Database::webhooks()->find(
            $filter,
            ['sort' => ['created_at' => -1]]
        );
        $data = [];
        foreach ($cursor as $doc) {
            $data[] = self::format($doc);
        }
        Response::json(['data' => $data, 'count' => count($data)]);
    }

    public static function create(array $user, array $body): void
    {
        $name = trim((string)($body['name'] ?? ''));
        if ($name === '' || mb_strlen($name) > 80) {
            Response::error('name is required (max 80 chars)', 400);
        }

        QuotaService::enforceResourceQuota($user['sub'], 'webhooks', 1, $user['role'] ?? null);
        $projectId = ProjectController::resolveProjectId($user['sub']);

        $rawType = strtolower(trim((string)($body['type'] ?? 'http')));
        if (!in_array($rawType, self::ALLOWED_TYPES, true)) {
            Response::error('Invalid webhook type. Allowed: ' . implode(', ', self::ALLOWED_TYPES), 400);
        }
        $type    = $rawType;
        $events  = self::validateEvents($body['events'] ?? null);
        $schemas = self::validateSchemas($body['schemas'] ?? null);

        $doc = [
            'user_id'    => $user['sub'],
            'project_id' => $projectId,
            'name'       => $name,
            'type'       => $type,
            'events'     => $events,
            'schemas'    => $schemas,
            'enabled'    => true,
            'created_at' => new UTCDateTime(),
            'updated_at' => new UTCDateTime(),
        ];

        $rawSecret = null;
        if ($type === 'telegram') {
            $botToken = trim((string)($body['telegram_bot_token'] ?? ''));
            $chatId   = trim((string)($body['telegram_chat_id'] ?? ''));
            if (!preg_match('/^\d{6,15}:[A-Za-z0-9_\-]{20,64}$/', $botToken)) {
                Response::error('Invalid Telegram Bot Token format (expected 123456789:ABCdef...)', 400);
            }
            if (!preg_match('/^-?\d{4,20}$/', $chatId)) {
                Response::error('Invalid Telegram Chat ID (numeric ID, e.g. -1001234567890 or 123456789)', 400);
            }
            $doc['telegram_bot_token_enc'] = MailerService::encryptSecret($botToken);
            $doc['telegram_chat_id']       = $chatId;
        } else {
            $url = trim((string)($body['url'] ?? ''));
            $err = WebhookService::validatePublicUrl($url);
            if ($err !== null) {
                Response::error($err, 400);
            }
            $doc['url'] = $url;

            if ($type === 'http') {
                $method = strtoupper(trim((string)($body['http_method'] ?? 'POST')));
                if (!in_array($method, self::ALLOWED_METHODS, true)) {
                    Response::error('http_method must be POST, PUT, or PATCH', 400);
                }
                $customHeaders = self::validateCustomHeaders($body['custom_headers'] ?? null);
                $payloadTemplate = self::validatePayloadTemplate($body['payload_template'] ?? null);

                $rawSecret = bin2hex(random_bytes(20));
                $doc['secret_enc']       = MailerService::encryptSecret($rawSecret);
                $doc['http_method']      = $method;
                $doc['payload_template'] = $payloadTemplate;
                if (!empty($customHeaders)) {
                    $doc['custom_headers_enc'] = MailerService::encryptSecret(
                        (string)json_encode($customHeaders, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES)
                    );
                }
            } elseif ($type === 'lark') {
                $larkSecret = trim((string)($body['lark_secret'] ?? ''));
                if ($larkSecret !== '') {
                    if (strlen($larkSecret) > 256) {
                        Response::error('lark_secret must not exceed 256 characters', 400);
                    }
                    $doc['lark_secret_enc'] = MailerService::encryptSecret($larkSecret);
                }
            }
        }

        $res = Database::webhooks()->insertOne($doc);
        $doc['_id'] = $res->getInsertedId();
        QuotaService::adjustResourceCount($user['sub'], 'webhooks', 1);

        Response::json([
            'message' => 'Webhook created',
            'data'    => self::format($doc, $rawSecret ? ('whsec_' . $rawSecret) : null),
        ], 201);
    }

    public static function update(array $user, string $id, array $body): void
    {
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $existing = Database::webhooks()->findOne(['_id' => $oid, 'user_id' => $user['sub']]);
        if (!$existing) {
            Response::error('Webhook not found', 404);
        }

        $update = ['updated_at' => new UTCDateTime()];

        if (array_key_exists('name', $body)) {
            $name = trim((string)$body['name']);
            if ($name === '' || mb_strlen($name) > 80) {
                Response::error('name must be 1-80 chars', 400);
            }
            $update['name'] = $name;
        }
        if (array_key_exists('enabled', $body)) {
            $update['enabled'] = (bool)$body['enabled'];
        }
        if (array_key_exists('events', $body)) {
            $update['events'] = self::validateEvents($body['events']);
        }
        if (array_key_exists('schemas', $body)) {
            $update['schemas'] = self::validateSchemas($body['schemas']);
        }

        $type = (string)($existing['type'] ?? 'http');
        if ($type === 'telegram') {
            if (!empty($body['telegram_bot_token'])) {
                $botToken = trim((string)$body['telegram_bot_token']);
                if (!preg_match('/^\d{6,15}:[A-Za-z0-9_\-]{20,64}$/', $botToken)) {
                    Response::error('Invalid Telegram Bot Token format', 400);
                }
                $update['telegram_bot_token_enc'] = MailerService::encryptSecret($botToken);
                $update['telegram_bot_token'] = null;
            }
            if (array_key_exists('telegram_chat_id', $body)) {
                $chatId = trim((string)$body['telegram_chat_id']);
                if (!preg_match('/^-?\d{4,20}$/', $chatId)) {
                    Response::error('Invalid Telegram Chat ID', 400);
                }
                $update['telegram_chat_id'] = $chatId;
            }
        } else {
            if (array_key_exists('url', $body)) {
                $url = trim((string)$body['url']);
                $err = WebhookService::validatePublicUrl($url);
                if ($err !== null) {
                    Response::error($err, 400);
                }
                $update['url'] = $url;
            }

            if ($type === 'http') {
                if (array_key_exists('http_method', $body)) {
                    $method = strtoupper(trim((string)$body['http_method']));
                    if (!in_array($method, self::ALLOWED_METHODS, true)) {
                        Response::error('http_method must be POST, PUT, or PATCH', 400);
                    }
                    $update['http_method'] = $method;
                }
                if (array_key_exists('payload_template', $body)) {
                    $update['payload_template'] = self::validatePayloadTemplate($body['payload_template']);
                }
                if (array_key_exists('custom_headers', $body)) {
                    $existingHeaders = WebhookService::resolveCustomHeaders($existing);
                    $cleanHeaders = self::validateCustomHeaders($body['custom_headers'], $existingHeaders);
                    $update['custom_headers_enc'] = !empty($cleanHeaders)
                        ? MailerService::encryptSecret((string)json_encode($cleanHeaders, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES))
                        : null;
                }
            } elseif ($type === 'lark') {
                if (array_key_exists('lark_secret', $body)) {
                    $larkSecret = trim((string)$body['lark_secret']);
                    if ($larkSecret !== '') {
                        if (strlen($larkSecret) > 256) {
                            Response::error('lark_secret must not exceed 256 characters', 400);
                        }
                        $update['lark_secret_enc'] = MailerService::encryptSecret($larkSecret);
                    } elseif (!empty($body['clear_lark_secret'])) {
                        $update['lark_secret_enc'] = null;
                    }
                }
            }
        }

        $result = Database::webhooks()->findOneAndUpdate(
            ['_id' => $oid, 'user_id' => $user['sub']],
            ['$set' => $update],
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );

        Response::json(['message' => 'Updated', 'data' => self::format($result)]);
    }

    public static function delete(array $user, string $id): void
    {
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $res = Database::webhooks()->deleteOne(['_id' => $oid, 'user_id' => $user['sub']]);
        if ($res->getDeletedCount() === 0) {
            Response::error('Webhook not found', 404);
        }
        QuotaService::adjustResourceCount($user['sub'], 'webhooks', -1);
        Response::json(['message' => 'Webhook deleted']);
    }

    public static function test(array $user, string $id): void
    {
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $hook = Database::webhooks()->findOne(['_id' => $oid, 'user_id' => $user['sub']]);
        if (!$hook) {
            Response::error('Webhook not found', 404);
        }

        $samplePayload = [
            'event'       => 'webhook.test',
            'project_id'  => (string)($hook['project_id'] ?? ProjectController::DEFAULT_PROJECT),
            'schema'      => 'test_event',
            'document_id' => '000000000000000000000000',
            'source'      => 'dashboard_test',
            'data'        => [
                'message' => 'Kết nối Webhook thành công từ Dynamic API Platform!',
                'user'    => $user['username'] ?? '',
            ],
            'timestamp'   => gmdate('c'),
        ];

        $result = WebhookService::deliver($hook, $samplePayload);
        Response::json([
            'message' => $result['success'] ? 'Test notification sent successfully!' : ('Delivery failed: ' . ($result['error'] ?? 'Unknown error')),
            'result'  => $result,
        ], $result['success'] ? 200 : 502);
    }

    public static function deliveries(array $user): void
    {
        $limit = min(max((int)($_GET['limit'] ?? 30), 1), 100);
        $cursor = Database::webhookDeliveries()->find(
            ['user_id' => $user['sub']],
            ['sort' => ['created_at' => -1], 'limit' => $limit]
        );

        $data = [];
        foreach ($cursor as $doc) {
            $data[] = [
                'id'          => (string)$doc['_id'],
                'webhook_id'  => (string)($doc['webhook_id'] ?? ''),
                'name'        => (string)($doc['name'] ?? ''),
                'type'        => (string)($doc['type'] ?? 'http'),
                'event'       => (string)($doc['event'] ?? ''),
                'schema'      => (string)($doc['schema'] ?? ''),
                'status_code' => (int)($doc['status_code'] ?? 0),
                'success'     => (bool)($doc['success'] ?? false),
                'duration_ms' => (int)($doc['duration_ms'] ?? 0),
                'error'       => $doc['error'] ?? null,
                'created_at'  => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
            ];
        }

        Response::json(['data' => $data, 'count' => count($data)]);
    }
}
