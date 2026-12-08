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
    private const ALLOWED_EVENTS = ['document.created'];

    private static function format(array $doc, ?string $rawSecretOnce = null): array
    {
        $type = (string)($doc['type'] ?? 'http');
        $out = [
            'id'                => (string)$doc['_id'],
            'name'              => (string)($doc['name'] ?? ''),
            'type'              => $type,
            'events'            => $doc['events'] ?? ['document.created'],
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
            $sec = WebhookService::resolveSecret($doc);
            $out['secret'] = $rawSecretOnce ?? ($sec !== '' ? ('whsec_' . substr($sec, 0, 6) . '••••') : '');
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
            if ($s === '') continue;
            if (!preg_match('/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/', $s)) {
                Response::error("Invalid schema name: {$s}", 400);
            }
            $clean[] = $s;
        }
        return empty($clean) ? null : array_values(array_unique($clean));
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

        $type = in_array($body['type'] ?? 'http', ['http', 'telegram'], true) ? (string)$body['type'] : 'http';
        $schemas = self::validateSchemas($body['schemas'] ?? null);

        $doc = [
            'user_id'    => $user['sub'],
            'project_id' => $projectId,
            'name'       => $name,
            'type'       => $type,
            'events'     => self::ALLOWED_EVENTS,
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
            $rawSecret = bin2hex(random_bytes(20));
            $doc['url'] = $url;
            $doc['secret_enc'] = MailerService::encryptSecret($rawSecret);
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
        if (array_key_exists('schemas', $body)) {
            $update['schemas'] = self::validateSchemas($body['schemas']);
        }

        $type = (string)($existing['type'] ?? 'http');
        if ($type === 'http' && array_key_exists('url', $body)) {
            $url = trim((string)$body['url']);
            $err = WebhookService::validatePublicUrl($url);
            if ($err !== null) {
                Response::error($err, 400);
            }
            $update['url'] = $url;
        }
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
