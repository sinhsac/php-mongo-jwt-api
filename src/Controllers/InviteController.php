<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Config;
use App\Database;
use App\Response;
use App\Services\EmailTemplateService;
use App\Services\QuotaService;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

/**
 * Admin-managed Invite Codes with usage limits, expiration dates, plan grants,
 * and built-in branded Email Invitations via SMTP.
 */
class InviteController
{
    private static function requireAdmin(array $user): void
    {
        if (($user['role'] ?? '') !== 'admin') {
            Response::error('Admin access required', 403);
        }
    }

    private static function format(array $doc): array
    {
        $nowMs = time() * 1000;
        $expMs = (isset($doc['expires_at']) && $doc['expires_at'] instanceof UTCDateTime)
            ? (int)$doc['expires_at']->toDateTime()->format('Uv')
            : null;
        $used = (int)($doc['used_count'] ?? 0);
        $max  = (int)($doc['max_uses'] ?? 1);

        $status = 'active';
        if (empty($doc['active'])) {
            $status = 'disabled';
        } elseif ($expMs !== null && $expMs <= $nowMs) {
            $status = 'expired';
        } elseif ($used >= $max) {
            $status = 'exhausted';
        }

        return [
            'id'           => (string)$doc['_id'],
            'code'         => (string)$doc['code'],
            'note'         => $doc['note'] ?? null,
            'plan_grant'   => (string)($doc['plan_grant'] ?? 'free'),
            'max_uses'     => $max,
            'used_count'   => $used,
            'sent_count'   => (int)($doc['sent_count'] ?? 0),
            'last_sent_to' => $doc['last_sent_to'] ?? null,
            'status'       => $status,
            'active'       => (bool)($doc['active'] ?? true),
            'expires_at'   => isset($doc['expires_at']) && $doc['expires_at'] instanceof UTCDateTime
                ? $doc['expires_at']->toDateTime()->format(DATE_ATOM)
                : null,
            'created_at'   => isset($doc['created_at']) && $doc['created_at'] instanceof UTCDateTime
                ? $doc['created_at']->toDateTime()->format(DATE_ATOM)
                : null,
        ];
    }

    private static function dispatchInviteEmail(array $inviteDoc, string $toEmail, string $lang = 'vi', ?string $customNote = null): array
    {
        $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
        $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
        $base = Config::get('base_path', '');
        $code = (string)$inviteDoc['code'];
        $regUrl = "{$scheme}://{$host}{$base}/dashboard/?invite=" . urlencode($code) . '#register';

        $planDef = QuotaService::getPlanDefinition((string)($inviteDoc['plan_grant'] ?? 'free'));
        $expiresText = isset($inviteDoc['expires_at']) && $inviteDoc['expires_at'] instanceof UTCDateTime
            ? $inviteDoc['expires_at']->toDateTime()->format('Y-m-d H:i') . ' UTC'
            : ($lang === 'en' ? 'No expiration' : 'Không giới hạn thời gian');

        $note = $customNote ?: (string)($inviteDoc['note'] ?? '');

        $res = EmailTemplateService::sendTemplate('invite', $toEmail, [
            'invite_code'  => $code,
            'plan_name'    => (string)$planDef['label'],
            'register_url' => $regUrl,
            'expires_at'   => $expiresText,
            'note'         => $note,
        ], $lang);

        if (!empty($res['success'])) {
            Database::inviteCodes()->updateOne(
                ['_id' => $inviteDoc['_id']],
                [
                    '$inc' => ['sent_count' => 1],
                    '$set' => ['last_sent_to' => $toEmail],
                ]
            );
        }

        return $res;
    }

    public static function list(array $user): void
    {
        self::requireAdmin($user);
        $cursor = Database::inviteCodes()->find([], ['sort' => ['created_at' => -1], 'limit' => 100]);
        $data = [];
        foreach ($cursor as $doc) {
            $data[] = self::format($doc);
        }
        Response::json(['data' => $data, 'count' => count($data)]);
    }

    public static function create(array $user, array $body): void
    {
        self::requireAdmin($user);

        $customCode = strtoupper(trim((string)($body['code'] ?? '')));
        if ($customCode === '') {
            $customCode = 'INV-' . strtoupper(bin2hex(random_bytes(4)));
        } elseif (!preg_match('/^[A-Z0-9_\-]{4,32}$/', $customCode)) {
            Response::error('Invite code must be 4-32 chars of A-Z, 0-9, -, _', 400);
        }

        if (Database::inviteCodes()->findOne(['code' => $customCode])) {
            Response::error('Invite code already exists', 409);
        }

        $planGrant = strtolower(trim((string)($body['plan_grant'] ?? 'free')));
        if (!isset(QuotaService::PLANS[$planGrant])) {
            $planGrant = 'free';
        }

        $maxUses = max(1, min(1000, (int)($body['max_uses'] ?? 5)));
        $expiresDays = max(0, min(365, (int)($body['expires_days'] ?? 30)));
        $note = isset($body['note']) ? mb_substr(trim((string)$body['note']), 0, 200) : null;

        $sendTo = trim((string)($body['send_to_email'] ?? ''));
        if ($sendTo !== '' && !filter_var($sendTo, FILTER_VALIDATE_EMAIL)) {
            Response::error('Invalid recipient email address', 400);
        }
        $lang = ($body['lang'] ?? 'vi') === 'en' ? 'en' : 'vi';

        $doc = [
            'code'         => $customCode,
            'note'         => $note !== '' ? $note : null,
            'plan_grant'   => $planGrant,
            'max_uses'     => $maxUses,
            'used_count'   => 0,
            'sent_count'   => 0,
            'last_sent_to' => null,
            'active'       => true,
            'expires_at'   => $expiresDays > 0 ? new UTCDateTime((time() + $expiresDays * 86400) * 1000) : null,
            'created_by'   => $user['sub'],
            'created_at'   => new UTCDateTime(),
        ];

        $res = Database::inviteCodes()->insertOne($doc);
        $doc['_id'] = $res->getInsertedId();

        $mailResult = null;
        if ($sendTo !== '') {
            $mailResult = self::dispatchInviteEmail($doc, $sendTo, $lang);
            if (!empty($mailResult['success'])) {
                $doc['sent_count'] = 1;
                $doc['last_sent_to'] = $sendTo;
            }
        }

        Response::json([
            'message'     => 'Invite code created',
            'mail_result' => $mailResult,
            'data'        => self::format($doc),
        ], 201);
    }

    /**
     * POST /admin/invites/{id}/send
     * Send an existing invite code to a recipient email via SMTP.
     */
    public static function sendEmail(array $user, string $id, array $body): void
    {
        self::requireAdmin($user);
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $doc = Database::inviteCodes()->findOne(['_id' => $oid]);
        if (!$doc) {
            Response::error('Invite code not found', 404);
        }

        $to = trim((string)($body['to'] ?? ''));
        if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
            Response::error('Valid recipient email address is required', 400);
        }

        $lang = ($body['lang'] ?? 'vi') === 'en' ? 'en' : 'vi';
        $customNote = isset($body['note']) ? mb_substr(trim((string)$body['note']), 0, 240) : null;

        $res = self::dispatchInviteEmail($doc, $to, $lang, $customNote);
        if (!$res['success']) {
            Response::error('Failed to send invite email: ' . ($res['error'] ?? 'SMTP error'), 502, ['result' => $res]);
        }

        Response::json([
            'message' => "Invitation email sent to {$to} ({$res['duration_ms']}ms)",
            'result'  => $res,
        ]);
    }

    public static function delete(array $user, string $id): void
    {
        self::requireAdmin($user);
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $res = Database::inviteCodes()->deleteOne(['_id' => $oid]);
        if ($res->getDeletedCount() === 0) {
            Response::error('Invite code not found', 404);
        }
        Response::json(['message' => 'Invite code deleted']);
    }

    public static function consumeForRegistration(string $rawCode): string
    {
        $code = strtoupper(trim($rawCode));
        if ($code === '') {
            Response::error('An invite code is required to register.', 403, ['code' => 'INVITE_REQUIRED']);
        }

        $now = new UTCDateTime();
        $result = Database::inviteCodes()->findOneAndUpdate(
            [
                'code'   => $code,
                'active' => true,
                '$expr'  => ['$lt' => ['$used_count', '$max_uses']],
                '$or'    => [
                    ['expires_at' => null],
                    ['expires_at' => ['$gt' => $now]],
                ],
            ],
            ['$inc' => ['used_count' => 1]],
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );

        if (!$result) {
            Response::error('Invalid, expired, or fully used invite code.', 403, ['code' => 'INVITE_INVALID']);
        }

        $plan = (string)($result['plan_grant'] ?? 'free');
        return isset(QuotaService::PLANS[$plan]) ? $plan : 'free';
    }
}
