<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Config;
use App\Database;
use App\Response;
use App\Security\RateLimiter;
use App\Services\EmailTemplateService;
use App\Services\QuotaService;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

/**
 * Professional Plan Subscription & Upgrade Request Workflow.
 * Users submit upgrade requests -> Confirmation email sent -> Admin reviews & approves/rejects ->
 * Plan upgraded automatically + Activation email sent via SMTP.
 */
class PlanRequestController
{
    private static function format(array $doc): array
    {
        return [
            'id'             => (string)$doc['_id'],
            'user_id'        => (string)($doc['user_id'] ?? ''),
            'username'       => (string)($doc['username'] ?? ''),
            'current_plan'   => (string)($doc['current_plan'] ?? 'free'),
            'requested_plan' => (string)($doc['requested_plan'] ?? 'pro'),
            'billing_cycle'  => (string)($doc['billing_cycle'] ?? 'monthly'),
            'contact_email'  => (string)($doc['contact_email'] ?? ''),
            'contact_phone'  => $doc['contact_phone'] ?? null,
            'note'           => $doc['note'] ?? null,
            'status'         => (string)($doc['status'] ?? 'pending'),
            'admin_note'     => $doc['admin_note'] ?? null,
            'lang'           => (string)($doc['lang'] ?? 'vi'),
            'created_at'     => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
            'processed_at'   => isset($doc['processed_at']) ? $doc['processed_at']->toDateTime()->format(DATE_ATOM) : null,
        ];
    }

    public static function mine(array $user): void
    {
        $cursor = Database::planRequests()->find(
            ['user_id' => $user['sub']],
            ['sort' => ['created_at' => -1], 'limit' => 20]
        );
        $data = [];
        foreach ($cursor as $doc) {
            $data[] = self::format($doc);
        }
        Response::json(['data' => $data, 'count' => count($data)]);
    }

    public static function create(array $user, array $body): void
    {
        $requested = strtolower(trim((string)($body['requested_plan'] ?? '')));
        if (!in_array($requested, ['pro', 'business'], true)) {
            Response::error('requested_plan must be "pro" or "business"', 400);
        }

        $billing = in_array($body['billing_cycle'] ?? 'monthly', ['monthly', 'yearly'], true)
            ? (string)$body['billing_cycle']
            : 'monthly';

        $uDoc = Database::users()->findOne(['_id' => new ObjectId($user['sub'])], ['projection' => ['email' => 1]]);
        $accountEmail = strtolower(trim((string)($uDoc['email'] ?? '')));

        $email = strtolower(trim((string)($body['contact_email'] ?? '')));
        if ($email === '') {
            $email = $accountEmail;
        }
        if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            Response::error('Invalid contact_email address', 400);
        }

        $phone = isset($body['contact_phone']) ? mb_substr(trim((string)$body['contact_phone']), 0, 40) : null;
        $note  = isset($body['note']) ? mb_substr(trim((string)$body['note']), 0, 500) : null;
        $lang  = ($body['lang'] ?? 'vi') === 'en' ? 'en' : 'vi';

        // Prevent duplicate spam pending requests for the same plan
        $pending = Database::planRequests()->findOne([
            'user_id'        => $user['sub'],
            'requested_plan' => $requested,
            'status'         => 'pending',
        ]);
        if ($pending) {
            Response::error('You already have a pending upgrade request for this plan.', 409);
        }

        $currentPlan = QuotaService::getUserPlan($user['sub'], $user['role'] ?? null);

        $doc = [
            'user_id'        => $user['sub'],
            'username'       => (string)($user['username'] ?? ''),
            'current_plan'   => $currentPlan,
            'requested_plan' => $requested,
            'billing_cycle'  => $billing,
            'contact_email'  => $email,
            'contact_phone'  => $phone !== '' ? $phone : null,
            'note'           => $note !== '' ? $note : null,
            'status'         => 'pending',
            'admin_note'     => null,
            'lang'           => $lang,
            'created_at'     => new UTCDateTime(),
            'processed_at'   => null,
        ];

        $res = Database::planRequests()->insertOne($doc);
        $doc['_id'] = $res->getInsertedId();

        // Send confirmation email ONLY to the user's own registered email (prevents third-party email bombing)
        // and enforce a strict per-user auto-email throttle (max 2/hour).
        $mailSent = false;
        if ($email !== '' && $accountEmail !== '' && strcasecmp($email, $accountEmail) === 0) {
            $userMailRl = RateLimiter::hit('user_auto_mail', $user['sub'], 2, 3600);
            if ($userMailRl['allowed']) {
                $planDef = QuotaService::getPlanDefinition($requested);
                $priceStr = $lang === 'en'
                    ? ('$' . (int)$planDef['price_usd'] . '/mo')
                    : (number_format((int)$planDef['price_vnd'], 0, ',', '.') . 'đ/tháng');
                $cycleLbl = $lang === 'en'
                    ? ($billing === 'yearly' ? 'Yearly' : 'Monthly')
                    : ($billing === 'yearly' ? 'Theo năm' : 'Theo tháng');

                $mailRes = EmailTemplateService::sendTemplate('plan_request_received', $email, [
                    'username'      => $doc['username'],
                    'plan_name'     => (string)$planDef['label'],
                    'billing_cycle' => $cycleLbl,
                    'price'         => $priceStr,
                    'request_id'    => strtoupper(substr((string)$doc['_id'], -8)),
                ], $lang);
                $mailSent = !empty($mailRes['success']);
            }
        }

        Response::json([
            'message'   => 'Plan upgrade request submitted successfully',
            'mail_sent' => $mailSent,
            'data'      => self::format($doc),
        ], 201);
    }

    public static function adminList(array $user): void
    {
        if (($user['role'] ?? '') !== 'admin') {
            Response::error('Admin access required', 403);
        }

        $filter = [];
        $status = trim((string)($_GET['status'] ?? ''));
        if (in_array($status, ['pending', 'approved', 'rejected'], true)) {
            $filter['status'] = $status;
        }

        $cursor = Database::planRequests()->find($filter, [
            'sort'  => ['created_at' => -1],
            'limit' => 100,
        ]);

        $data = [];
        foreach ($cursor as $doc) {
            $data[] = self::format($doc);
        }
        $pendingCount = Database::planRequests()->countDocuments(['status' => 'pending']);

        Response::json([
            'data'          => $data,
            'count'         => count($data),
            'pending_count' => $pendingCount,
        ]);
    }

    public static function adminProcess(array $user, string $id, array $body): void
    {
        if (($user['role'] ?? '') !== 'admin') {
            Response::error('Admin access required', 403);
        }

        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $action = strtolower(trim((string)($body['status'] ?? '')));
        if (!in_array($action, ['approved', 'rejected'], true)) {
            Response::error('status must be "approved" or "rejected"', 400);
        }

        $reqDoc = Database::planRequests()->findOne(['_id' => $oid]);
        if (!$reqDoc) {
            Response::error('Plan request not found', 404);
        }

        $adminNote = isset($body['admin_note']) ? mb_substr(trim((string)$body['admin_note']), 0, 300) : null;
        $sendEmail = array_key_exists('send_email', $body) ? (bool)$body['send_email'] : true;

        $updated = Database::planRequests()->findOneAndUpdate(
            ['_id' => $oid],
            ['$set' => [
                'status'       => $action,
                'admin_note'   => $adminNote !== '' ? $adminNote : null,
                'processed_by' => $user['sub'],
                'processed_at' => new UTCDateTime(),
            ]],
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );

        $mailSent = false;
        if ($action === 'approved') {
            $targetUid = (string)$reqDoc['user_id'];
            $newPlan = (string)$reqDoc['requested_plan'];

            Database::users()->updateOne(
                ['_id' => new ObjectId($targetUid)],
                ['$set' => ['plan' => $newPlan, 'updated_at' => new UTCDateTime()]]
            );
            QuotaService::invalidatePlanCache($targetUid);

            // Clear user status cache so /me reflects plan immediately
            $uCache = dirname(__DIR__, 2) . '/storage/cache/users/' . hash('sha256', $targetUid) . '.json';
            if (file_exists($uCache)) @unlink($uCache);

            $toEmail = (string)($reqDoc['contact_email'] ?? '');
            if ($sendEmail && filter_var($toEmail, FILTER_VALIDATE_EMAIL)) {
                $planDef = QuotaService::getPlanDefinition($newPlan);
                $dashUrl = Config::appUrl() . '/dashboard/';
                $lang = (string)($reqDoc['lang'] ?? 'vi');

                $mailRes = EmailTemplateService::sendTemplate('plan_approved', $toEmail, [
                    'username'         => (string)($reqDoc['username'] ?? ''),
                    'plan_name'        => (string)$planDef['label'],
                    'documents_limit'  => number_format((int)$planDef['documents']),
                    'public_req_limit' => number_format((int)$planDef['public_req_month']),
                    'admin_note'       => $adminNote ?: '',
                    'dashboard_url'    => $dashUrl,
                ], $lang);
                $mailSent = !empty($mailRes['success']);
            }
        }

        Response::json([
            'message'   => $action === 'approved' ? 'Plan request approved and activated!' : 'Plan request rejected',
            'mail_sent' => $mailSent,
            'data'      => self::format($updated),
        ]);
    }
}
