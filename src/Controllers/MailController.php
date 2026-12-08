<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Database;
use App\Response;
use App\Services\EmailTemplateService;
use App\Services\MailerService;

class MailController
{
    private static function requireAdmin(array $user): void
    {
        if (($user['role'] ?? '') !== 'admin') {
            Response::error('Admin access required', 403);
        }
    }

    public static function getConfig(array $user): void
    {
        self::requireAdmin($user);
        Response::json([
            'config' => MailerService::getAdminConfig(),
        ]);
    }

    public static function updateConfig(array $user, array $body): void
    {
        self::requireAdmin($user);
        try {
            $cfg = MailerService::updateConfig($body);
            Response::json(['message' => 'SMTP configuration updated', 'config' => $cfg]);
        } catch (\InvalidArgumentException $e) {
            Response::error($e->getMessage(), 400);
        }
    }

    public static function dnsCheck(array $user): void
    {
        self::requireAdmin($user);
        Response::json(MailerService::checkDnsDeliverability());
    }

    public static function sendTest(array $user, array $body): void
    {
        self::requireAdmin($user);
        $to = trim((string)($body['to'] ?? ''));
        $lang = ($body['lang'] ?? 'vi') === 'en' ? 'en' : 'vi';
        $tplKey = trim((string)($body['template'] ?? 'welcome'));

        if (!filter_var($to, FILTER_VALIDATE_EMAIL)) {
            Response::error('Valid recipient email address is required', 400);
        }

        $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
        $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
        $base = \App\Config::get('base_path', '');
        $dashUrl = "{$scheme}://{$host}{$base}/dashboard/";

        $sampleVars = [
            'username'         => $user['username'] ?? 'Admin',
            'invite_code'      => 'INV-TEST2026',
            'plan_name'        => 'Pro',
            'billing_cycle'    => $lang === 'en' ? 'Monthly' : 'Theo tháng',
            'price'            => $lang === 'en' ? '$9' : '199.000đ',
            'request_id'       => 'REQ-SAMPLE01',
            'documents_limit'  => '100,000',
            'public_req_limit' => '500,000',
            'register_url'     => "{$dashUrl}?invite=INV-TEST2026#register",
            'dashboard_url'    => $dashUrl,
            'expires_at'       => gmdate('Y-m-d', time() + 7 * 86400),
            'note'             => $lang === 'en' ? 'This is a test email to verify SMTP & inbox delivery.' : 'Đây là email kiểm thử cấu hình SMTP & khả năng vào hộp thư chính.',
            'admin_note'       => $lang === 'en' ? 'Activated by system test.' : 'Kích hoạt kiểm thử hệ thống.',
        ];

        $res = EmailTemplateService::sendTemplate($tplKey, $to, $sampleVars, $lang, true);
        if (!$res['success']) {
            Response::error('SMTP test failed: ' . ($res['error'] ?? 'Unknown error'), 502, ['result' => $res]);
        }

        Response::json([
            'message' => "Test email sent successfully to {$to} ({$res['duration_ms']}ms)",
            'result'  => $res,
        ]);
    }

    public static function listTemplates(array $user): void
    {
        self::requireAdmin($user);
        Response::json(['templates' => EmailTemplateService::getAll()]);
    }

    public static function updateTemplate(array $user, string $key, array $body): void
    {
        self::requireAdmin($user);
        try {
            $tpl = EmailTemplateService::update($key, $body);
            Response::json(['message' => 'Template saved', 'template' => $tpl]);
        } catch (\InvalidArgumentException $e) {
            Response::error($e->getMessage(), 400);
        }
    }

    public static function resetTemplate(array $user, string $key): void
    {
        self::requireAdmin($user);
        try {
            $tpl = EmailTemplateService::reset($key);
            Response::json(['message' => 'Template restored to default', 'template' => $tpl]);
        } catch (\InvalidArgumentException $e) {
            Response::error($e->getMessage(), 400);
        }
    }

    public static function logs(array $user): void
    {
        self::requireAdmin($user);
        $limit = min(max((int)($_GET['limit'] ?? 40), 1), 100);
        $cursor = Database::mailLogs()->find([], ['sort' => ['created_at' => -1], 'limit' => $limit]);

        $data = [];
        foreach ($cursor as $doc) {
            $data[] = [
                'id'          => (string)$doc['_id'],
                'to'          => (string)($doc['to'] ?? ''),
                'subject'     => (string)($doc['subject'] ?? ''),
                'template'    => (string)($doc['template'] ?? ''),
                'success'     => (bool)($doc['success'] ?? false),
                'error'       => $doc['error'] ?? null,
                'duration_ms' => (int)($doc['duration_ms'] ?? 0),
                'created_at'  => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
            ];
        }
        Response::json(['data' => $data, 'count' => count($data)]);
    }
}
