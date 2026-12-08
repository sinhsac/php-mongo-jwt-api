<?php
declare(strict_types=1);

namespace App\Services;

use App\Database;
use MongoDB\BSON\UTCDateTime;

/**
 * Configurable Transactional Email Templates (VI + EN) with clean, spam-safe HTML shell
 * and automatic Plain-Text generation.
 */
class EmailTemplateService
{
    public static function defaults(): array
    {
        return [
            'invite' => [
                'key'         => 'invite',
                'name'        => 'Lời mời đăng ký (Invite Code)',
                'variables'   => ['brand_name', 'invite_code', 'plan_name', 'register_url', 'expires_at', 'note'],
                'subject_vi'  => 'Lời mời tham gia {{brand_name}} (Gói {{plan_name}})',
                'subject_en'  => 'You are invited to {{brand_name}} ({{plan_name}} Plan)',
                'body_vi'     => "<p>Xin chào,</p>\n<p>Bạn vừa nhận được lời mời đăng ký tài khoản trên <strong>{{brand_name}}</strong> với gói dịch vụ <strong>{{plan_name}}</strong>.</p>\n<p><strong>Mã mời của bạn:</strong> <code style=\"background:#eef2ff;color:#3730a3;padding:4px 10px;border-radius:6px;font-size:15px;font-weight:700;\">{{invite_code}}</code></p>\n<p>{{note}}</p>\n<p>Hạn sử dụng: {{expires_at}}</p>\n<p style=\"margin-top:20px;\"><a href=\"{{register_url}}\" style=\"display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;padding:11px 22px;border-radius:10px;font-weight:600;\">Đăng ký tài khoản ngay</a></p>\n<p style=\"color:#64748b;font-size:12px;\">Hoặc mở trực tiếp đường dẫn: {{register_url}}</p>",
                'body_en'     => "<p>Hello,</p>\n<p>You have been invited to join <strong>{{brand_name}}</strong> with the <strong>{{plan_name}}</strong> plan.</p>\n<p><strong>Your Invite Code:</strong> <code style=\"background:#eef2ff;color:#3730a3;padding:4px 10px;border-radius:6px;font-size:15px;font-weight:700;\">{{invite_code}}</code></p>\n<p>{{note}}</p>\n<p>Valid until: {{expires_at}}</p>\n<p style=\"margin-top:20px;\"><a href=\"{{register_url}}\" style=\"display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;padding:11px 22px;border-radius:10px;font-weight:600;\">Accept Invitation &amp; Sign Up</a></p>\n<p style=\"color:#64748b;font-size:12px;\">Or open this link directly: {{register_url}}</p>",
            ],
            'plan_request_received' => [
                'key'         => 'plan_request_received',
                'name'        => 'Xác nhận yêu cầu đăng ký gói',
                'variables'   => ['brand_name', 'username', 'plan_name', 'billing_cycle', 'price', 'request_id'],
                'subject_vi'  => 'Đã tiếp nhận yêu cầu nâng cấp gói {{plan_name}} — {{brand_name}}',
                'subject_en'  => 'Plan upgrade request received ({{plan_name}}) — {{brand_name}}',
                'body_vi'     => "<p>Xin chào <strong>{{username}}</strong>,</p>\n<p>Chúng tôi đã tiếp nhận yêu cầu đăng ký gói <strong>{{plan_name}}</strong> (Chu kỳ: {{billing_cycle}}, Mức phí: {{price}}).</p>\n<p>Mã yêu cầu: <code>{{request_id}}</code></p>\n<p>Quản trị viên sẽ kiểm tra và kích hoạt gói cho tài khoản của bạn trong thời gian sớm nhất. Bạn sẽ nhận được email thông báo ngay khi hoàn tất.</p>",
                'body_en'     => "<p>Hello <strong>{{username}}</strong>,</p>\n<p>We have received your subscription request for the <strong>{{plan_name}}</strong> plan (Cycle: {{billing_cycle}}, Price: {{price}}).</p>\n<p>Reference ID: <code>{{request_id}}</code></p>\n<p>Our team will review and activate your plan shortly. You will receive a confirmation email as soon as it is active.</p>",
            ],
            'plan_approved' => [
                'key'         => 'plan_approved',
                'name'        => 'Kích hoạt / Nâng cấp gói thành công',
                'variables'   => ['brand_name', 'username', 'plan_name', 'documents_limit', 'public_req_limit', 'admin_note', 'dashboard_url'],
                'subject_vi'  => 'Gói {{plan_name}} đã được kích hoạt — {{brand_name}}',
                'subject_en'  => 'Your {{plan_name}} plan is now active — {{brand_name}}',
                'body_vi'     => "<p>Xin chào <strong>{{username}}</strong>,</p>\n<p>Chúc mừng! Tài khoản của bạn trên <strong>{{brand_name}}</strong> đã được nâng cấp thành công lên gói <strong>{{plan_name}}</strong>.</p>\n<ul><li>Hạn mức Documents: <strong>{{documents_limit}}</strong></li><li>Public Requests / tháng: <strong>{{public_req_limit}}</strong></li></ul>\n<p>{{admin_note}}</p>\n<p style=\"margin-top:20px;\"><a href=\"{{dashboard_url}}\" style=\"display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;padding:11px 22px;border-radius:10px;font-weight:600;\">Mở Dashboard ngay</a></p>",
                'body_en'     => "<p>Hello <strong>{{username}}</strong>,</p>\n<p>Great news! Your account on <strong>{{brand_name}}</strong> has been upgraded to the <strong>{{plan_name}}</strong> plan.</p>\n<ul><li>Stored Documents Quota: <strong>{{documents_limit}}</strong></li><li>Monthly Public Requests: <strong>{{public_req_limit}}</strong></li></ul>\n<p>{{admin_note}}</p>\n<p style=\"margin-top:20px;\"><a href=\"{{dashboard_url}}\" style=\"display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;padding:11px 22px;border-radius:10px;font-weight:600;\">Open Dashboard</a></p>",
            ],
            'welcome' => [
                'key'         => 'welcome',
                'name'        => 'Chào mừng đăng ký mới',
                'variables'   => ['brand_name', 'username', 'plan_name', 'dashboard_url'],
                'subject_vi'  => 'Chào mừng {{username}} đến với {{brand_name}}',
                'subject_en'  => 'Welcome to {{brand_name}}, {{username}}',
                'body_vi'     => "<p>Xin chào <strong>{{username}}</strong>,</p>\n<p>Tài khoản của bạn trên <strong>{{brand_name}}</strong> đã được khởi tạo thành công (Gói hiện tại: <strong>{{plan_name}}</strong>).</p>\n<p>Bạn có thể bắt đầu tạo Workspace, API Key, Schema hoặc Hosted Form ngay bây giờ.</p>\n<p style=\"margin-top:20px;\"><a href=\"{{dashboard_url}}\" style=\"display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;padding:11px 22px;border-radius:10px;font-weight:600;\">Truy cập Dashboard</a></p>",
                'body_en'     => "<p>Hello <strong>{{username}}</strong>,</p>\n<p>Your account on <strong>{{brand_name}}</strong> is ready (Current plan: <strong>{{plan_name}}</strong>).</p>\n<p>You can start creating Workspaces, API Keys, Schemas, and Hosted Forms right away.</p>\n<p style=\"margin-top:20px;\"><a href=\"{{dashboard_url}}\" style=\"display:inline-block;background:#4f46e5;color:#ffffff;text-decoration:none;padding:11px 22px;border-radius:10px;font-weight:600;\">Go to Dashboard</a></p>",
            ],
        ];
    }

    public static function getAll(): array
    {
        $defs = self::defaults();
        try {
            $doc = Database::getDb()->selectCollection('settings')->findOne(['_id' => 'mail_templates']);
            if (is_array($doc) && is_array($doc['templates'] ?? null)) {
                foreach ($defs as $k => $tpl) {
                    if (is_array($doc['templates'][$k] ?? null)) {
                        $defs[$k] = array_merge($tpl, $doc['templates'][$k]);
                        $defs[$k]['key'] = $k;
                        $defs[$k]['variables'] = $tpl['variables'];
                    }
                }
            }
        } catch (\Throwable $e) {
            // fallback
        }
        return $defs;
    }

    public static function update(string $key, array $body): array
    {
        $all = self::getAll();
        if (!isset($all[$key])) {
            throw new \InvalidArgumentException("Unknown email template: {$key}");
        }

        $tpl = $all[$key];
        foreach (['subject_vi', 'subject_en'] as $sf) {
            if (array_key_exists($sf, $body)) {
                $tpl[$sf] = mb_substr(trim((string)$body[$sf]), 0, 200);
            }
        }
        foreach (['body_vi', 'body_en'] as $bf) {
            if (array_key_exists($bf, $body)) {
                $tpl[$bf] = mb_substr(trim(self::sanitizeHtml((string)$body[$bf])), 0, 12000);
            }
        }

        $all[$key] = $tpl;
        Database::getDb()->selectCollection('settings')->updateOne(
            ['_id' => 'mail_templates'],
            ['$set' => ['templates' => $all, 'updated_at' => new UTCDateTime()]],
            ['upsert' => true]
        );
        return $tpl;
    }

    public static function reset(string $key): array
    {
        $defaults = self::defaults();
        if (!isset($defaults[$key])) {
            throw new \InvalidArgumentException("Unknown email template: {$key}");
        }
        $all = self::getAll();
        $all[$key] = $defaults[$key];
        Database::getDb()->selectCollection('settings')->updateOne(
            ['_id' => 'mail_templates'],
            ['$set' => ['templates' => $all, 'updated_at' => new UTCDateTime()]],
            ['upsert' => true]
        );
        return $defaults[$key];
    }

    /**
     * Render subject, clean HTML email wrapper, and matching plain-text body.
     */
    public static function render(string $key, array $vars, string $lang = 'vi'): array
    {
        $all = self::getAll();
        $tpl = $all[$key] ?? self::defaults()['welcome'];
        $cfg = MailerService::getAdminConfig();
        $brand = (string)($cfg['brand_name'] ?: 'Dynamic API Platform');

        $vars = array_merge(['brand_name' => $brand], $vars);
        $lang = $lang === 'en' ? 'en' : 'vi';

        $subjectRaw = (string)($tpl["subject_{$lang}"] ?? $tpl['subject_vi']);
        $bodyRaw    = (string)($tpl["body_{$lang}"] ?? $tpl['body_vi']);

        $subject = self::interpolate($subjectRaw, $vars, false);
        $innerHtml = self::interpolate(self::sanitizeHtml($bodyRaw), $vars, true);

        $html = self::wrapLayout($brand, $subject, $innerHtml, $lang, (string)($cfg['unsubscribe_url'] ?? ''));
        $text = $subject . "\n" . str_repeat('-', min(48, mb_strlen($subject))) . "\n\n"
            . MailerService::htmlToPlainText($innerHtml) . "\n\n--\n{$brand}";

        return [
            'subject' => $subject,
            'html'    => $html,
            'text'    => $text,
        ];
    }

    public static function sendTemplate(
        string $key,
        string $toEmail,
        array $vars,
        string $lang = 'vi',
        bool $ignoreEnabledFlag = false
    ): array {
        $rendered = self::render($key, $vars, $lang);
        return MailerService::send(
            $toEmail,
            $rendered['subject'],
            $rendered['html'],
            $rendered['text'],
            $key,
            $ignoreEnabledFlag
        );
    }

    /**
     * Sanitize email template HTML: remove dangerous tags, inline event handlers, and scriptable URI schemes.
     */
    public static function sanitizeHtml(string $html): string
    {
        $clean = (string)preg_replace('/<(script|iframe|object|embed|form|svg|math|style)\b[^>]*>.*?<\/\1>/is', '', $html);
        $clean = (string)preg_replace('/<\/?(script|iframe|object|embed|form|svg|math|base|meta|link)\b[^>]*\/?>/is', '', $clean);
        $clean = (string)preg_replace('/\s+on[a-z]+\s*=\s*(?:"[^"]*"|\'[^\']*\'|[^\s>]+)/i', '', $clean);
        $clean = (string)preg_replace('/(href|src)\s*=\s*(["\']?)\s*(?:javascript|vbscript|data):/i', '$1=$2#blocked:', $clean);
        return $clean;
    }

    private static function interpolate(string $template, array $vars, bool $escapeHtml): string
    {
        return (string)preg_replace_callback('/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/', function ($m) use ($vars, $escapeHtml) {
            $k = $m[1];
            $val = isset($vars[$k]) ? (string)$vars[$k] : '';
            return $escapeHtml ? htmlspecialchars($val, ENT_QUOTES | ENT_HTML5, 'UTF-8') : $val;
        }, $template);
    }

    /**
     * Clean, lightweight, inbox-friendly transactional email layout (balanced HTML/Text ratio).
     */
    private static function wrapLayout(string $brand, string $title, string $innerHtml, string $lang, string $unsubUrl): string
    {
        $b = htmlspecialchars($brand, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $t = htmlspecialchars($title, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $footerNote = $lang === 'en'
            ? "This is a transactional email from {$b}. Please do not reply unless you need support."
            : "Đây là email giao dịch tự động từ hệ thống {$b}.";
        $unsubHtml = '';
        $unsubScheme = strtolower((string)(parse_url($unsubUrl, PHP_URL_SCHEME) ?? ''));
        if ($unsubUrl !== '' && in_array($unsubScheme, ['http', 'https'], true) && filter_var($unsubUrl, FILTER_VALIDATE_URL)) {
            $u = htmlspecialchars($unsubUrl, ENT_QUOTES | ENT_HTML5, 'UTF-8');
            $lbl = $lang === 'en' ? 'Manage email preferences' : 'Quản lý nhận thông báo';
            $unsubHtml = " &bull; <a href=\"{$u}\" style=\"color:#64748b;text-decoration:underline;\">{$lbl}</a>";
        }

        return "<!DOCTYPE html><html lang=\"{$lang}\"><head><meta charset=\"UTF-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{$t}</title></head>"
            . "<body style=\"margin:0;padding:0;background-color:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#1e293b;\">"
            . "<table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"background-color:#f8fafc;padding:28px 14px;\">"
            . "<tr><td align=\"center\">"
            . "<table role=\"presentation\" width=\"100%\" cellspacing=\"0\" cellpadding=\"0\" style=\"max-width:560px;background-color:#ffffff;border:1px solid #e2e8f0;border-radius:16px;overflow:hidden;\">"
            . "<tr><td style=\"background-color:#4f46e5;padding:18px 26px;color:#ffffff;font-size:16px;font-weight:700;letter-spacing:-0.01em;\">{$b}</td></tr>"
            . "<tr><td style=\"padding:26px;font-size:14px;line-height:1.65;color:#334155;\">{$innerHtml}</td></tr>"
            . "<tr><td style=\"padding:16px 26px;background-color:#f8fafc;border-top:1px solid #e2e8f0;font-size:11px;line-height:1.5;color:#64748b;\">{$footerNote}{$unsubHtml}</td></tr>"
            . "</table></td></tr></table></body></html>";
    }
}
