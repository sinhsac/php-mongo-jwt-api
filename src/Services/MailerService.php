<?php
declare(strict_types=1);

namespace App\Services;

use App\Config;
use App\Database;
use App\Security\RateLimiter;
use MongoDB\BSON\UTCDateTime;

/**
 * RFC-5321 / RFC-5322 SMTP Mailer engineered for high inbox deliverability (Anti-Spam):
 * - Native STARTTLS (587) & SSL/SMTPS (465) with AUTH LOGIN / PLAIN
 * - Multipart/Alternative (Text + HTML) to avoid HTML-only spam penalties
 * - Unique Message-ID matching sender domain, proper UTF-8 MIME headers, Reply-To, List-Unsubscribe
 * - Optional RFC-6376 DKIM RSA-SHA256 signing (relaxed/relaxed)
 * - AES-256-GCM encryption for stored SMTP password & DKIM private key
 * - Live DNS deliverability checker (SPF, DMARC, DKIM, MX)
 */
class MailerService
{
    private const SOCKET_TIMEOUT = 10;

    public static function defaultConfig(): array
    {
        return [
            'enabled'          => false,
            'host'             => '',
            'port'             => 587,
            'encryption'       => 'tls', // tls (STARTTLS) | ssl (SMTPS) | none
            'username'         => '',
            'password_enc'     => '',
            'from_email'       => '',
            'from_name'        => 'Dynamic API Platform',
            'reply_to'         => '',
            'unsubscribe_url'  => '',
            'brand_name'       => 'Dynamic API Platform',
            'dkim_domain'      => '',
            'dkim_selector'    => 'default',
            'dkim_private_enc' => '',
            'send_welcome'     => false,
        ];
    }

    private static function encKey(): string
    {
        return hash('sha256', (string)Config::get('jwt_secret') . '|smtp_enc_v1', true);
    }

    public static function encryptSecret(string $plain): string
    {
        if ($plain === '') return '';
        $iv = random_bytes(12);
        $tag = '';
        $cipher = openssl_encrypt($plain, 'aes-256-gcm', self::encKey(), OPENSSL_RAW_DATA, $iv, $tag);
        if ($cipher === false) return '';
        return base64_encode($iv . $tag . $cipher);
    }

    public static function decryptSecret(string $encoded): string
    {
        if ($encoded === '') return '';
        $raw = base64_decode($encoded, true);
        if ($raw === false || strlen($raw) < 28) return '';
        $iv = substr($raw, 0, 12);
        $tag = substr($raw, 12, 16);
        $cipher = substr($raw, 28);
        $plain = openssl_decrypt($cipher, 'aes-256-gcm', self::encKey(), OPENSSL_RAW_DATA, $iv, $tag);
        return $plain === false ? '' : $plain;
    }

    public static function getRawConfig(): array
    {
        $cfg = self::defaultConfig();
        try {
            $doc = Database::getDb()->selectCollection('settings')->findOne(['_id' => 'mail_smtp']);
            if (is_array($doc)) {
                unset($doc['_id'], $doc['updated_at']);
                $cfg = array_merge($cfg, $doc);
            }
        } catch (\Throwable $e) {
            // fallback
        }
        return $cfg;
    }

    /**
     * Public-safe representation for Admin UI (never exposes secrets).
     */
    public static function getAdminConfig(): array
    {
        $cfg = self::getRawConfig();
        return [
            'enabled'          => (bool)$cfg['enabled'],
            'host'             => (string)$cfg['host'],
            'port'             => (int)$cfg['port'],
            'encryption'       => (string)$cfg['encryption'],
            'username'         => (string)$cfg['username'],
            'has_password'     => !empty($cfg['password_enc']),
            'from_email'       => (string)$cfg['from_email'],
            'from_name'        => (string)$cfg['from_name'],
            'reply_to'         => (string)$cfg['reply_to'],
            'unsubscribe_url'  => (string)$cfg['unsubscribe_url'],
            'brand_name'       => (string)$cfg['brand_name'],
            'dkim_domain'      => (string)$cfg['dkim_domain'],
            'dkim_selector'    => (string)$cfg['dkim_selector'],
            'has_dkim_key'     => !empty($cfg['dkim_private_enc']),
            'send_welcome'     => (bool)$cfg['send_welcome'],
        ];
    }

    public static function updateConfig(array $body): array
    {
        $cur = self::getRawConfig();
        $next = $cur;

        if (array_key_exists('enabled', $body))      $next['enabled'] = (bool)$body['enabled'];
        if (array_key_exists('send_welcome', $body)) $next['send_welcome'] = (bool)$body['send_welcome'];
        if (array_key_exists('host', $body))         $next['host'] = trim((string)$body['host']);
        if (array_key_exists('port', $body))         $next['port'] = max(1, min(65535, (int)$body['port']));
        if (array_key_exists('encryption', $body) && in_array($body['encryption'], ['tls', 'ssl', 'none'], true)) {
            $next['encryption'] = (string)$body['encryption'];
        }
        if (array_key_exists('username', $body))     $next['username'] = trim((string)$body['username']);
        if (!empty($body['password'])) {
            $next['password_enc'] = self::encryptSecret((string)$body['password']);
        }
        if (array_key_exists('from_email', $body)) {
            $fe = trim((string)$body['from_email']);
            if ($fe !== '' && !filter_var($fe, FILTER_VALIDATE_EMAIL)) {
                throw new \InvalidArgumentException('Invalid from_email address.');
            }
            $next['from_email'] = $fe;
        }
        if (array_key_exists('from_name', $body)) {
            $next['from_name'] = mb_substr(trim((string)$body['from_name']), 0, 80);
        }
        if (array_key_exists('reply_to', $body)) {
            $rt = trim((string)$body['reply_to']);
            if ($rt !== '' && !filter_var($rt, FILTER_VALIDATE_EMAIL)) {
                throw new \InvalidArgumentException('Invalid reply_to email address.');
            }
            $next['reply_to'] = $rt;
        }
        if (array_key_exists('unsubscribe_url', $body)) {
            $u = mb_substr(trim((string)$body['unsubscribe_url']), 0, 240);
            if ($u !== '' && !filter_var($u, FILTER_VALIDATE_EMAIL)) {
                $scheme = strtolower((string)(parse_url($u, PHP_URL_SCHEME) ?? ''));
                if (!in_array($scheme, ['http', 'https'], true) || !filter_var($u, FILTER_VALIDATE_URL)) {
                    throw new \InvalidArgumentException('unsubscribe_url must be a valid http(s) URL or email address.');
                }
            }
            $next['unsubscribe_url'] = $u;
        }
        if (array_key_exists('brand_name', $body)) {
            $next['brand_name'] = mb_substr(trim((string)$body['brand_name']), 0, 80);
        }
        if (array_key_exists('dkim_domain', $body)) {
            $next['dkim_domain'] = strtolower(trim((string)$body['dkim_domain']));
        }
        if (array_key_exists('dkim_selector', $body)) {
            $sel = preg_replace('/[^a-zA-Z0-9_\-\.]/', '', trim((string)$body['dkim_selector'])) ?? 'default';
            $next['dkim_selector'] = $sel !== '' ? $sel : 'default';
        }
        if (array_key_exists('dkim_private_key', $body)) {
            $pk = trim((string)$body['dkim_private_key']);
            if ($pk === '__CLEAR__') {
                $next['dkim_private_enc'] = '';
            } elseif ($pk !== '') {
                $res = @openssl_pkey_get_private($pk);
                if ($res === false) {
                    throw new \InvalidArgumentException('Invalid RSA private key PEM for DKIM.');
                }
                $next['dkim_private_enc'] = self::encryptSecret($pk);
            }
        }

        Database::getDb()->selectCollection('settings')->updateOne(
            ['_id' => 'mail_smtp'],
            ['$set' => array_merge($next, ['updated_at' => new UTCDateTime()])],
            ['upsert' => true]
        );

        return self::getAdminConfig();
    }

    /**
     * Send an email via configured SMTP server with anti-spam formatting & optional DKIM signing.
     * Always returns ['success' => bool, 'error' => ?string, 'duration_ms' => int, 'message_id' => ?string].
     */
    public static function send(
        string $toEmail,
        string $subject,
        string $htmlBody,
        string $textBody = '',
        string $templateKey = 'custom',
        bool $ignoreEnabledFlag = false
    ): array {
        $t0 = microtime(true);
        $toEmail = trim($toEmail);

        if (!filter_var($toEmail, FILTER_VALIDATE_EMAIL)) {
            return ['success' => false, 'error' => 'Invalid recipient email address', 'duration_ms' => 0, 'message_id' => null];
        }

        $cfg = self::getRawConfig();
        if (!$ignoreEnabledFlag && empty($cfg['enabled'])) {
            return ['success' => false, 'error' => 'SMTP is disabled', 'duration_ms' => 0, 'message_id' => null];
        }
        if (empty($cfg['host']) || empty($cfg['from_email'])) {
            return ['success' => false, 'error' => 'SMTP host and from_email must be configured', 'duration_ms' => 0, 'message_id' => null];
        }

        // Protect sender IP reputation with outbound hourly throttle (max 120 emails/hour)
        $rl = RateLimiter::hit('smtp_outbound_hr', 'global', 120, 3600);
        if (!$rl['allowed']) {
            return self::logAndReturn($toEmail, $subject, $templateKey, false, 'Hourly outbound SMTP throttle reached (protects sender reputation)', $t0, null);
        }

        $fromEmail = (string)$cfg['from_email'];
        $fromName  = (string)($cfg['from_name'] ?: 'Dynamic API');
        $fromDomain = strtolower(substr(strrchr($fromEmail, '@') ?: '@localhost', 1));
        $messageId = '<' . bin2hex(random_bytes(12)) . '.' . time() . '@' . $fromDomain . '>';

        if ($textBody === '') {
            $textBody = self::htmlToPlainText($htmlBody);
        }

        $boundary = 'bnd_' . bin2hex(random_bytes(12));
        $encodedSubject = self::encodeHeader($subject);
        $encodedFrom = ($fromName !== '' ? self::encodeHeader($fromName) . ' ' : '') . '<' . $fromEmail . '>';

        $headers = [
            'Date'         => gmdate('D, d M Y H:i:s +0000'),
            'From'         => $encodedFrom,
            'To'           => '<' . $toEmail . '>',
            'Subject'      => $encodedSubject,
            'Message-ID'   => $messageId,
            'MIME-Version' => '1.0',
            'Content-Type' => 'multipart/alternative; boundary="' . $boundary . '"',
        ];

        if (!empty($cfg['reply_to'])) {
            $headers['Reply-To'] = '<' . $cfg['reply_to'] . '>';
        }
        if (!empty($cfg['unsubscribe_url'])) {
            $unsub = trim((string)$cfg['unsubscribe_url']);
            $unsubScheme = strtolower((string)(parse_url($unsub, PHP_URL_SCHEME) ?? ''));
            if (filter_var($unsub, FILTER_VALIDATE_EMAIL)) {
                $headers['List-Unsubscribe'] = '<mailto:' . $unsub . '?subject=unsubscribe>';
            } elseif (in_array($unsubScheme, ['http', 'https'], true) && filter_var($unsub, FILTER_VALIDATE_URL)) {
                $headers['List-Unsubscribe'] = '<' . $unsub . '>';
                $headers['List-Unsubscribe-Post'] = 'List-Unsubscribe=One-Click';
            }
        }
        $headers['Auto-Submitted'] = 'auto-generated';

        $body = "--{$boundary}\r\n"
            . "Content-Type: text/plain; charset=UTF-8\r\n"
            . "Content-Transfer-Encoding: base64\r\n\r\n"
            . chunk_split(base64_encode($textBody), 76, "\r\n")
            . "\r\n--{$boundary}\r\n"
            . "Content-Type: text/html; charset=UTF-8\r\n"
            . "Content-Transfer-Encoding: base64\r\n\r\n"
            . chunk_split(base64_encode($htmlBody), 76, "\r\n")
            . "\r\n--{$boundary}--\r\n";

        // Optional RFC-6376 DKIM-Signature (RSA-SHA256, relaxed/relaxed)
        $dkimHeader = '';
        if (!empty($cfg['dkim_private_enc'])) {
            $dkimPem = self::decryptSecret((string)$cfg['dkim_private_enc']);
            $dkimDomain = (string)($cfg['dkim_domain'] ?: $fromDomain);
            $dkimSelector = (string)($cfg['dkim_selector'] ?: 'default');
            if ($dkimPem !== '' && $dkimDomain !== '') {
                $dkimHeader = self::buildDkimHeader($headers, $body, $dkimDomain, $dkimSelector, $dkimPem);
            }
        }

        $rawHeaders = '';
        if ($dkimHeader !== '') {
            $rawHeaders .= $dkimHeader . "\r\n";
        }
        foreach ($headers as $k => $v) {
            $rawHeaders .= "{$k}: {$v}\r\n";
        }

        $rawMessage = $rawHeaders . "\r\n" . $body;
        $password = self::decryptSecret((string)($cfg['password_enc'] ?? ''));

        try {
            self::smtpTransmit(
                (string)$cfg['host'],
                (int)$cfg['port'],
                (string)$cfg['encryption'],
                (string)$cfg['username'],
                $password,
                $fromEmail,
                $toEmail,
                $rawMessage,
                $fromDomain
            );
            return self::logAndReturn($toEmail, $subject, $templateKey, true, null, $t0, $messageId);
        } catch (\Throwable $e) {
            return self::logAndReturn($toEmail, $subject, $templateKey, false, $e->getMessage(), $t0, $messageId);
        }
    }

    /**
     * Live DNS Deliverability Audit (MX, SPF, DMARC, DKIM) for the sender domain.
     */
    public static function checkDnsDeliverability(): array
    {
        $cfg = self::getRawConfig();
        $fromEmail = (string)($cfg['from_email'] ?? '');
        $domain = '';
        if (str_contains($fromEmail, '@')) {
            $domain = strtolower(substr(strrchr($fromEmail, '@'), 1));
        }
        if ($domain === '') {
            return [
                'domain'  => null,
                'score'   => 0,
                'checks'  => [],
                'message' => 'Configure From Email first to run DNS deliverability checks.',
            ];
        }

        $selector = (string)($cfg['dkim_selector'] ?: 'default');
        $dkimDomain = (string)($cfg['dkim_domain'] ?: $domain);

        $txtRoot = @dns_get_record($domain, DNS_TXT) ?: [];
        $mxRecs  = @dns_get_record($domain, DNS_MX) ?: [];
        $dmarcRecs = @dns_get_record('_dmarc.' . $domain, DNS_TXT) ?: [];
        $dkimRecs  = @dns_get_record($selector . '._domainkey.' . $dkimDomain, DNS_TXT) ?: [];

        $spfRecord = null;
        foreach ($txtRoot as $r) {
            $txt = (string)($r['txt'] ?? '');
            if (stripos($txt, 'v=spf1') === 0) {
                $spfRecord = $txt;
                break;
            }
        }

        $dmarcRecord = null;
        foreach ($dmarcRecs as $r) {
            $txt = (string)($r['txt'] ?? '');
            if (stripos($txt, 'v=DMARC1') === 0) {
                $dmarcRecord = $txt;
                break;
            }
        }

        $dkimRecord = null;
        foreach ($dkimRecs as $r) {
            $txt = (string)($r['txt'] ?? '');
            if (stripos($txt, 'v=DKIM1') !== false || stripos($txt, 'p=') !== false) {
                $dkimRecord = $txt;
                break;
            }
        }

        $hasMx = !empty($mxRecs);
        $hasTls = in_array((string)$cfg['encryption'], ['tls', 'ssl'], true);
        $hasUnsub = !empty($cfg['unsubscribe_url']);

        $score = 0;
        if ($hasMx) $score += 15;
        if ($spfRecord) $score += 30;
        if ($dmarcRecord) $score += 25;
        if ($dkimRecord) $score += 20;
        if ($hasTls) $score += 5;
        if ($hasUnsub) $score += 5;

        return [
            'domain' => $domain,
            'score'  => $score,
            'checks' => [
                [
                    'id'          => 'spf',
                    'label'       => 'SPF Record (TXT @)',
                    'ok'          => $spfRecord !== null,
                    'value'       => $spfRecord,
                    'recommended' => 'v=spf1 include:_spf.your-smtp-provider.com ~all',
                ],
                [
                    'id'          => 'dmarc',
                    'label'       => "DMARC Record (TXT _dmarc.{$domain})",
                    'ok'          => $dmarcRecord !== null,
                    'value'       => $dmarcRecord,
                    'recommended' => "v=DMARC1; p=quarantine; rua=mailto:dmarc@{$domain}; adkim=r; aspf=r",
                ],
                [
                    'id'          => 'dkim',
                    'label'       => "DKIM Record (TXT {$selector}._domainkey.{$dkimDomain})",
                    'ok'          => $dkimRecord !== null,
                    'value'       => $dkimRecord ? mb_substr($dkimRecord, 0, 90) . '…' : null,
                    'recommended' => 'v=DKIM1; k=rsa; p=<YOUR_PUBLIC_KEY>',
                ],
                [
                    'id'          => 'mx',
                    'label'       => "MX Record ({$domain})",
                    'ok'          => $hasMx,
                    'value'       => $hasMx ? ($mxRecs[0]['target'] ?? 'Configured') : null,
                    'recommended' => 'Valid MX record so receivers can verify bounce domain',
                ],
                [
                    'id'          => 'tls',
                    'label'       => 'SMTP TLS / SSL Encryption',
                    'ok'          => $hasTls,
                    'value'       => strtoupper((string)$cfg['encryption']) . ':' . (int)$cfg['port'],
                    'recommended' => 'Use port 587 (STARTTLS) or 465 (SSL)',
                ],
            ],
        ];
    }

    private static function smtpTransmit(
        string $host,
        int $port,
        string $encryption,
        string $username,
        string $password,
        string $from,
        string $to,
        string $rawMessage,
        string $heloDomain
    ): void {
        // SSRF & DNS Rebinding protection: validate all A/AAAA records and pin resolved public IP
        $cleanHost = strtolower(trim($host, '[] '));
        $connectTarget = $host;
        if (!Config::get('allow_local_smtp', false)) {
            if (
                $cleanHost === ''
                || $cleanHost === 'localhost'
                || str_ends_with($cleanHost, '.local')
                || str_ends_with($cleanHost, '.internal')
                || str_ends_with($cleanHost, '.localhost')
            ) {
                throw new \RuntimeException('Private or loopback SMTP hosts are blocked by security policy.');
            }

            $ips = [];
            if (filter_var($cleanHost, FILTER_VALIDATE_IP)) {
                $ips[] = $cleanHost;
            } else {
                $v4 = @gethostbynamel($cleanHost);
                if (is_array($v4)) {
                    $ips = array_merge($ips, $v4);
                }
                $aaaa = @dns_get_record($cleanHost, DNS_AAAA);
                if (is_array($aaaa)) {
                    foreach ($aaaa as $rec) {
                        if (!empty($rec['ipv6'])) {
                            $ips[] = (string)$rec['ipv6'];
                        }
                    }
                }
            }

            if (empty($ips)) {
                throw new \RuntimeException('Could not resolve SMTP hostname.');
            }

            $pinnedIp = null;
            foreach ($ips as $ip) {
                if (!WebhookService::isPublicIp((string)$ip)) {
                    throw new \RuntimeException('SMTP host resolves to a restricted/private IP address.');
                }
                if ($pinnedIp === null || (!str_contains((string)$ip, ':') && str_contains($pinnedIp, ':'))) {
                    $pinnedIp = (string)$ip;
                }
            }

            $connectTarget = str_contains((string)$pinnedIp, ':') ? "[{$pinnedIp}]" : (string)$pinnedIp;
        }

        $scheme = $encryption === 'ssl' ? 'ssl://' : 'tcp://';
        $ctx = stream_context_create([
            'ssl' => [
                'verify_peer'       => true,
                'verify_peer_name'  => true,
                'peer_name'         => $cleanHost !== '' ? $cleanHost : $host,
                'allow_self_signed' => false,
            ],
        ]);

        $errno = 0;
        $errstr = '';
        $sock = @stream_socket_client(
            "{$scheme}{$connectTarget}:{$port}",
            $errno,
            $errstr,
            self::SOCKET_TIMEOUT,
            STREAM_CLIENT_CONNECT,
            $ctx
        );

        if (!$sock) {
            throw new \RuntimeException("SMTP connect failed ({$errno}): {$errstr}");
        }

        stream_set_timeout($sock, self::SOCKET_TIMEOUT);

        try {
            self::expectCode($sock, [220]);
            $ehlo = preg_replace('/[^a-zA-Z0-9\.\-]/', '', $heloDomain) ?: 'localhost';
            self::sendCmd($sock, "EHLO {$ehlo}", [250]);

            if ($encryption === 'tls') {
                self::sendCmd($sock, 'STARTTLS', [220]);
                $crypto = @stream_socket_enable_crypto(
                    $sock,
                    true,
                    STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT
                );
                if (!$crypto) {
                    throw new \RuntimeException('STARTTLS handshake failed (check host/certificate/port).');
                }
                self::sendCmd($sock, "EHLO {$ehlo}", [250]);
            }

            if ($username !== '') {
                self::sendCmd($sock, 'AUTH LOGIN', [334]);
                self::sendCmd($sock, base64_encode($username), [334]);
                self::sendCmd($sock, base64_encode($password), [235]);
            }

            self::sendCmd($sock, "MAIL FROM:<{$from}>", [250]);
            self::sendCmd($sock, "RCPT TO:<{$to}>", [250, 251]);
            self::sendCmd($sock, 'DATA', [354]);

            // RFC-5321 dot-stuffing
            $stuffed = preg_replace('/^\./m', '..', str_replace(["\r\n", "\r"], "\n", $rawMessage));
            $stuffed = str_replace("\n", "\r\n", (string)$stuffed);
            fwrite($sock, $stuffed . "\r\n.\r\n");
            self::expectCode($sock, [250]);

            @fwrite($sock, "QUIT\r\n");
        } finally {
            @fclose($sock);
        }
    }

    private static function sendCmd($sock, string $cmd, array $expected): string
    {
        fwrite($sock, $cmd . "\r\n");
        return self::expectCode($sock, $expected);
    }

    private static function expectCode($sock, array $expected): string
    {
        $response = '';
        $lines = 0;
        while ($lines < 64 && strlen($response) < 32768 && ($line = fgets($sock, 515)) !== false) {
            $response .= $line;
            $lines++;
            if (strlen($line) >= 4 && $line[3] === ' ') {
                break;
            }
        }
        $code = (int)substr($response, 0, 3);
        if (!in_array($code, $expected, true)) {
            $clean = trim(preg_replace('/\s+/', ' ', $response) ?? '');
            throw new \RuntimeException("SMTP error (HTTP-like code {$code}): " . mb_substr($clean, 0, 220));
        }
        return $response;
    }

    private static function encodeHeader(string $str): string
    {
        $str = str_replace(["\r", "\n"], '', $str);
        if (preg_match('/[^\x20-\x7E]/', $str)) {
            return '=?UTF-8?B?' . base64_encode($str) . '?=';
        }
        return $str;
    }

    private static function buildDkimHeader(array $headers, string $body, string $domain, string $selector, string $privatePem): string
    {
        $pkey = @openssl_pkey_get_private($privatePem);
        if ($pkey === false) return '';

        // Relaxed body canonicalization
        $canonBody = str_replace(["\r\n", "\r"], "\n", $body);
        $lines = explode("\n", $canonBody);
        foreach ($lines as &$line) {
            $line = rtrim(preg_replace('/[ \t]+/', ' ', $line) ?? '', " \t");
        }
        unset($line);
        $canonBody = rtrim(implode("\r\n", $lines), "\r\n") . "\r\n";
        $bh = base64_encode(hash('sha256', $canonBody, true));

        $signNames = ['from', 'to', 'subject', 'date', 'message-id', 'mime-version', 'content-type'];
        $headerMap = [];
        foreach ($headers as $k => $v) {
            $headerMap[strtolower($k)] = $v;
        }

        $present = [];
        $canonHeaders = '';
        foreach ($signNames as $hn) {
            if (!isset($headerMap[$hn])) continue;
            $present[] = $hn;
            $val = trim(preg_replace('/[ \t]+/', ' ', str_replace(["\r", "\n"], ' ', (string)$headerMap[$hn])) ?? '');
            $canonHeaders .= $hn . ':' . $val . "\r\n";
        }

        $dkimVal = "v=1; a=rsa-sha256; c=relaxed/relaxed; d={$domain}; s={$selector}; "
            . 'h=' . implode(':', $present) . "; bh={$bh}; b=";

        $toSign = $canonHeaders . 'dkim-signature:' . trim(preg_replace('/[ \t]+/', ' ', $dkimVal) ?? '');
        $sig = '';
        if (!@openssl_sign($toSign, $sig, $pkey, OPENSSL_ALGO_SHA256)) {
            return '';
        }

        return 'DKIM-Signature: ' . $dkimVal . base64_encode($sig);
    }

    public static function htmlToPlainText(string $html): string
    {
        $text = preg_replace('/<style\b[^>]*>.*?<\/style>/is', '', $html);
        $text = preg_replace('/<br\s*\/?>/i', "\n", (string)$text);
        $text = preg_replace('/<\/(p|div|h1|h2|h3|li|tr)>/i', "\n", (string)$text);
        $text = strip_tags((string)$text);
        $text = html_entity_decode($text, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        $text = preg_replace("/\n{3,}/", "\n\n", $text);
        return trim((string)$text);
    }

    private static function logAndReturn(
        string $to,
        string $subject,
        string $template,
        bool $success,
        ?string $error,
        float $t0,
        ?string $messageId
    ): array {
        $ms = (int)round((microtime(true) - $t0) * 1000);
        try {
            Database::mailLogs()->insertOne([
                'to'          => $to,
                'subject'     => mb_substr($subject, 0, 180),
                'template'    => $template,
                'success'     => $success,
                'error'       => $error ? mb_substr($error, 0, 240) : null,
                'duration_ms' => $ms,
                'message_id'  => $messageId,
                'created_at'  => new UTCDateTime(),
            ]);
        } catch (\Throwable $e) {
            // ignore logging errors
        }
        return [
            'success'     => $success,
            'error'       => $error,
            'duration_ms' => $ms,
            'message_id'  => $messageId,
        ];
    }
}
