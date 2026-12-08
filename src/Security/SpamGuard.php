<?php
declare(strict_types=1);

namespace App\Security;

use App\Config;
use App\Response;

/**
 * Multi-Layer Anti-Spam Registration & Bot Shield:
 * 1. Server-side single-use Visual SVG CAPTCHA (distorted glyphs + noise paths)
 * 2. Client-side SHA-256 Proof-of-Work challenge (Web Crypto API)
 * 3. Honeypot hidden field trap (auto-strikes/bans bots)
 * 4. Minimum human form fill time check (>= 2 seconds)
 * 5. Disposable/temporary email domain blocklist
 * 6. Password strength & CPU-DoS max-length enforcement
 */
class SpamGuard
{
    private const CHALLENGE_TTL = 600; // 10 minutes
    private const MIN_FILL_SECONDS = 2;

    // Exclude ambiguous characters (0, O, 1, I, l)
    private const CAPTCHA_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ';

    private const DISPOSABLE_DOMAINS = [
        '10minutemail.com', '10minutemail.net', 'tempmail.com', 'temp-mail.org', 'temp-mail.io',
        'guerrillamail.com', 'guerrillamail.org', 'guerrillamail.net', 'guerrillamail.biz',
        'sharklasers.com', 'grr.la', 'pokemail.net', 'spam4.me', 'mailinator.com', 'mailinator.net',
        'yopmail.com', 'yopmail.fr', 'yopmail.net', 'trashmail.com', 'trashmail.net', 'trashmail.me',
        'dispostable.com', 'maildrop.cc', 'getnada.com', 'nada.email', 'mohmal.com', 'fakeinbox.com',
        'throwawaymail.com', 'getairmail.com', 'mintemail.com', 'mytemp.email', 'emailondeck.com',
        'tempail.com', 'tempr.email', 'discard.email', 'burnermail.io', 'mailnesia.com',
        'tmpmail.org', 'tmpmail.net', 'inboxbear.com', 'moakt.com', 'harakirimail.com',
        'mailcatch.com', 'spamgourmet.com', 'jetable.org', 'crazymailing.com', 'tempmailo.com',
        'minuteinbox.com', 'internxt.com', 'emailfake.com', 'generator.email', 'luxusmail.org',
        'dropmail.me', 'mailpoof.com', 'mailsac.com', 'anonbox.net', 'tmail.ws', 'linshiyouxiang.net',
        'guerrillamailblock.com', 'spambox.us', 'tempinbox.com', 'meltmail.com', 'deadaddress.com',
        'e4ward.com', 'gishpuppy.com', 'kasmail.com', 'mailexpire.com', 'mailmetrash.com',
        'mt2015.com', 'nowmymail.com', 'pookmail.com', 'shortmail.net', 'sneakemail.com',
        'sogetthis.com', 'spamavert.com', 'spamfree24.org', 'spamhole.com', 'tempomail.fr',
        'wegwerfmail.de', 'wegwerfmail.net', 'zoemail.org',
    ];

    private static function challengeDir(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/challenges';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir;
    }

    /**
     * Issue a new single-use, purpose-bound challenge (GD PNG CAPTCHA + SHA-256 PoW).
     */
    public static function issueChallenge(string $ip, string $purpose = 'register'): array
    {
        self::gc();

        $settings = SettingsStore::getAll();
        $id = bin2hex(random_bytes(16));
        $powSalt = bin2hex(random_bytes(12));
        $difficulty = (int)($settings['pow_difficulty'] ?? 14);
        if (!empty($settings['under_attack_mode'])) {
            $difficulty = min(18, max($difficulty, 16));
        }

        $code = self::randomCode(5);
        $now = time();

        $record = [
            'id'         => $id,
            'purpose'    => $purpose,
            'ip_hash'    => hash('sha256', $ip),
            'code_hash'  => hash('sha256', strtoupper($code)),
            'pow_salt'   => $powSalt,
            'difficulty' => $difficulty,
            'issued_at'  => $now,
            'expires_at' => $now + self::CHALLENGE_TTL,
        ];

        $file = self::challengeDir() . '/' . $id . '.json';
        @file_put_contents($file, json_encode($record), LOCK_EX);

        $sig = hash_hmac('sha256', $id . '|' . $powSalt . '|' . $now . '|' . $purpose, (string)Config::get('jwt_secret'));
        $captchaDataUri = self::renderCaptchaDataUri($code);

        $regMode = (string)($settings['registration_mode'] ?? (!empty($settings['registration_enabled']) ? 'open' : 'closed'));

        return [
            'challenge_id'         => $id,
            'challenge_token'      => $sig,
            'pow_salt'             => $powSalt,
            'pow_difficulty'       => $difficulty,
            'captcha_enabled'      => (bool)($settings['captcha_enabled'] ?? true),
            'captcha_svg'          => $captchaDataUri,
            'registration_enabled' => $regMode !== 'closed',
            'registration_mode'    => $regMode,
            'require_email'        => (bool)($settings['require_email_on_register'] ?? false),
            'expires_in'           => self::CHALLENGE_TTL,
        ];
    }

    /**
     * Validate anti-spam submission fields for registration.
     */
    public static function verifyRegistration(array $body, string $ip): void
    {
        $settings = SettingsStore::getAll();
        $regMode = (string)($settings['registration_mode'] ?? (!empty($settings['registration_enabled']) ? 'open' : 'closed'));

        // 0. Check if public registration is closed
        if ($regMode === 'closed') {
            SecurityLogger::log('spam_register', $ip, ['reason' => 'registration_disabled']);
            Response::error('Public registration is currently disabled by administrator.', 403);
        }

        self::verifyBotChallenge($body, $ip, 'spam_register', 'register');
    }

    /**
     * Reusable anti-bot verification (Honeypot + Single-Use Scope-Bound Challenge + GD PNG CAPTCHA + SHA-256 PoW).
     * Used by both /register and Hosted Forms (/public/forms/{slug}).
     */
    public static function verifyBotChallenge(
        array $body,
        string $ip,
        string $logEvent = 'spam_register',
        string $expectedPurpose = 'register'
    ): void {
        $settings = SettingsStore::getAll();

        // 1. Honeypot trap (hidden field that real humans leave empty)
        $honeypot = trim((string)($body['website_url'] ?? $body['hp_field'] ?? ''));
        if ($honeypot !== '') {
            SecurityLogger::log('honeypot', $ip, ['value' => mb_substr($honeypot, 0, 50)]);
            RateLimiter::recordStrike($ip, 'honeypot_triggered', 3);
            Response::error('Submission rejected by anti-spam protection.', 400);
        }

        $challengeId    = trim((string)($body['challenge_id'] ?? ''));
        $challengeToken = trim((string)($body['challenge_token'] ?? ''));
        $captchaAnswer  = strtoupper(trim((string)($body['captcha_answer'] ?? '')));
        $powNonce       = (string)($body['pow_nonce'] ?? '');

        if ($challengeId === '' || !preg_match('/^[a-f0-9]{32}$/', $challengeId)) {
            SecurityLogger::log($logEvent, $ip, ['reason' => 'missing_challenge']);
            Response::error('Security verification required. Please refresh the verification challenge.', 400, ['code' => 'CHALLENGE_REQUIRED']);
        }

        $file = self::challengeDir() . '/' . $challengeId . '.json';
        $claimed = $file . '.used.' . bin2hex(random_bytes(4));
        // Atomic rename guarantees strictly single-use consumption even under concurrent requests
        if (!@rename($file, $claimed)) {
            SecurityLogger::log($logEvent, $ip, ['reason' => 'expired_or_reused_challenge']);
            Response::error('Verification challenge expired or already used. Please refresh and try again.', 400, ['code' => 'CHALLENGE_EXPIRED']);
        }

        $record = json_decode((string)@file_get_contents($claimed), true);
        @unlink($claimed);

        if (!is_array($record) || time() > (int)($record['expires_at'] ?? 0)) {
            SecurityLogger::log($logEvent, $ip, ['reason' => 'challenge_expired']);
            Response::error('Verification challenge expired. Please refresh and try again.', 400, ['code' => 'CHALLENGE_EXPIRED']);
        }

        $recordPurpose = (string)($record['purpose'] ?? 'register');
        if ($recordPurpose !== $expectedPurpose) {
            SecurityLogger::log($logEvent, $ip, ['reason' => 'challenge_purpose_mismatch']);
            RateLimiter::recordStrike($ip, 'invalid_challenge_sig', 2);
            Response::error('Verification challenge is not valid for this endpoint. Please refresh.', 400, ['code' => 'CHALLENGE_INVALID']);
        }

        $expectedSig = hash_hmac(
            'sha256',
            $record['id'] . '|' . $record['pow_salt'] . '|' . $record['issued_at'] . '|' . $expectedPurpose,
            (string)Config::get('jwt_secret')
        );
        if (!hash_equals($expectedSig, $challengeToken)) {
            SecurityLogger::log($logEvent, $ip, ['reason' => 'invalid_challenge_sig']);
            RateLimiter::recordStrike($ip, 'invalid_challenge_sig', 2);
            Response::error('Invalid security challenge signature.', 400, ['code' => 'CHALLENGE_INVALID']);
        }

        if (!hash_equals((string)$record['ip_hash'], hash('sha256', $ip))) {
            SecurityLogger::log($logEvent, $ip, ['reason' => 'challenge_ip_mismatch']);
            Response::error('Verification challenge does not match your session. Please refresh.', 400, ['code' => 'CHALLENGE_EXPIRED']);
        }

        $elapsed = time() - (int)($record['issued_at'] ?? 0);
        if ($elapsed < self::MIN_FILL_SECONDS) {
            SecurityLogger::log($logEvent, $ip, ['reason' => 'too_fast', 'elapsed' => $elapsed]);
            RateLimiter::recordStrike($ip, 'submit_too_fast', 2);
            Response::error('Submission too fast. Please wait a moment and try again.', 400, ['code' => 'TOO_FAST']);
        }

        if (!empty($settings['captcha_enabled'])) {
            if ($captchaAnswer === '' || !hash_equals((string)$record['code_hash'], hash('sha256', $captchaAnswer))) {
                SecurityLogger::log($logEvent, $ip, ['reason' => 'wrong_captcha']);
                RateLimiter::recordStrike($ip, 'wrong_captcha', 1);
                Response::error('Incorrect CAPTCHA code. Please try again.', 400, ['code' => 'CAPTCHA_INVALID']);
            }
        }

        $difficulty = (int)($record['difficulty'] ?? 0);
        if ($difficulty > 0) {
            if ($powNonce === '' || strlen($powNonce) > 64 || !self::verifyPow((string)$record['pow_salt'], $powNonce, $difficulty)) {
                SecurityLogger::log($logEvent, $ip, ['reason' => 'invalid_pow']);
                RateLimiter::recordStrike($ip, 'invalid_pow', 2);
                Response::error('Browser security proof verification failed. Please refresh and try again.', 400, ['code' => 'POW_INVALID']);
            }
        }
    }

    /**
     * Validate email format and reject known disposable/temporary email providers.
     */
    public static function validateEmail(?string $email, bool $required = false): ?string
    {
        $email = $email !== null ? strtolower(trim($email)) : null;
        if ($email === '') {
            $email = null;
        }

        if ($email === null) {
            if ($required) {
                Response::error('Email address is required.', 400);
            }
            return null;
        }

        if (strlen($email) > 190 || !filter_var($email, FILTER_VALIDATE_EMAIL)) {
            Response::error('Invalid email address format.', 400);
        }

        $parts = explode('@', $email);
        $domain = strtolower($parts[1] ?? '');
        if ($domain === '' || in_array($domain, self::DISPOSABLE_DOMAINS, true)) {
            SecurityLogger::log('spam_register', ClientIp::get(), ['reason' => 'disposable_email', 'domain' => $domain]);
            Response::error('Disposable or temporary email addresses are not allowed.', 400);
        }

        return $email;
    }

    /**
     * Enforce strong password policy and prevent huge-password bcrypt CPU DoS.
     */
    public static function validatePassword(string $password): void
    {
        $len = strlen($password);
        if ($len < 8) {
            Response::error('Password must be at least 8 characters long.', 400);
        }
        if ($len > 128) {
            Response::error('Password must not exceed 128 characters.', 400);
        }
        if (!preg_match('/[A-Za-z]/', $password) || !preg_match('/[0-9]/', $password)) {
            Response::error('Password must include both letters and numbers.', 400);
        }
    }

    /**
     * Check that SHA-256("$salt:$nonce") has at least $difficulty leading zero bits.
     */
    public static function verifyPow(string $salt, string $nonce, int $difficulty): bool
    {
        $hashBin = hash('sha256', $salt . ':' . $nonce, true);
        $fullBytes = intdiv($difficulty, 8);
        $remBits = $difficulty % 8;

        for ($i = 0; $i < $fullBytes; $i++) {
            if (ord($hashBin[$i]) !== 0) {
                return false;
            }
        }
        if ($remBits > 0) {
            $mask = (~((1 << (8 - $remBits)) - 1)) & 0xFF;
            if ((ord($hashBin[$fullBytes]) & $mask) !== 0) {
                return false;
            }
        }
        return true;
    }

    private static function randomCode(int $length): string
    {
        $chars = self::CAPTCHA_ALPHABET;
        $max = strlen($chars) - 1;
        $out = '';
        for ($i = 0; $i < $length; $i++) {
            $out .= $chars[random_int(0, $max)];
        }
        return $out;
    }

    /**
     * Generate a rasterized, wave-warped PNG CAPTCHA using PHP GD (cannot be parsed via SVG <text> regex).
     */
    private static function renderCaptchaDataUri(string $code): string
    {
        if (function_exists('imagecreatetruecolor') && function_exists('imagepng')) {
            $png = self::renderGdPngCaptcha($code);
            if ($png !== null) {
                return 'data:image/png;base64,' . base64_encode($png);
            }
        }
        return 'data:image/svg+xml;base64,' . base64_encode(self::renderSvgCaptcha($code));
    }

    private static function renderGdPngCaptcha(string $code): ?string
    {
        $w = 210;
        $h = 64;
        $src = @imagecreatetruecolor($w, $h);
        if (!$src) {
            return null;
        }

        // Soft light-indigo vertical gradient background
        for ($y = 0; $y < $h; $y++) {
            $t = $y / $h;
            $r = (int)(248 - 10 * $t);
            $g = (int)(250 - 8 * $t);
            $b = (int)(252 + 3 * $t);
            $col = imagecolorallocate($src, $r, $g, $b);
            imageline($src, 0, $y, $w, $y, $col);
        }

        $palette = [
            imagecolorallocate($src, 30, 41, 59),
            imagecolorallocate($src, 29, 78, 216),
            imagecolorallocate($src, 15, 118, 110),
            imagecolorallocate($src, 67, 56, 202),
            imagecolorallocate($src, 51, 65, 85),
        ];
        $noiseCols = [
            imagecolorallocate($src, 148, 163, 184),
            imagecolorallocate($src, 129, 140, 248),
            imagecolorallocate($src, 94, 234, 212),
        ];

        // Background noise speckles & arcs
        for ($i = 0; $i < 90; $i++) {
            imagesetpixel($src, random_int(2, $w - 3), random_int(2, $h - 3), $noiseCols[random_int(0, count($noiseCols) - 1)]);
        }
        for ($i = 0; $i < 5; $i++) {
            $nc = $noiseCols[random_int(0, count($noiseCols) - 1)];
            imagearc(
                $src,
                random_int(20, $w - 20),
                random_int(10, $h - 10),
                random_int(60, 180),
                random_int(20, 60),
                random_int(0, 180),
                random_int(180, 360),
                $nc
            );
        }

        $fontCandidates = [
            '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf',
            '/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf',
            '/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf',
        ];
        $fontPath = null;
        foreach ($fontCandidates as $cand) {
            if (is_readable($cand)) {
                $fontPath = $cand;
                break;
            }
        }

        $len = strlen($code);
        $step = (int)(($w - 34) / $len);
        for ($i = 0; $i < $len; $i++) {
            $col = $palette[random_int(0, count($palette) - 1)];
            $x = 20 + $i * $step + random_int(-3, 4);
            $y = 43 + random_int(-5, 6);
            if ($fontPath !== null && function_exists('imagettftext')) {
                $size = random_int(20, 24);
                $angle = random_int(-20, 20);
                @imagettftext($src, $size, $angle, $x, $y, $col, $fontPath, $code[$i]);
            } else {
                imagestring($src, 5, $x, $y - 18, $code[$i], $col);
            }
        }

        // Foreground interference lines
        for ($i = 0; $i < 3; $i++) {
            $nc = $palette[random_int(0, count($palette) - 1)];
            imageline($src, random_int(0, 35), random_int(8, $h - 8), random_int($w - 35, $w), random_int(8, $h - 8), $nc);
        }

        // Sinusoidal horizontal/vertical wave warp (makes automated OCR significantly harder while staying readable)
        $dst = imagecreatetruecolor($w, $h);
        $bgFallback = imagecolorallocate($dst, 243, 246, 253);
        imagefill($dst, 0, 0, $bgFallback);
        $ampX = random_int(15, 26) / 10.0;
        $ampY = random_int(14, 24) / 10.0;
        $freqX = random_int(9, 14) / 100.0;
        $freqY = random_int(8, 13) / 100.0;
        $phase = random_int(0, 628) / 100.0;

        for ($y = 0; $y < $h; $y++) {
            for ($x = 0; $x < $w; $x++) {
                $sx = (int)round($x + sin($y * $freqX + $phase) * $ampX);
                $sy = (int)round($y + cos($x * $freqY + $phase) * $ampY);
                if ($sx >= 0 && $sx < $w && $sy >= 0 && $sy < $h) {
                    imagesetpixel($dst, $x, $y, imagecolorat($src, $sx, $sy));
                }
            }
        }

        ob_start();
        imagepng($dst, null, 6);
        $raw = ob_get_clean();
        imagedestroy($src);
        imagedestroy($dst);

        return is_string($raw) && $raw !== '' ? $raw : null;
    }

    /**
     * Fallback distorted SVG CAPTCHA (used only when PHP GD is unavailable).
     */
    private static function renderSvgCaptcha(string $code): string
    {
        $w = 210;
        $h = 64;
        $bg1 = '#f8fafc';
        $bg2 = '#eef2ff';
        $palette = ['#1e293b', '#1d4ed8', '#0f766e', '#4338ca', '#334155'];

        $noiseLines = '';
        for ($i = 0; $i < 6; $i++) {
            $x1 = random_int(0, 30);
            $y1 = random_int(5, $h - 5);
            $cx = random_int(50, $w - 50);
            $cy = random_int(0, $h);
            $x2 = random_int($w - 30, $w);
            $y2 = random_int(5, $h - 5);
            $col = $palette[random_int(0, count($palette) - 1)];
            $op = number_format(random_int(18, 35) / 100, 2);
            $noiseLines .= "<path d=\"M{$x1} {$y1} Q{$cx} {$cy} {$x2} {$y2}\" stroke=\"{$col}\" stroke-width=\"1.4\" fill=\"none\" opacity=\"{$op}\"/>";
        }

        $dots = '';
        for ($i = 0; $i < 38; $i++) {
            $dx = random_int(6, $w - 6);
            $dy = random_int(6, $h - 6);
            $r = number_format(random_int(8, 18) / 10, 1);
            $col = $palette[random_int(0, count($palette) - 1)];
            $op = number_format(random_int(15, 35) / 100, 2);
            $dots .= "<circle cx=\"{$dx}\" cy=\"{$dy}\" r=\"{$r}\" fill=\"{$col}\" opacity=\"{$op}\"/>";
        }

        $glyphs = '';
        $len = strlen($code);
        $step = (int)(($w - 32) / $len);
        for ($i = 0; $i < $len; $i++) {
            $ch = htmlspecialchars($code[$i], ENT_XML1);
            $x = 22 + $i * $step + random_int(-3, 4);
            $y = 42 + random_int(-6, 6);
            $rot = random_int(-22, 22);
            $skew = random_int(-12, 12);
            $size = random_int(26, 32);
            $col = $palette[random_int(0, count($palette) - 1)];
            $glyphs .= "<text x=\"{$x}\" y=\"{$y}\" fill=\"{$col}\" font-family=\"monospace,sans-serif\" font-weight=\"800\" font-size=\"{$size}\" transform=\"rotate({$rot} {$x} {$y}) skewX({$skew})\">{$ch}</text>";
        }

        return "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{$w}\" height=\"{$h}\" viewBox=\"0 0 {$w} {$h}\">"
            . "<defs><linearGradient id=\"g\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\">"
            . "<stop offset=\"0%\" stop-color=\"{$bg1}\"/><stop offset=\"100%\" stop-color=\"{$bg2}\"/>"
            . "</linearGradient></defs>"
            . "<rect width=\"{$w}\" height=\"{$h}\" rx=\"10\" fill=\"url(#g)\"/>"
            . $dots . $noiseLines . $glyphs
            . "</svg>";
    }

    private static function gc(): void
    {
        if (mt_rand(1, 30) !== 1) {
            return;
        }
        $files = @glob(self::challengeDir() . '/*.json') ?: [];
        $cutoff = time() - self::CHALLENGE_TTL - 60;
        foreach ($files as $f) {
            $mt = @filemtime($f);
            if ($mt !== false && $mt < $cutoff) {
                @unlink($f);
            }
        }
    }
}
