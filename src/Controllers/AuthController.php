<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Config;
use App\Database;
use App\Response;
use App\Auth\JwtService;
use App\Security\ClientIp;
use App\Security\RateLimiter;
use App\Security\SecurityLogger;
use App\Security\SettingsStore;
use App\Security\SpamGuard;
use App\Security\TokenRevocation;
use App\Services\EmailTemplateService;
use App\Services\MailerService;
use App\Services\QuotaService;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

class AuthController
{
    // Pre-computed dummy bcrypt hash for constant-time failed login mitigation
    private const DUMMY_HASH = '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi';

    /**
     * GET /auth/challenge
     * Issue a single-use SVG CAPTCHA + SHA-256 Proof-of-Work challenge for registration.
     */
    public static function challenge(): void
    {
        $ip = ClientIp::get();
        RateLimiter::enforce('auth_challenge', $ip, 25, 300, $ip);
        Response::json(SpamGuard::issueChallenge($ip));
    }

    /**
     * POST /register
     * Protected by multi-layer Anti-Spam: Rate limit, Honeypot, SVG CAPTCHA,
     * SHA-256 Proof-of-Work, Min fill time, Disposable email blocklist, Strong password policy.
     */
    public static function register(array $body): void
    {
        $ip = ClientIp::get();

        // Strict IP rate limits on registration (3/hour & 5/day)
        RateLimiter::enforce('auth_register_hr', $ip, 3, 3600, $ip);
        RateLimiter::enforce('auth_register_day', $ip, 5, 86400, $ip);

        // Multi-layer bot & spam verification
        SpamGuard::verifyRegistration($body, $ip);

        $username = trim((string)($body['username'] ?? ''));
        $password = (string)($body['password'] ?? '');
        $emailRaw = isset($body['email']) ? (string)$body['email'] : null;

        if (strlen($username) < 3 || strlen($username) > 32) {
            Response::error('Username must be between 3 and 32 characters.', 400);
        }

        if (!preg_match('/^[a-zA-Z0-9][a-zA-Z0-9_\-\.]*$/', $username)) {
            Response::error('Username must start with a letter or number and contain only letters, numbers, _, -, .', 400);
        }

        $requireEmail = (bool)SettingsStore::get('require_email_on_register', false);
        $email = SpamGuard::validateEmail($emailRaw, $requireEmail);
        SpamGuard::validatePassword($password);

        $users = Database::users();

        // Case-insensitive username check
        if ($users->findOne(['username_lower' => strtolower($username)]) || $users->findOne(['username' => $username])) {
            Response::error('Username already exists.', 409);
        }
        if ($email !== null && $users->findOne(['email' => $email])) {
            Response::error('Email already exists.', 409);
        }

        // First user becomes admin, others are normal users
        $isFirst = $users->countDocuments([]) === 0;
        $role = $isFirst ? 'admin' : 'user';

        // Handle Invite-Only mode & optional invite code plan grant
        $regMode = (string)SettingsStore::get('registration_mode', 'open');
        $inviteCode = trim((string)($body['invite_code'] ?? ''));
        $plan = $isFirst ? 'business' : 'free';
        if (!$isFirst) {
            if ($regMode === 'invite_only') {
                $plan = InviteController::consumeForRegistration($inviteCode);
            } elseif ($inviteCode !== '') {
                $plan = InviteController::consumeForRegistration($inviteCode);
            }
        }

        $doc = [
            'username'       => $username,
            'username_lower' => strtolower($username),
            'password_hash'  => password_hash($password, PASSWORD_DEFAULT),
            'email'          => $email,
            'role'           => $role,
            'plan'           => $plan,
            'status'         => 'active',
            'registered_ip'  => $ip,
            'last_login_at'  => new UTCDateTime(),
            'last_login_ip'  => $ip,
            'created_at'     => new UTCDateTime(),
            'updated_at'     => new UTCDateTime(),
        ];

        $result = $users->insertOne($doc);
        $id = (string)$result->getInsertedId();

        // Optional welcome email via SMTP when enabled by admin
        if ($email !== null) {
            try {
                $mailCfg = MailerService::getAdminConfig();
                if (!empty($mailCfg['enabled']) && !empty($mailCfg['send_welcome'])) {
                    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
                    $host = $_SERVER['HTTP_HOST'] ?? 'localhost';
                    $base = Config::get('base_path', '');
                    $planDef = QuotaService::getPlanDefinition($plan);
                    $lang = ($body['lang'] ?? 'vi') === 'en' ? 'en' : 'vi';
                    EmailTemplateService::sendTemplate('welcome', $email, [
                        'username'      => $username,
                        'plan_name'     => (string)$planDef['label'],
                        'dashboard_url' => "{$scheme}://{$host}{$base}/dashboard/",
                    ], $lang);
                }
            } catch (\Throwable $e) {
                // never block registration on email failure
            }
        }

        $token = JwtService::encode([
            'sub'      => $id,
            'username' => $username,
            'role'     => $role,
        ]);

        Response::json([
            'message'    => 'Registered successfully',
            'token'      => $token,
            'expires_in' => (int)Config::get('jwt_exp'),
            'user'       => [
                'id'       => $id,
                'username' => $username,
                'email'    => $email,
                'role'     => $role,
                'plan'     => $plan,
            ],
        ], 201);
    }

    /**
     * POST /login
     * Protected against credential stuffing and brute-force attacks.
     */
    public static function login(array $body): void
    {
        $ip = ClientIp::get();
        RateLimiter::enforce('auth_login_ip', $ip, 15, 300, $ip);

        $username = trim((string)($body['username'] ?? ''));
        $password = (string)($body['password'] ?? '');

        if ($username === '' || $password === '') {
            Response::error('Username and password are required.', 400);
        }
        if (strlen($password) > 128) {
            Response::error('Invalid credentials', 401);
        }

        // Per-account + IP lockout check BEFORE running bcrypt (prevents CPU exhaustion)
        $accountKey = strtolower($username) . '|' . $ip;
        $locked = RateLimiter::peek('auth_login_fail', $accountKey, 6, 900);
        if (!$locked['allowed']) {
            header('Retry-After: ' . $locked['retry_after']);
            Response::error(
                'Too many failed login attempts. Account login temporarily locked.',
                429,
                ['retry_after' => $locked['retry_after']]
            );
        }

        $user = Database::users()->findOne(['username' => $username]);
        if (!$user) {
            // Try case-insensitive fallback
            $user = Database::users()->findOne(['username_lower' => strtolower($username)]);
        }

        $hash = $user['password_hash'] ?? self::DUMMY_HASH;
        $verified = password_verify($password, $hash);

        if (!$user || !$verified) {
            $res = RateLimiter::hit('auth_login_fail', $accountKey, 6, 900);
            SecurityLogger::log('brute_force', $ip, [
                'username'  => mb_substr($username, 0, 32),
                'remaining' => $res['remaining'],
            ]);
            if (!$res['allowed']) {
                RateLimiter::recordStrike($ip, 'login_brute_force', 2);
                header('Retry-After: ' . $res['retry_after']);
                Response::error(
                    'Too many failed login attempts. Account login temporarily locked.',
                    429,
                    ['retry_after' => $res['retry_after']]
                );
            }
            Response::error('Invalid credentials', 401);
        }

        if (($user['status'] ?? 'active') === 'disabled') {
            Response::error('Account is disabled. Please contact administrator.', 403);
        }

        // Clear failed counter on success
        RateLimiter::reset('auth_login_fail', $accountKey);

        // Update login metadata (best-effort)
        try {
            Database::users()->updateOne(
                ['_id' => $user['_id']],
                ['$set' => [
                    'last_login_at' => new UTCDateTime(),
                    'last_login_ip' => $ip,
                ]]
            );
        } catch (\Throwable $e) {
            // ignore
        }

        $id = (string)$user['_id'];
        $role = $user['role'] ?? 'user';

        $token = JwtService::encode([
            'sub'      => $id,
            'username' => $user['username'],
            'role'     => $role,
        ]);

        Response::json([
            'token'      => $token,
            'expires_in' => (int)Config::get('jwt_exp'),
            'user'       => [
                'id'       => $id,
                'username' => $user['username'],
                'email'    => $user['email'] ?? null,
                'role'     => $role,
                'plan'     => $role === 'admin' ? 'business' : (string)($user['plan'] ?? 'free'),
            ],
        ]);
    }

    /**
     * POST /logout
     * Immediately revokes the current JWT until its natural expiration.
     */
    public static function logout(array $user): void
    {
        if (!empty($user['jti'])) {
            TokenRevocation::revokeToken((string)$user['jti'], (int)($user['exp'] ?? (time() + 86400)));
        }
        Response::json(['message' => 'Logged out successfully']);
    }

    /**
     * POST /me/password
     * Change password and invalidate all older tokens.
     */
    public static function changePassword(array $user, array $body): void
    {
        $current = (string)($body['current_password'] ?? '');
        $next    = (string)($body['new_password'] ?? '');

        if ($current === '' || $next === '') {
            Response::error('current_password and new_password are required.', 400);
        }
        if (strlen($current) > 128) {
            Response::error('Current password is incorrect.', 401);
        }

        SpamGuard::validatePassword($next);

        $oid = new ObjectId($user['sub']);
        $doc = Database::users()->findOne(['_id' => $oid]);
        if (!$doc || !password_verify($current, (string)($doc['password_hash'] ?? ''))) {
            Response::error('Current password is incorrect.', 401);
        }

        Database::users()->updateOne(
            ['_id' => $oid],
            ['$set' => [
                'password_hash' => password_hash($next, PASSWORD_DEFAULT),
                'updated_at'    => new UTCDateTime(),
            ]]
        );

        // Invalidate all previously issued tokens for this user
        TokenRevocation::invalidateUserTokens($user['sub'], time());

        // Issue a fresh token valid from now + 1s (actually iat = time() is >= invalidBefore since we check strictly <)
        $freshToken = JwtService::encode([
            'sub'      => $user['sub'],
            'username' => $doc['username'],
            'role'     => $doc['role'] ?? 'user',
        ]);

        Response::json([
            'message'    => 'Password updated successfully. All other sessions have been signed out.',
            'token'      => $freshToken,
            'expires_in' => (int)Config::get('jwt_exp'),
        ]);
    }

    public static function me(array $user): void
    {
        $doc = Database::users()->findOne(['_id' => new ObjectId($user['sub'])]);
        if (!$doc) {
            Response::error('User not found', 404);
        }

        $role = (string)($doc['role'] ?? 'user');
        $plan = $role === 'admin' ? 'business' : (string)($doc['plan'] ?? 'free');

        Response::json([
            'id'            => (string)$doc['_id'],
            'username'      => $doc['username'],
            'email'         => $doc['email'] ?? null,
            'role'          => $role,
            'plan'          => $plan,
            'status'        => $doc['status'] ?? 'active',
            'quota'         => QuotaService::getUsageSummary((string)$doc['_id'], $role),
            'created_at'    => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
            'last_login_at' => isset($doc['last_login_at']) ? $doc['last_login_at']->toDateTime()->format(DATE_ATOM) : null,
        ]);
    }
}
