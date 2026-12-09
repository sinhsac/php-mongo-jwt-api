<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Auth\JwtService;
use App\Auth\WebAuthnService;
use App\Config;
use App\Database;
use App\Response;
use App\Security\ClientIp;
use App\Security\RateLimiter;
use App\Security\SecurityLogger;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

/**
 * WebAuthn / FIDO2 Passkey Registration, Management & Passwordless Login Controller.
 */
class PasskeyController
{
    private const MAX_PASSKEYS_PER_USER = 10;

    private static function format(array $doc): array
    {
        $alg = (int)($doc['alg'] ?? -7);
        return [
            'id'            => (string)$doc['_id'],
            'name'          => (string)($doc['name'] ?? 'Passkey'),
            'credential_id' => substr((string)($doc['credential_id'] ?? ''), 0, 12) . '••••',
            'alg'           => $alg,
            'alg_label'     => $alg === -7 ? 'ES256 (P-256)' : ($alg === -257 ? 'RS256' : "COSE {$alg}"),
            'sign_count'    => (int)($doc['sign_count'] ?? 0),
            'transports'    => is_array($doc['transports'] ?? null) ? array_values($doc['transports']) : [],
            'created_at'    => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
            'last_used_at'  => isset($doc['last_used_at']) ? $doc['last_used_at']->toDateTime()->format(DATE_ATOM) : null,
        ];
    }

    private static function guessDeviceName(string $ua): string
    {
        $low = strtolower($ua);
        if (str_contains($low, 'iphone')) return 'iPhone Passkey';
        if (str_contains($low, 'ipad')) return 'iPad Passkey';
        if (str_contains($low, 'macintosh') || str_contains($low, 'mac os')) return 'Mac Touch ID';
        if (str_contains($low, 'windows')) return 'Windows Hello';
        if (str_contains($low, 'android')) return 'Android Passkey';
        if (str_contains($low, 'linux')) return 'Linux Passkey';
        return 'Security Passkey';
    }

    /**
     * GET /.well-known/assetlinks.json
     * Serves Google Digital Asset Links so native Android Credential Manager Passkeys can verify domain ownership.
     */
    public static function assetLinks(): void
    {
        header('Access-Control-Allow-Origin: *');
        header('Cache-Control: public, max-age=300');
        Response::markCorsApplied();

        $entries = [];
        foreach (WebAuthnService::resolveAndroidApps() as $app) {
            $entries[] = [
                'relation' => [
                    'delegate_permission/common.handle_all_urls',
                    'delegate_permission/common.get_login_creds',
                ],
                'target' => [
                    'namespace'                => 'android_app',
                    'package_name'             => $app['package_name'],
                    'sha256_cert_fingerprints' => $app['sha256_cert_fingerprints'],
                ],
            ];
        }
        Response::json($entries);
    }

    /**
     * GET /auth/passkeys
     */
    public static function list(array $user): void
    {
        $cursor = Database::passkeys()->find(
            ['user_id' => $user['sub']],
            ['sort' => ['created_at' => -1]]
        );
        $items = [];
        foreach ($cursor as $doc) {
            $items[] = self::format($doc);
        }
        Response::json([
            'data'  => $items,
            'count' => count($items),
            'rp_id' => WebAuthnService::resolveRpId(),
        ]);
    }

    /**
     * POST /auth/passkeys/register/options
     */
    public static function registerOptions(array $user): void
    {
        $count = Database::passkeys()->countDocuments(['user_id' => $user['sub']]);
        if ($count >= self::MAX_PASSKEYS_PER_USER) {
            Response::error('Maximum ' . self::MAX_PASSKEYS_PER_USER . ' passkeys allowed per account.', 400);
        }

        $userDoc = Database::users()->findOne(['_id' => new ObjectId($user['sub'])]);
        if (!$userDoc) {
            Response::error('User not found', 404);
        }

        $challenge = WebAuthnService::issueChallenge('register', $user['sub']);

        // Prevent re-registering an already-linked authenticator on the same account
        $exclude = [];
        $cursor = Database::passkeys()->find(
            ['user_id' => $user['sub']],
            ['projection' => ['credential_id' => 1, 'transports' => 1]]
        );
        foreach ($cursor as $doc) {
            $item = [
                'type' => 'public-key',
                'id'   => (string)$doc['credential_id'],
            ];
            if (!empty($doc['transports']) && is_array($doc['transports'])) {
                $item['transports'] = array_values($doc['transports']);
            }
            $exclude[] = $item;
        }

        $username = (string)($userDoc['username'] ?? $user['username'] ?? 'user');
        $displayName = !empty($userDoc['email']) ? "{$username} ({$userDoc['email']})" : $username;

        Response::json([
            'challenge_id' => $challenge['challenge_id'],
            'expires_in'   => $challenge['expires_in'],
            'publicKey'    => [
                'rp' => [
                    'id'   => WebAuthnService::resolveRpId(),
                    'name' => WebAuthnService::rpName(),
                ],
                'user' => [
                    'id'          => WebAuthnService::base64UrlEncode($user['sub']),
                    'name'        => $username,
                    'displayName' => $displayName,
                ],
                'challenge'        => $challenge['challenge'],
                'pubKeyCredParams' => [
                    ['type' => 'public-key', 'alg' => -7],   // ES256
                    ['type' => 'public-key', 'alg' => -257], // RS256
                ],
                'timeout'                => 60000,
                'attestation'            => 'none',
                'excludeCredentials'     => $exclude,
                'authenticatorSelection' => [
                    'residentKey'        => 'preferred',
                    'requireResidentKey' => false,
                    'userVerification'   => 'preferred',
                ],
            ],
        ]);
    }

    /**
     * POST /auth/passkeys/register/verify
     */
    public static function registerVerify(array $user, array $body): void
    {
        $challengeId = trim((string)($body['challenge_id'] ?? ''));
        $resp = is_array($body['response'] ?? null) ? $body['response'] : [];
        $clientDataJson = trim((string)($resp['clientDataJSON'] ?? ''));
        $attestationObj = trim((string)($resp['attestationObject'] ?? ''));

        if ($challengeId === '' || $clientDataJson === '' || $attestationObj === '') {
            Response::error('challenge_id and response.{clientDataJSON, attestationObject} are required.', 400);
        }

        $count = Database::passkeys()->countDocuments(['user_id' => $user['sub']]);
        if ($count >= self::MAX_PASSKEYS_PER_USER) {
            Response::error('Maximum ' . self::MAX_PASSKEYS_PER_USER . ' passkeys allowed per account.', 400);
        }

        try {
            $chRecord = WebAuthnService::consumeChallenge($challengeId, 'register', $user['sub']);
            $verified = WebAuthnService::verifyRegistration($clientDataJson, $attestationObj, (string)$chRecord['challenge']);
        } catch (\Throwable $e) {
            Response::error($e->getMessage(), 400);
        }

        // Prevent duplicate credential ID across any account
        if (Database::passkeys()->findOne(['credential_id' => $verified['credential_id']])) {
            Response::error('This passkey is already registered.', 409);
        }

        $ua = mb_substr((string)($_SERVER['HTTP_USER_AGENT'] ?? ''), 0, 200);
        $name = trim((string)($body['name'] ?? ''));
        if ($name === '') {
            $name = self::guessDeviceName($ua);
        }
        $name = mb_substr($name, 0, 64);

        $transports = [];
        $allowedTransports = ['internal', 'hybrid', 'usb', 'nfc', 'ble'];
        if (is_array($body['transports'] ?? null)) {
            foreach ($body['transports'] as $tr) {
                $tr = strtolower(trim((string)$tr));
                if (in_array($tr, $allowedTransports, true)) {
                    $transports[] = $tr;
                }
            }
        }

        $now = new UTCDateTime();
        $doc = [
            'user_id'        => $user['sub'],
            'credential_id'  => $verified['credential_id'],
            'public_key_pem' => $verified['public_key_pem'],
            'alg'            => $verified['alg'],
            'sign_count'     => $verified['sign_count'],
            'aaguid'         => $verified['aaguid'],
            'name'           => $name,
            'transports'     => array_values(array_unique($transports)),
            'user_agent'     => $ua,
            'created_at'     => $now,
            'last_used_at'   => null,
        ];

        $res = Database::passkeys()->insertOne($doc);
        $doc['_id'] = $res->getInsertedId();

        SecurityLogger::log('passkey_registered', ClientIp::get(), [
            'user_id' => $user['sub'],
            'name'    => $name,
            'alg'     => $verified['alg'],
        ]);

        Response::json([
            'message' => 'Passkey registered successfully.',
            'data'    => self::format($doc),
        ], 201);
    }

    /**
     * PATCH /auth/passkeys/{id}
     */
    public static function rename(array $user, string $id, array $body): void
    {
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $name = mb_substr(trim((string)($body['name'] ?? '')), 0, 64);
        if ($name === '') {
            Response::error('name is required (max 64 chars)', 400);
        }

        $res = Database::passkeys()->findOneAndUpdate(
            ['_id' => $oid, 'user_id' => $user['sub']],
            ['$set' => ['name' => $name]],
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );
        if (!$res) {
            Response::error('Passkey not found', 404);
        }

        Response::json(['message' => 'Passkey renamed', 'data' => self::format($res)]);
    }

    /**
     * DELETE /auth/passkeys/{id}
     */
    public static function delete(array $user, string $id): void
    {
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $res = Database::passkeys()->deleteOne(['_id' => $oid, 'user_id' => $user['sub']]);
        if ($res->getDeletedCount() === 0) {
            Response::error('Passkey not found', 404);
        }

        Response::json(['message' => 'Passkey removed']);
    }

    /**
     * POST /auth/passkeys/login/options (Public — supports Discoverable Passwordless or username-hinted login)
     */
    public static function loginOptions(array $body): void
    {
        $ip = ClientIp::get();
        RateLimiter::enforce('passkey_opts', $ip, 25, 300, $ip);

        $challenge = WebAuthnService::issueChallenge('login');
        $allowCredentials = [];

        $username = trim((string)($body['username'] ?? ''));
        if ($username !== '' && strlen($username) <= 64) {
            $userDoc = Database::users()->findOne(['username_lower' => strtolower($username)])
                ?? Database::users()->findOne(['username' => $username]);
            if ($userDoc) {
                $cursor = Database::passkeys()->find(
                    ['user_id' => (string)$userDoc['_id']],
                    ['projection' => ['credential_id' => 1, 'transports' => 1]]
                );
                foreach ($cursor as $pk) {
                    $entry = [
                        'type' => 'public-key',
                        'id'   => (string)$pk['credential_id'],
                    ];
                    if (!empty($pk['transports']) && is_array($pk['transports'])) {
                        $entry['transports'] = array_values($pk['transports']);
                    }
                    $allowCredentials[] = $entry;
                }
            }
        }

        Response::json([
            'challenge_id' => $challenge['challenge_id'],
            'expires_in'   => $challenge['expires_in'],
            'publicKey'    => [
                'challenge'        => $challenge['challenge'],
                'rpId'             => WebAuthnService::resolveRpId(),
                'timeout'          => 60000,
                'userVerification' => 'preferred',
                'allowCredentials' => $allowCredentials,
            ],
        ]);
    }

    /**
     * POST /auth/passkeys/login/verify (Public — verifies cryptographic signature and issues JWT)
     */
    public static function loginVerify(array $body): void
    {
        $ip = ClientIp::get();
        RateLimiter::enforce('passkey_login', $ip, 15, 300, $ip);

        $challengeId  = trim((string)($body['challenge_id'] ?? ''));
        $credentialId = trim((string)($body['id'] ?? $body['rawId'] ?? ''));
        $resp = is_array($body['response'] ?? null) ? $body['response'] : [];
        $clientDataJson    = trim((string)($resp['clientDataJSON'] ?? ''));
        $authenticatorData = trim((string)($resp['authenticatorData'] ?? ''));
        $signature         = trim((string)($resp['signature'] ?? ''));

        if ($challengeId === '' || $credentialId === '' || $clientDataJson === '' || $authenticatorData === '' || $signature === '') {
            Response::error('Incomplete WebAuthn assertion payload.', 400);
        }

        try {
            $chRecord = WebAuthnService::consumeChallenge($challengeId, 'login');
        } catch (\Throwable $e) {
            Response::error($e->getMessage(), 400);
        }

        $passkey = Database::passkeys()->findOne(['credential_id' => $credentialId]);
        if (!$passkey) {
            SecurityLogger::log('brute_force', $ip, ['reason' => 'unknown_passkey']);
            Response::error('Passkey not recognized. Please sign in with password or register this device.', 401);
        }

        try {
            $check = WebAuthnService::verifyAssertion(
                $clientDataJson,
                $authenticatorData,
                $signature,
                (string)$chRecord['challenge'],
                (string)$passkey['public_key_pem'],
                (int)($passkey['sign_count'] ?? 0)
            );
        } catch (\Throwable $e) {
            SecurityLogger::log('brute_force', $ip, ['reason' => 'invalid_passkey_sig']);
            RateLimiter::recordStrike($ip, 'invalid_passkey_sig', 1);
            Response::error($e->getMessage(), 401);
        }

        if ($check['clone_suspected']) {
            SecurityLogger::log('brute_force', $ip, [
                'reason'     => 'passkey_clone_suspected',
                'passkey_id' => (string)$passkey['_id'],
            ]);
            Response::error('Passkey sign counter anomaly detected. Please sign in with password and re-register this passkey.', 403);
        }

        $userId = (string)$passkey['user_id'];
        $userDoc = Database::users()->findOne(['_id' => new ObjectId($userId)]);
        if (!$userDoc) {
            Response::error('Account no longer exists.', 401);
        }
        if (($userDoc['status'] ?? 'active') !== 'active') {
            Response::error('Account is disabled. Please contact administrator.', 403);
        }

        $now = new UTCDateTime();
        try {
            Database::passkeys()->updateOne(
                ['_id' => $passkey['_id']],
                ['$set' => [
                    'sign_count'   => max((int)($passkey['sign_count'] ?? 0), $check['sign_count']),
                    'last_used_at' => $now,
                ]]
            );
            Database::users()->updateOne(
                ['_id' => $userDoc['_id']],
                ['$set' => [
                    'last_login_at' => $now,
                    'last_login_ip' => $ip,
                ]]
            );
        } catch (\Throwable $e) {
            // best effort
        }

        $role = (string)($userDoc['role'] ?? 'user');
        $token = JwtService::encode([
            'sub'      => $userId,
            'username' => (string)$userDoc['username'],
            'role'     => $role,
            'amr'      => ['passkey'],
        ]);

        Response::json([
            'token'      => $token,
            'expires_in' => (int)Config::get('jwt_exp'),
            'auth_method'=> 'passkey',
            'passkey'    => (string)($passkey['name'] ?? 'Passkey'),
            'user'       => [
                'id'       => $userId,
                'username' => (string)$userDoc['username'],
                'email'    => $userDoc['email'] ?? null,
                'role'     => $role,
                'plan'     => $role === 'admin' ? 'business' : (string)($userDoc['plan'] ?? 'free'),
            ],
        ]);
    }
}
