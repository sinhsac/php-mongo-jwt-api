<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Auth\WebAuthnService;
use App\Database;
use App\Response;
use App\Security\ClientIp;
use App\Security\InputSanitizer;
use App\Security\RateLimiter;
use App\Security\SecurityLogger;
use App\Services\MailerService;
use App\Services\WebhookService;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

/**
 * Decoupled Out-of-Band FIDO2 Transaction Confirmation Service (CIBA / Smart-Confirm).
 *
 * Lifecycle:
 * 1. External system pushes a confirmation event: POST /confirmations
 *    - Configures confirmation_id, confirmation_type, acr_values, title, message, data, expires_in
 *    - Configures callback { url, method (default PATCH), auth (none|bearer|basic|api_key), headers }
 *    - Status starts as PENDING.
 * 2. Mobile app polls GET /confirmations/pending and displays the Confirmation + Passcode/Biometric screen.
 * 3. User approves -> Mobile app calls POST /confirmations/{confirmation_id}/confirm:
 *    - Call 1 (no fido2_approval): Server returns HTTP 401 (FIDO2_APPROVAL_REQUIRED) with single-use challenge
 *      cryptographically bound to (user_id, confirmation_id, payload_hash, acr_values).
 *    - App triggers Biometric / Face Auth / Device Passcode via Android Credential Manager.
 *    - Call 2 (with fido2_approval): Server verifies signature, UV flag, signCount & payload_hash.
 * 4. Terminal statuses:
 *    - CONFIRMED       : Valid FIDO2 biometric/passcode signature verified
 *    - USER_DECLINED   : User tapped Decline (POST /confirmations/{id}/decline)
 *    - FAILED          : Invalid FIDO2 signature / UV not satisfied / verification failed
 *    - SYSTEM_DECLINED : Expired (TTL passed), disabled account, missing FIDO2 device, or clone anomaly
 * 5. On ANY terminal status, server immediately sends HTTP callback (default PATCH) with configured auth
 *    and { confirmation_id, confirmation_status, confirmation_type, acr_values, ... } to the caller's callback URL.
 */
class ConfirmationController
{
    public const STATUS_PENDING         = 'PENDING';
    public const STATUS_CONFIRMED       = 'CONFIRMED';
    public const STATUS_FAILED          = 'FAILED';
    public const STATUS_USER_DECLINED   = 'USER_DECLINED';
    public const STATUS_SYSTEM_DECLINED = 'SYSTEM_DECLINED';

    private const ALLOWED_CALLBACK_METHODS = ['PATCH', 'POST', 'PUT'];
    private const ALLOWED_AUTH_TYPES       = ['none', 'bearer', 'basic', 'api_key'];
    private const DEFAULT_TTL_SEC          = 180; // 3 minutes
    private const MAX_TTL_SEC              = 600; // 10 minutes
    private const MIN_TTL_SEC              = 30;

    private static function format(array $doc): array
    {
        $now = time();
        $expTs = isset($doc['expires_at']) ? $doc['expires_at']->toDateTime()->getTimestamp() : 0;
        $status = (string)($doc['status'] ?? self::STATUS_PENDING);

        return [
            'id'                  => (string)$doc['_id'],
            'confirmation_id'     => (string)$doc['confirmation_id'],
            'confirmation_status' => $status,
            'confirmation_type'   => (string)($doc['confirmation_type'] ?? 'TRANSACTION_SIGNING'),
            'acr_values'          => (string)($doc['acr_values'] ?? 'urn:fido2:biometric_or_passcode'),
            'user_id'             => (string)($doc['user_id'] ?? ''),
            'username'            => (string)($doc['username'] ?? ''),
            'title'               => (string)($doc['title'] ?? ''),
            'message'             => (string)($doc['message'] ?? ''),
            'data'                => is_array($doc['data'] ?? null) ? $doc['data'] : new \stdClass(),
            'payload_hash'        => (string)($doc['payload_hash'] ?? ''),
            'reason'              => $doc['reason'] ?? null,
            'signed_by_passkey'   => $doc['signed_by_passkey'] ?? null,
            'user_verified'       => isset($doc['user_verified']) ? (bool)$doc['user_verified'] : null,
            'remaining_seconds'   => $status === self::STATUS_PENDING ? max(0, $expTs - $now) : 0,
            'callback'            => [
                'configured' => !empty($doc['callback_url']),
                'url'        => (string)($doc['callback_url'] ?? ''),
                'method'     => (string)($doc['callback_method'] ?? 'PATCH'),
                'auth_type'  => (string)($doc['callback_auth_type'] ?? 'none'),
                'sent'       => !empty($doc['callback_sent_at']),
                'success'    => $doc['callback_success'] ?? null,
                'http_code'  => $doc['callback_http_code'] ?? null,
                'error'      => $doc['callback_error'] ?? null,
                'sent_at'    => isset($doc['callback_sent_at']) ? $doc['callback_sent_at']->toDateTime()->format(DATE_ATOM) : null,
            ],
            'created_at'          => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
            'expires_at'          => isset($doc['expires_at']) ? $doc['expires_at']->toDateTime()->format(DATE_ATOM) : null,
            'completed_at'        => isset($doc['completed_at']) ? $doc['completed_at']->toDateTime()->format(DATE_ATOM) : null,
        ];
    }

    /**
     * Resolve target user by user_id or username (defaults to caller if authenticated via JWT).
     */
    private static function resolveTargetUser(array $body, ?array $callerUser): array
    {
        $targetUserId   = trim((string)($body['user_id'] ?? ''));
        $targetUsername = trim((string)($body['username'] ?? ''));

        $isAdmin = $callerUser !== null && (($callerUser['role'] ?? 'user') === 'admin');
        $doc = null;

        if ($targetUserId !== '') {
            if ($callerUser !== null && !$isAdmin && $targetUserId !== $callerUser['sub']) {
                Response::error('You can only push confirmations to your own user account (admin required for other users).', 403);
            }
            try {
                $doc = Database::users()->findOne(['_id' => new ObjectId($targetUserId)]);
            } catch (\Exception $e) {
                Response::error('Invalid target user_id.', 400);
            }
        } elseif ($targetUsername !== '') {
            $doc = Database::users()->findOne(['username_lower' => strtolower($targetUsername)])
                ?? Database::users()->findOne(['username' => $targetUsername]);
            if ($doc && $callerUser !== null && !$isAdmin && (string)$doc['_id'] !== $callerUser['sub']) {
                Response::error('You can only push confirmations to your own user account (admin required for other users).', 403);
            }
        } elseif ($callerUser !== null) {
            $doc = Database::users()->findOne(['_id' => new ObjectId($callerUser['sub'])]);
        }

        if (!$doc) {
            Response::error('Target user not found. Specify user_id or username.', 404);
        }
        return $doc;
    }

    /**
     * Validate optional callback configuration (url, method=PATCH, auth, headers).
     */
    private static function validateCallback(mixed $cbInput): array
    {
        if ($cbInput === null || $cbInput === [] || $cbInput === '') {
            return [
                'url'         => '',
                'method'      => 'PATCH',
                'auth_type'   => 'none',
                'auth_enc'    => null,
                'headers_enc' => null,
            ];
        }
        if (!is_array($cbInput)) {
            Response::error('callback must be an object { url, method?, auth?, headers? }.', 400);
        }

        $url = trim((string)($cbInput['url'] ?? ''));
        if ($url === '') {
            return [
                'url'         => '',
                'method'      => 'PATCH',
                'auth_type'   => 'none',
                'auth_enc'    => null,
                'headers_enc' => null,
            ];
        }

        $urlErr = WebhookService::validatePublicUrl($url);
        if ($urlErr !== null) {
            Response::error('Invalid callback.url: ' . $urlErr, 400);
        }

        $method = strtoupper(trim((string)($cbInput['method'] ?? 'PATCH')));
        if (!in_array($method, self::ALLOWED_CALLBACK_METHODS, true)) {
            Response::error('callback.method must be PATCH, POST, or PUT.', 400);
        }

        $auth = is_array($cbInput['auth'] ?? null) ? $cbInput['auth'] : [];
        $authType = strtolower(trim((string)($auth['type'] ?? 'none')));
        if (!in_array($authType, self::ALLOWED_AUTH_TYPES, true)) {
            Response::error('callback.auth.type must be none, bearer, basic, or api_key.', 400);
        }

        $authPayload = null;
        if ($authType === 'bearer') {
            $tok = trim((string)($auth['token'] ?? ''));
            if ($tok === '' || preg_match('/[\r\n]/', $tok) || strlen($tok) > 1024) {
                Response::error('Valid callback.auth.token is required for bearer auth.', 400);
            }
            $authPayload = ['type' => 'bearer', 'token' => $tok];
        } elseif ($authType === 'basic') {
            $u = trim((string)($auth['username'] ?? ''));
            $p = (string)($auth['password'] ?? '');
            if ($u === '' || $p === '' || preg_match('/[\r\n:]/', $u) || preg_match('/[\r\n]/', $p)) {
                Response::error('Valid callback.auth.username and password are required for basic auth.', 400);
            }
            $authPayload = ['type' => 'basic', 'username' => $u, 'password' => $p];
        } elseif ($authType === 'api_key') {
            $hn = trim((string)($auth['header_name'] ?? 'X-API-Key'));
            $hv = trim((string)($auth['token'] ?? $auth['value'] ?? ''));
            if (
                !preg_match('/^[A-Za-z0-9\-_]{1,64}$/', $hn)
                || in_array(strtolower($hn), WebhookService::FORBIDDEN_CUSTOM_HEADERS, true)
                || $hv === ''
                || preg_match('/[\r\n]/', $hv)
                || strlen($hv) > 1024
            ) {
                Response::error('Valid callback.auth.header_name and token/value are required for api_key auth.', 400);
            }
            $authPayload = ['type' => 'api_key', 'header_name' => $hn, 'value' => $hv];
        }

        $cleanHeaders = [];
        if (is_array($cbInput['headers'] ?? null)) {
            $count = 0;
            foreach ($cbInput['headers'] as $k => $v) {
                if ($count >= 8) break;
                $k = trim((string)$k);
                $v = is_scalar($v) ? trim((string)$v) : '';
                if ($k === '' || $v === '') continue;
                if (!preg_match('/^[A-Za-z0-9\-_]{1,64}$/', $k)) continue;
                if (in_array(strtolower($k), WebhookService::FORBIDDEN_CUSTOM_HEADERS, true)) continue;
                if (preg_match('/[\r\n]/', $v)) continue;
                $cleanHeaders[$k] = mb_substr($v, 0, 512);
                $count++;
            }
        }

        return [
            'url'         => $url,
            'method'      => $method,
            'auth_type'   => $authType,
            'auth_enc'    => $authPayload !== null ? MailerService::encryptSecret((string)json_encode($authPayload)) : null,
            'headers_enc' => !empty($cleanHeaders) ? MailerService::encryptSecret((string)json_encode($cleanHeaders)) : null,
        ];
    }

    /**
     * Dispatch the configured callback (default PATCH) to the external system upon terminal confirmation status.
     */
    private static function dispatchCallback(array $doc, string $finalStatus, ?string $reason = null, ?array $fido2Meta = null): array
    {
        $url = (string)($doc['callback_url'] ?? '');
        if ($url === '') {
            return ['sent' => false, 'success' => null, 'http_code' => null, 'error' => null];
        }

        $method = strtoupper((string)($doc['callback_method'] ?? 'PATCH'));
        if (!in_array($method, self::ALLOWED_CALLBACK_METHODS, true)) {
            $method = 'PATCH';
        }

        $resolved = WebhookService::validateAndResolvePublicUrl($url);
        if ($resolved['error'] !== null) {
            return ['sent' => true, 'success' => false, 'http_code' => 0, 'error' => 'Blocked: ' . $resolved['error']];
        }

        $completedAt = gmdate('c');
        $payload = [
            'confirmation_id'     => (string)$doc['confirmation_id'],
            'confirmation_status' => $finalStatus, // CONFIRMED | FAILED | USER_DECLINED | SYSTEM_DECLINED
            'confirmation_type'   => (string)($doc['confirmation_type'] ?? 'TRANSACTION_SIGNING'),
            'acr_values'          => (string)($doc['acr_values'] ?? 'urn:fido2:biometric_or_passcode'),
            'user_id'             => (string)($doc['user_id'] ?? ''),
            'username'            => (string)($doc['username'] ?? ''),
            'payload_hash'        => (string)($doc['payload_hash'] ?? ''),
            'signed_by_passkey'   => $fido2Meta['passkey_name'] ?? null,
            'user_verified'       => $fido2Meta['user_verified'] ?? null,
            'amr'                 => $finalStatus === self::STATUS_CONFIRMED ? ['fido2', 'uv'] : [],
            'reason'              => $reason,
            'completed_at'        => $completedAt,
        ];
        $json = (string)json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);

        $headers = [
            'Content-Type: application/json',
            'Accept: application/json',
            'User-Agent: DynamicAPI-FIDO2-Confirmation/1.0',
            'X-Confirmation-Id: ' . (string)$doc['confirmation_id'],
            'X-Confirmation-Status: ' . $finalStatus,
        ];

        // Decrypt callback auth (Bearer / Basic / API Key)
        if (!empty($doc['callback_auth_enc'])) {
            $authRaw = MailerService::decryptSecret((string)$doc['callback_auth_enc']);
            $auth = json_decode($authRaw, true);
            if (is_array($auth)) {
                $at = (string)($auth['type'] ?? 'none');
                if ($at === 'bearer' && !empty($auth['token'])) {
                    $headers[] = 'Authorization: Bearer ' . $auth['token'];
                } elseif ($at === 'basic' && !empty($auth['username'])) {
                    $headers[] = 'Authorization: Basic ' . base64_encode($auth['username'] . ':' . ($auth['password'] ?? ''));
                } elseif ($at === 'api_key' && !empty($auth['header_name']) && !empty($auth['value'])) {
                    $headers[] = $auth['header_name'] . ': ' . $auth['value'];
                }
            }
        }

        // Decrypt extra custom headers
        if (!empty($doc['callback_headers_enc'])) {
            $hdrRaw = MailerService::decryptSecret((string)$doc['callback_headers_enc']);
            $hdrs = json_decode($hdrRaw, true);
            if (is_array($hdrs)) {
                foreach ($hdrs as $hk => $hv) {
                    $cleanKey = preg_replace('/[\r\n:]/', '', trim((string)$hk)) ?? '';
                    $cleanVal = preg_replace('/[\r\n]/', '', trim((string)$hv)) ?? '';
                    if ($cleanKey !== '' && !in_array(strtolower($cleanKey), WebhookService::FORBIDDEN_CUSTOM_HEADERS, true)) {
                        $headers[] = "{$cleanKey}: {$cleanVal}";
                    }
                }
            }
        }

        $respBuf = '';
        $maxRespBytes = 16384;
        $ch = curl_init($url);
        $opts = [
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_POSTFIELDS     => $json,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_WRITEFUNCTION  => static function ($ch, string $chunk) use (&$respBuf, $maxRespBytes): int {
                $len = strlen($chunk);
                if (strlen($respBuf) < $maxRespBytes) {
                    $respBuf .= substr($chunk, 0, $maxRespBytes - strlen($respBuf));
                }
                return strlen($respBuf) >= $maxRespBytes && $len > 0 ? 0 : $len;
            },
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT        => 4,
            CURLOPT_MAXREDIRS      => 0,
            CURLOPT_PROTOCOLS      => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_HTTPHEADER     => $headers,
        ];
        if (!filter_var($resolved['host'], FILTER_VALIDATE_IP) && $resolved['ip'] !== '') {
            $opts[CURLOPT_RESOLVE] = ["{$resolved['host']}:{$resolved['port']}:{$resolved['ip']}"];
        }

        curl_setopt_array($ch, $opts);
        curl_exec($ch);
        $errNo = curl_errno($ch);
        $err  = curl_error($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        // CURLE_WRITE_ERROR (23) when response exceeded 16KB cap is expected; treat as truncated body
        if ($err !== '' && $errNo !== CURLE_WRITE_ERROR) {
            return ['sent' => true, 'success' => false, 'http_code' => $code, 'error' => mb_substr($err, 0, 200)];
        }
        $ok = $code >= 200 && $code < 300;
        $snippet = trim(mb_substr(preg_replace('/\s+/', ' ', $respBuf) ?? '', 0, 140));
        return [
            'sent'      => true,
            'success'   => $ok,
            'http_code' => $code,
            'error'     => $ok ? null : ("HTTP {$code}" . ($snippet !== '' ? ": {$snippet}" : '')),
        ];
    }

    /**
     * Atomically finalize a PENDING confirmation to a terminal status and dispatch its callback.
     */
    private static function finalize(
        array $doc,
        string $finalStatus,
        ?string $reason = null,
        ?array $fido2Meta = null
    ): array {
        $now = new UTCDateTime();
        $set = [
            'status'       => $finalStatus,
            'reason'       => $reason,
            'completed_at' => $now,
        ];
        if ($fido2Meta !== null) {
            $set['signed_by_passkey'] = $fido2Meta['passkey_name'] ?? null;
            $set['passkey_id']        = $fido2Meta['passkey_id'] ?? null;
            $set['user_verified']     = $fido2Meta['user_verified'] ?? false;
        }

        // Atomic transition from PENDING prevents duplicate callback execution
        $updated = Database::confirmations()->findOneAndUpdate(
            ['_id' => $doc['_id'], 'status' => self::STATUS_PENDING],
            ['$set' => $set],
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );

        if (!$updated) {
            $current = Database::confirmations()->findOne(['_id' => $doc['_id']]);
            return is_array($current) ? $current : $doc;
        }

        $cbRes = self::dispatchCallback($updated, $finalStatus, $reason, $fido2Meta);
        if ($cbRes['sent']) {
            $cbSet = [
                'callback_sent_at'   => new UTCDateTime(),
                'callback_success'   => $cbRes['success'],
                'callback_http_code' => $cbRes['http_code'],
                'callback_error'     => $cbRes['error'],
            ];
            $updated = Database::confirmations()->findOneAndUpdate(
                ['_id' => $doc['_id']],
                ['$set' => $cbSet],
                ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
            ) ?? $updated;
        }

        SecurityLogger::log('fido2_confirmation_' . strtolower($finalStatus), ClientIp::get(), [
            'confirmation_id' => (string)$doc['confirmation_id'],
            'user_id'         => (string)$doc['user_id'],
            'status'          => $finalStatus,
            'reason'          => $reason,
            'callback_http'   => $cbRes['http_code'],
        ]);

        return $updated;
    }

    /**
     * Sweep expired PENDING confirmations for a user -> SYSTEM_DECLINED + dispatch PATCH callback.
     */
    private static function expireStalePending(?string $userId = null): void
    {
        $filter = [
            'status'     => self::STATUS_PENDING,
            'expires_at' => ['$lte' => new UTCDateTime()],
        ];
        if ($userId !== null) {
            $filter['user_id'] = $userId;
        }

        $cursor = Database::confirmations()->find($filter, ['limit' => 10]);
        $t0 = microtime(true);
        foreach ($cursor as $doc) {
            if ((microtime(true) - $t0) >= 3.5) {
                break; // Strict wall-clock budget prevents slow callbacks from blocking PHP workers
            }
            self::finalize($doc, self::STATUS_SYSTEM_DECLINED, 'confirmation_expired');
        }
    }

    /**
     * POST /confirmations
     * Push a new FIDO2 confirmation request from an external service (JWT or API Key).
     */
    public static function create(?array $callerUser, array $body, ?array $apiKeyOwner = null): void
    {
        $effectiveCaller = $callerUser;
        if ($effectiveCaller === null && $apiKeyOwner !== null) {
            $effectiveCaller = $apiKeyOwner;
        }

        $targetUser = self::resolveTargetUser($body, $effectiveCaller);
        $targetUserId = (string)$targetUser['_id'];
        $targetUsername = (string)($targetUser['username'] ?? '');

        $confirmationId = trim((string)($body['confirmation_id'] ?? ''));
        if ($confirmationId === '') {
            $confirmationId = 'cnf_' . bin2hex(random_bytes(12));
        } elseif (!preg_match('/^[a-zA-Z0-9_\-]{4,64}$/', $confirmationId)) {
            Response::error('confirmation_id must be 4-64 alphanumeric, _ or - characters.', 400);
        }

        if (Database::confirmations()->findOne(['confirmation_id' => $confirmationId])) {
            Response::error("confirmation_id '{$confirmationId}' already exists.", 409);
        }

        $confirmationType = strtoupper(trim((string)($body['confirmation_type'] ?? 'TRANSACTION_SIGNING')));
        if (!preg_match('/^[A-Z0-9_.\-]{2,64}$/', $confirmationType)) {
            Response::error('Invalid confirmation_type format.', 400);
        }

        $acrValues = trim((string)($body['acr_values'] ?? 'urn:fido2:biometric_or_passcode'));
        if (!preg_match('/^[a-zA-Z0-9:._\- ]{1,128}$/', $acrValues)) {
            Response::error('acr_values must be 1-128 safe URN characters [a-zA-Z0-9:._- ].', 400);
        }

        // Prevent flooding a user's pending confirmation queue
        $pendingCount = Database::confirmations()->countDocuments([
            'user_id' => $targetUserId,
            'status'  => self::STATUS_PENDING,
        ]);
        if ($pendingCount >= 20) {
            Response::error('Too many pending confirmation events for this user (max 20). Please resolve or wait for expiry.', 429);
        }

        $title = mb_substr(trim((string)($body['title'] ?? '')), 0, 140);
        if ($title === '') {
            Response::error('title is required.', 400);
        }
        $message = mb_substr(trim((string)($body['message'] ?? '')), 0, 500);
        $data = is_array($body['data'] ?? null) ? InputSanitizer::sanitizeDocument($body['data']) : [];

        $ttl = (int)($body['expires_in'] ?? self::DEFAULT_TTL_SEC);
        $ttl = max(self::MIN_TTL_SEC, min(self::MAX_TTL_SEC, $ttl));

        $cb = self::validateCallback($body['callback'] ?? null);

        // Compute canonical transaction payload hash (Dynamic Linking)
        $canonical = [
            'confirmation_id'   => $confirmationId,
            'confirmation_type' => $confirmationType,
            'acr_values'        => $acrValues,
            'title'             => $title,
            'message'           => $message,
            'data'              => $data,
        ];
        $payloadHash = hash('sha256', (string)json_encode($canonical, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES));

        $now = time();
        $doc = [
            'confirmation_id'      => $confirmationId,
            'status'               => self::STATUS_PENDING,
            'confirmation_type'    => $confirmationType,
            'acr_values'           => $acrValues,
            'user_id'              => $targetUserId,
            'username'             => $targetUsername,
            'created_by'           => $effectiveCaller['sub'] ?? $targetUserId,
            'title'                => $title,
            'message'              => $message,
            'data'                 => $data,
            'payload_hash'         => $payloadHash,
            'callback_url'         => $cb['url'],
            'callback_method'      => $cb['method'],
            'callback_auth_type'   => $cb['auth_type'],
            'callback_auth_enc'    => $cb['auth_enc'],
            'callback_headers_enc' => $cb['headers_enc'],
            'created_at'           => new UTCDateTime($now * 1000),
            'expires_at'           => new UTCDateTime(($now + $ttl) * 1000),
            'completed_at'         => null,
            'reason'               => null,
        ];

        $res = Database::confirmations()->insertOne($doc);
        $doc['_id'] = $res->getInsertedId();

        // Check immediately if target user is disabled or has NO registered FIDO2 device -> SYSTEM_DECLINED!
        if (($targetUser['status'] ?? 'active') !== 'active') {
            $doc = self::finalize($doc, self::STATUS_SYSTEM_DECLINED, 'user_account_disabled');
            Response::json([
                'message' => 'Confirmation declined by system: target user account is disabled.',
                'data'    => self::format($doc),
            ], 201);
        }

        $deviceCount = Database::passkeys()->countDocuments(['user_id' => $targetUserId]);
        if ($deviceCount === 0 && !empty($body['require_registered_device'])) {
            $doc = self::finalize($doc, self::STATUS_SYSTEM_DECLINED, 'no_fido2_device_registered');
            Response::json([
                'message' => 'Confirmation declined by system: user has no FIDO2 device registered.',
                'data'    => self::format($doc),
            ], 201);
        }

        Response::json([
            'message' => 'Confirmation event queued for FIDO2 signing.',
            'data'    => self::format($doc),
        ], 201);
    }

    /**
     * GET /confirmations/pending (Mobile App polls pending confirmation events for the signed-in user)
     */
    public static function pending(array $user): void
    {
        self::expireStalePending($user['sub']);

        $cursor = Database::confirmations()->find(
            [
                'user_id' => $user['sub'],
                'status'  => self::STATUS_PENDING,
            ],
            ['sort' => ['created_at' => -1], 'limit' => 20]
        );

        $items = [];
        foreach ($cursor as $doc) {
            $items[] = self::format($doc);
        }

        Response::json([
            'data'  => $items,
            'count' => count($items),
        ]);
    }

    /**
     * GET /confirmations (List recent confirmations for the signed-in user)
     */
    public static function list(array $user): void
    {
        self::expireStalePending($user['sub']);

        $limit = min(max((int)($_GET['limit'] ?? 30), 1), 100);
        $isAdminAll = (($user['role'] ?? 'user') === 'admin') && (($_GET['scope'] ?? '') === 'all');
        $filter = $isAdminAll ? [] : ['user_id' => $user['sub']];

        $cursor = Database::confirmations()->find(
            $filter,
            ['sort' => ['created_at' => -1], 'limit' => $limit]
        );

        $items = [];
        foreach ($cursor as $doc) {
            $items[] = self::format($doc);
        }

        Response::json([
            'data'  => $items,
            'count' => count($items),
        ]);
    }

    /**
     * GET /confirmations/{confirmation_id}
     */
    public static function get(array $user, string $confirmationId): void
    {
        $doc = Database::confirmations()->findOne(['confirmation_id' => $confirmationId]);
        if (!$doc) {
            Response::error('Confirmation not found.', 404);
        }

        $isAdmin = ($user['role'] ?? 'user') === 'admin';
        if (!$isAdmin && (string)$doc['user_id'] !== $user['sub'] && (string)($doc['created_by'] ?? '') !== $user['sub']) {
            Response::error('Forbidden.', 403);
        }

        if (($doc['status'] ?? '') === self::STATUS_PENDING) {
            $expTs = isset($doc['expires_at']) ? $doc['expires_at']->toDateTime()->getTimestamp() : 0;
            if ($expTs > 0 && time() >= $expTs) {
                $doc = self::finalize($doc, self::STATUS_SYSTEM_DECLINED, 'confirmation_expired');
            }
        }

        Response::json(['data' => self::format($doc)]);
    }

    /**
     * POST /confirmations/{confirmation_id}/confirm
     *
     * Exact 2-step FIDO2 protocol:
     * - Call 1 (no fido2_approval): returns HTTP 401 + code "FIDO2_APPROVAL_REQUIRED" + challenge bound to confirmation_id & payload_hash
     * - Call 2 (with fido2_approval): verifies FIDO2 signature -> sets CONFIRMED (or FAILED / SYSTEM_DECLINED) -> sends PATCH callback!
     */
    public static function confirm(array $user, string $confirmationId, array $body): void
    {
        $doc = Database::confirmations()->findOne([
            'confirmation_id' => $confirmationId,
            'user_id'         => $user['sub'],
        ]);
        if (!$doc) {
            Response::error('Confirmation not found.', 404);
        }

        if (($doc['status'] ?? '') !== self::STATUS_PENDING) {
            Response::error(
                'Confirmation is already finalized with status: ' . (string)$doc['status'],
                409,
                ['confirmation_status' => (string)$doc['status'], 'data' => self::format($doc)]
            );
        }

        $expTs = isset($doc['expires_at']) ? $doc['expires_at']->toDateTime()->getTimestamp() : 0;
        if ($expTs > 0 && time() >= $expTs) {
            $finalDoc = self::finalize($doc, self::STATUS_SYSTEM_DECLINED, 'confirmation_expired');
            Response::json([
                'error'               => 'Confirmation has expired.',
                'code'                => 'CONFIRMATION_EXPIRED',
                'confirmation_status' => self::STATUS_SYSTEM_DECLINED,
                'data'                => self::format($finalDoc),
            ], 410);
        }

        // Load user's registered FIDO2 devices
        $passkeys = iterator_to_array(Database::passkeys()->find(
            ['user_id' => $user['sub']],
            ['projection' => ['credential_id' => 1, 'transports' => 1, 'name' => 1, 'public_key_pem' => 1, 'sign_count' => 1]]
        ));
        if (empty($passkeys)) {
            Response::error(
                'No FIDO2 device registered on this account. Register a device first.',
                403,
                ['code' => 'PASSKEY_NOT_REGISTERED']
            );
        }

        $fido2Approval = is_array($body['fido2_approval'] ?? null) ? $body['fido2_approval'] : null;

        // STEP 1: No FIDO2 signature yet -> return HTTP 401 + single-use challenge bound to this confirmation!
        if ($fido2Approval === null || empty($fido2Approval)) {
            $allowCredentials = [];
            foreach ($passkeys as $pk) {
                $entry = ['type' => 'public-key', 'id' => (string)$pk['credential_id']];
                if (!empty($pk['transports']) && is_array($pk['transports'])) {
                    $entry['transports'] = array_values($pk['transports']);
                }
                $allowCredentials[] = $entry;
            }

            $remaining = max(30, min(180, $expTs - time()));
            $ch = WebAuthnService::issueChallenge(
                'confirmation',
                $user['sub'],
                [
                    'confirmation_id' => $confirmationId,
                    'payload_hash'    => (string)$doc['payload_hash'],
                    'acr_values'      => (string)$doc['acr_values'],
                ],
                $remaining
            );

            $safeAcr = preg_replace('/[^a-zA-Z0-9:._\- ]/', '', (string)$doc['acr_values']) ?? 'urn:fido2:biometric_or_passcode';
            header('WWW-Authenticate: FIDO2 realm="' . WebAuthnService::resolveRpId() . '", acr_values="' . $safeAcr . '"');
            Response::json([
                'error'        => 'FIDO2 passcode / biometric signature required to confirm this event.',
                'code'         => 'FIDO2_APPROVAL_REQUIRED',
                'confirmation' => [
                    'confirmation_id'   => $confirmationId,
                    'confirmation_type' => (string)$doc['confirmation_type'],
                    'acr_values'        => (string)$doc['acr_values'],
                    'payload_hash'      => (string)$doc['payload_hash'],
                    'challenge_id'      => $ch['challenge_id'],
                    'expires_in'        => $ch['expires_in'],
                    'publicKey'         => [
                        'challenge'        => $ch['challenge'],
                        'rpId'             => WebAuthnService::resolveRpId(),
                        'timeout'          => 60000,
                        'userVerification' => 'required',
                        'allowCredentials' => $allowCredentials,
                    ],
                ],
            ], 401);
        }

        // STEP 2: Verify attached FIDO2 signature -> CONFIRMED (or FAILED / SYSTEM_DECLINED) -> Fire PATCH callback!
        $challengeId  = trim((string)($fido2Approval['challenge_id'] ?? ''));
        $credentialId = trim((string)($fido2Approval['id'] ?? $fido2Approval['rawId'] ?? ''));
        $resp = is_array($fido2Approval['response'] ?? null) ? $fido2Approval['response'] : [];
        $clientDataJson    = trim((string)($resp['clientDataJSON'] ?? ''));
        $authenticatorData = trim((string)($resp['authenticatorData'] ?? ''));
        $signature         = trim((string)($resp['signature'] ?? ''));

        if ($challengeId === '' || $credentialId === '' || $clientDataJson === '' || $authenticatorData === '' || $signature === '') {
            $finalDoc = self::finalize($doc, self::STATUS_FAILED, 'incomplete_fido2_payload');
            Response::json([
                'error'               => 'Incomplete FIDO2 signature payload.',
                'confirmation_status' => self::STATUS_FAILED,
                'data'                => self::format($finalDoc),
            ], 400);
        }

        try {
            $chRecord = WebAuthnService::consumeChallenge($challengeId, 'confirmation', $user['sub']);
        } catch (\Throwable $e) {
            $finalDoc = self::finalize($doc, self::STATUS_FAILED, 'challenge_expired_or_invalid');
            Response::json([
                'error'               => $e->getMessage(),
                'confirmation_status' => self::STATUS_FAILED,
                'data'                => self::format($finalDoc),
            ], 401);
        }

        if (
            (string)($chRecord['confirmation_id'] ?? '') !== $confirmationId
            || !hash_equals((string)($chRecord['payload_hash'] ?? ''), (string)$doc['payload_hash'])
        ) {
            $finalDoc = self::finalize($doc, self::STATUS_SYSTEM_DECLINED, 'challenge_binding_mismatch');
            Response::json([
                'error'               => 'Challenge does not match this confirmation payload.',
                'confirmation_status' => self::STATUS_SYSTEM_DECLINED,
                'data'                => self::format($finalDoc),
            ], 401);
        }

        $matchedPasskey = null;
        foreach ($passkeys as $pk) {
            if (hash_equals((string)$pk['credential_id'], $credentialId)) {
                $matchedPasskey = $pk;
                break;
            }
        }
        if ($matchedPasskey === null) {
            $finalDoc = self::finalize($doc, self::STATUS_FAILED, 'unknown_fido2_device');
            Response::json([
                'error'               => 'Signing FIDO2 device does not belong to your account.',
                'confirmation_status' => self::STATUS_FAILED,
                'data'                => self::format($finalDoc),
            ], 401);
        }

        try {
            $check = WebAuthnService::verifyAssertion(
                $clientDataJson,
                $authenticatorData,
                $signature,
                (string)$chRecord['challenge'],
                (string)$matchedPasskey['public_key_pem'],
                (int)($matchedPasskey['sign_count'] ?? 0)
            );
        } catch (\Throwable $e) {
            $finalDoc = self::finalize($doc, self::STATUS_FAILED, 'invalid_fido2_signature');
            Response::json([
                'error'               => $e->getMessage(),
                'confirmation_status' => self::STATUS_FAILED,
                'data'                => self::format($finalDoc),
            ], 401);
        }

        if ($check['clone_suspected']) {
            $finalDoc = self::finalize($doc, self::STATUS_SYSTEM_DECLINED, 'authenticator_clone_suspected');
            Response::json([
                'error'               => 'FIDO2 authenticator clone anomaly detected.',
                'confirmation_status' => self::STATUS_SYSTEM_DECLINED,
                'data'                => self::format($finalDoc),
            ], 403);
        }

        if (!$check['user_verified']) {
            $finalDoc = self::finalize($doc, self::STATUS_FAILED, 'user_verification_required_by_acr');
            Response::json([
                'error'               => 'Passcode / biometric verification (UV) is required by acr_values.',
                'confirmation_status' => self::STATUS_FAILED,
                'data'                => self::format($finalDoc),
            ], 401);
        }

        // Update device sign_count & last_used_at
        try {
            Database::passkeys()->updateOne(
                ['_id' => $matchedPasskey['_id']],
                ['$set' => [
                    'sign_count'   => max((int)($matchedPasskey['sign_count'] ?? 0), $check['sign_count']),
                    'last_used_at' => new UTCDateTime(),
                ]]
            );
        } catch (\Throwable $e) {
            // best effort
        }

        // Mark CONFIRMED and immediately fire callback (default PATCH) to external system!
        $finalDoc = self::finalize($doc, self::STATUS_CONFIRMED, null, [
            'passkey_id'    => (string)$matchedPasskey['_id'],
            'passkey_name'  => (string)($matchedPasskey['name'] ?? 'FIDO2 Device'),
            'user_verified' => $check['user_verified'],
        ]);

        Response::json([
            'confirmed'           => true,
            'confirmation_status' => self::STATUS_CONFIRMED,
            'message'             => 'Confirmation signed with FIDO2 and callback dispatched.',
            'data'                => self::format($finalDoc),
        ], 200);
    }

    /**
     * POST /confirmations/{confirmation_id}/decline (User declines -> USER_DECLINED + fires PATCH callback!)
     */
    public static function decline(array $user, string $confirmationId, array $body): void
    {
        $doc = Database::confirmations()->findOne([
            'confirmation_id' => $confirmationId,
            'user_id'         => $user['sub'],
        ]);
        if (!$doc) {
            Response::error('Confirmation not found.', 404);
        }
        if (($doc['status'] ?? '') !== self::STATUS_PENDING) {
            Response::error('Confirmation is already finalized with status: ' . (string)$doc['status'], 409);
        }

        $reason = mb_substr(trim((string)($body['reason'] ?? 'user_declined')), 0, 140);
        $finalDoc = self::finalize($doc, self::STATUS_USER_DECLINED, $reason !== '' ? $reason : 'user_declined');

        Response::json([
            'confirmed'           => false,
            'confirmation_status' => self::STATUS_USER_DECLINED,
            'message'             => 'Confirmation declined by user and callback dispatched.',
            'data'                => self::format($finalDoc),
        ], 200);
    }
}
