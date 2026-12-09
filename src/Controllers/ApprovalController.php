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
use MongoDB\BSON\UTCDateTime;

/**
 * FIDO2 / WebAuthn Step-Up Transaction Approval Controller.
 *
 * Implements the classic 2-step HTTP 401 -> Biometric Sign -> Retry -> HTTP 200 approval flow:
 * 1. Authenticated client sends POST /approvals/execute with a transaction payload (no fido2_approval yet).
 * 2. Server hashes the canonical transaction payload (Dynamic Linking), issues a single-use FIDO2 challenge
 *    bound to (user_id, payload_hash), and responds with HTTP 401 + code "FIDO2_APPROVAL_REQUIRED" + publicKey options.
 * 3. Client prompts Biometric / Face Auth / Passcode via Credential Manager / WebAuthn to sign the challenge.
 * 4. Client retries the EXACT same POST /approvals/execute request with `fido2_approval` attached.
 * 5. Server atomically consumes the challenge, verifies payload_hash matches, verifies cryptographic signature
 *    against the user's registered Passkey Public Key, records the approval receipt, and returns HTTP 200 OK.
 */
class ApprovalController
{
    private const APPROVAL_CHALLENGE_TTL = 120; // 2 minutes

    /**
     * Reusable FIDO2 Step-Up guard for any sensitive endpoint.
     * - If $fido2Approval is null/empty: responds with HTTP 401 + FIDO2 challenge bound to $canonicalTx.
     * - If $fido2Approval is provided: verifies signature + payload_hash and returns verification metadata.
     *
     * @return array{passkey_id: string, passkey_name: string, credential_id: string, payload_hash: string, user_verified: bool, sign_count: int}
     */
    public static function requireFido2Approval(
        array $user,
        array $canonicalTx,
        string $summary,
        ?array $fido2Approval
    ): array {
        $userId = (string)$user['sub'];
        $ip = ClientIp::get();

        $canonicalJson = (string)json_encode($canonicalTx, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        $payloadHash = hash('sha256', $canonicalJson);

        // Load user's registered FIDO2 devices
        $passkeys = iterator_to_array(Database::passkeys()->find(
            ['user_id' => $userId],
            ['projection' => ['credential_id' => 1, 'transports' => 1, 'name' => 1, 'public_key_pem' => 1, 'sign_count' => 1]]
        ));

        if (empty($passkeys)) {
            Response::error(
                'No FIDO2 device/passkey registered on this account. Please register a device first.',
                403,
                ['code' => 'PASSKEY_NOT_REGISTERED']
            );
        }

        // STEP 1: No FIDO2 approval signature attached yet -> return HTTP 401 with transaction-bound challenge!
        if ($fido2Approval === null || empty($fido2Approval)) {
            RateLimiter::enforce('fido2_approval_challenge', $userId, 30, 300, $ip);

            $allowCredentials = [];
            foreach ($passkeys as $pk) {
                $entry = [
                    'type' => 'public-key',
                    'id'   => (string)$pk['credential_id'],
                ];
                if (!empty($pk['transports']) && is_array($pk['transports'])) {
                    $entry['transports'] = array_values($pk['transports']);
                }
                $allowCredentials[] = $entry;
            }

            $ch = WebAuthnService::issueChallenge(
                'approval',
                $userId,
                [
                    'payload_hash' => $payloadHash,
                    'summary'      => mb_substr($summary, 0, 200),
                ],
                self::APPROVAL_CHALLENGE_TTL
            );

            header('WWW-Authenticate: FIDO2 realm="' . WebAuthnService::resolveRpId() . '", error="approval_required"');
            Response::json([
                'error'    => 'FIDO2 biometric approval signature is required to execute this request.',
                'code'     => 'FIDO2_APPROVAL_REQUIRED',
                'approval' => [
                    'challenge_id' => $ch['challenge_id'],
                    'payload_hash' => $payloadHash,
                    'summary'      => mb_substr($summary, 0, 200),
                    'expires_in'   => $ch['expires_in'],
                    'publicKey'    => [
                        'challenge'        => $ch['challenge'],
                        'rpId'             => WebAuthnService::resolveRpId(),
                        'timeout'          => 60000,
                        'userVerification' => 'required',
                        'allowCredentials' => $allowCredentials,
                    ],
                ],
            ], 401);
        }

        // STEP 2: Verify attached FIDO2 approval signature & Dynamic Linking (payload_hash match)
        RateLimiter::enforce('fido2_approval_verify', $userId, 20, 300, $ip);

        $challengeId  = trim((string)($fido2Approval['challenge_id'] ?? ''));
        $credentialId = trim((string)($fido2Approval['id'] ?? $fido2Approval['rawId'] ?? ''));
        $resp = is_array($fido2Approval['response'] ?? null) ? $fido2Approval['response'] : [];
        $clientDataJson    = trim((string)($resp['clientDataJSON'] ?? ''));
        $authenticatorData = trim((string)($resp['authenticatorData'] ?? ''));
        $signature         = trim((string)($resp['signature'] ?? ''));

        if ($challengeId === '' || $credentialId === '' || $clientDataJson === '' || $authenticatorData === '' || $signature === '') {
            Response::error('Incomplete fido2_approval signature payload.', 400, ['code' => 'FIDO2_INVALID_PAYLOAD']);
        }

        try {
            $chRecord = WebAuthnService::consumeChallenge($challengeId, 'approval', $userId);
        } catch (\Throwable $e) {
            Response::error($e->getMessage(), 401, ['code' => 'FIDO2_CHALLENGE_EXPIRED']);
        }

        // Dynamic Linking check: verify the retried request body wasn't tampered with after challenge issuance
        $expectedHash = (string)($chRecord['payload_hash'] ?? '');
        if ($expectedHash === '' || !hash_equals($expectedHash, $payloadHash)) {
            SecurityLogger::log('brute_force', $ip, [
                'reason'  => 'fido2_payload_tampered',
                'user_id' => $userId,
            ]);
            Response::error(
                'Transaction payload was modified after approval challenge was issued. Please re-approve.',
                401,
                ['code' => 'FIDO2_PAYLOAD_MISMATCH']
            );
        }

        // Ensure the signing credential belongs strictly to THIS authenticated user
        $matchedPasskey = null;
        foreach ($passkeys as $pk) {
            if (hash_equals((string)$pk['credential_id'], $credentialId)) {
                $matchedPasskey = $pk;
                break;
            }
        }
        if ($matchedPasskey === null) {
            SecurityLogger::log('brute_force', $ip, [
                'reason'  => 'fido2_approval_unknown_credential',
                'user_id' => $userId,
            ]);
            Response::error('Signing FIDO2 device does not belong to your account.', 401, ['code' => 'FIDO2_UNKNOWN_DEVICE']);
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
            SecurityLogger::log('brute_force', $ip, [
                'reason'  => 'fido2_approval_bad_signature',
                'user_id' => $userId,
            ]);
            Response::error($e->getMessage(), 401, ['code' => 'FIDO2_SIGNATURE_INVALID']);
        }

        if ($check['clone_suspected']) {
            SecurityLogger::log('brute_force', $ip, [
                'reason'     => 'fido2_approval_clone_suspected',
                'user_id'    => $userId,
                'passkey_id' => (string)$matchedPasskey['_id'],
            ]);
            Response::error('FIDO2 authenticator clone anomaly detected.', 403, ['code' => 'FIDO2_CLONE_SUSPECTED']);
        }

        if (!$check['user_verified']) {
            Response::error(
                'Biometric or device passcode verification (UV) is required for approval.',
                401,
                ['code' => 'FIDO2_UV_REQUIRED']
            );
        }

        $now = new UTCDateTime();
        try {
            Database::passkeys()->updateOne(
                ['_id' => $matchedPasskey['_id']],
                ['$set' => [
                    'sign_count'   => max((int)($matchedPasskey['sign_count'] ?? 0), $check['sign_count']),
                    'last_used_at' => $now,
                ]]
            );
        } catch (\Throwable $e) {
            // best effort
        }

        return [
            'passkey_id'    => (string)$matchedPasskey['_id'],
            'passkey_name'  => (string)($matchedPasskey['name'] ?? 'FIDO2 Device'),
            'credential_id' => $credentialId,
            'payload_hash'  => $payloadHash,
            'user_verified' => $check['user_verified'],
            'sign_count'    => $check['sign_count'],
        ];
    }

    /**
     * POST /approvals/execute (JWT required + FIDO2 Step-Up 401->Sign->200)
     */
    public static function execute(array $user, array $body): void
    {
        $action    = trim((string)($body['action'] ?? 'approve_request'));
        $title     = mb_substr(trim((string)($body['title'] ?? '')), 0, 120);
        $recipient = mb_substr(trim((string)($body['recipient'] ?? '')), 0, 120);
        $amount    = isset($body['amount']) && is_numeric($body['amount']) ? (float)$body['amount'] : null;
        $currency  = strtoupper(mb_substr(trim((string)($body['currency'] ?? 'VND')), 0, 8));
        $metadata  = is_array($body['metadata'] ?? null) ? InputSanitizer::sanitizeDocument($body['metadata']) : [];

        if (!preg_match('/^[a-zA-Z0-9_.\-]{2,48}$/', $action)) {
            Response::error('Invalid action identifier (2-48 alphanumeric/underscore chars).', 400);
        }
        if ($title === '') {
            Response::error('title is required (describe the request being approved).', 400);
        }

        // Deterministic canonical transaction object bound cryptographically to the FIDO2 challenge
        $canonicalTx = [
            'action'    => $action,
            'title'     => $title,
            'recipient' => $recipient,
            'amount'    => $amount,
            'currency'  => $currency,
            'metadata'  => $metadata,
        ];

        $summaryParts = ["[{$action}] {$title}"];
        if ($amount !== null) {
            $summaryParts[] = number_format($amount, 0, '.', ',') . ' ' . $currency;
        }
        if ($recipient !== '') {
            $summaryParts[] = '-> ' . $recipient;
        }
        $summary = implode(' • ', $summaryParts);

        $fido2Approval = is_array($body['fido2_approval'] ?? null) ? $body['fido2_approval'] : null;

        // Enforces HTTP 401 challenge on first call, verifies FIDO2 signature on retry!
        $verified = self::requireFido2Approval($user, $canonicalTx, $summary, $fido2Approval);

        $now = new UTCDateTime();
        $receipt = [
            'user_id'       => $user['sub'],
            'username'      => (string)($user['username'] ?? ''),
            'status'        => 'approved',
            'summary'       => $summary,
            'transaction'   => $canonicalTx,
            'payload_hash'  => $verified['payload_hash'],
            'passkey_id'    => $verified['passkey_id'],
            'passkey_name'  => $verified['passkey_name'],
            'user_verified' => $verified['user_verified'],
            'ip'            => ClientIp::get(),
            'approved_at'   => $now,
        ];

        $res = Database::approvals()->insertOne($receipt);
        $approvalId = (string)$res->getInsertedId();

        SecurityLogger::log('fido2_approval_signed', ClientIp::get(), [
            'user_id'      => $user['sub'],
            'approval_id'  => $approvalId,
            'action'       => $action,
            'passkey_name' => $verified['passkey_name'],
            'payload_hash' => substr($verified['payload_hash'], 0, 16),
        ]);

        Response::json([
            'approved'          => true,
            'message'           => 'Request approved and cryptographically signed via FIDO2!',
            'approval_id'       => $approvalId,
            'summary'           => $summary,
            'payload_hash'      => $verified['payload_hash'],
            'signed_by_passkey' => $verified['passkey_name'],
            'user_verified'     => $verified['user_verified'],
            'transaction'       => $canonicalTx,
            'approved_at'       => $now->toDateTime()->format(DATE_ATOM),
        ], 200);
    }

    /**
     * GET /approvals (List user's FIDO2-signed approval receipts)
     */
    public static function list(array $user): void
    {
        $limit = min(max((int)($_GET['limit'] ?? 30), 1), 100);
        $cursor = Database::approvals()->find(
            ['user_id' => $user['sub']],
            ['sort' => ['approved_at' => -1], 'limit' => $limit]
        );

        $items = [];
        foreach ($cursor as $doc) {
            $items[] = [
                'id'                => (string)$doc['_id'],
                'status'            => (string)($doc['status'] ?? 'approved'),
                'summary'           => (string)($doc['summary'] ?? ''),
                'transaction'       => $doc['transaction'] ?? [],
                'payload_hash'      => (string)($doc['payload_hash'] ?? ''),
                'signed_by_passkey' => (string)($doc['passkey_name'] ?? 'FIDO2 Device'),
                'user_verified'     => !empty($doc['user_verified']),
                'ip'                => (string)($doc['ip'] ?? ''),
                'approved_at'       => isset($doc['approved_at']) ? $doc['approved_at']->toDateTime()->format(DATE_ATOM) : null,
            ];
        }

        Response::json(['data' => $items, 'count' => count($items)]);
    }
}
