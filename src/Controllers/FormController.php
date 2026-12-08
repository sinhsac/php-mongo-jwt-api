<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Database;
use App\Response;
use App\Security\ClientIp;
use App\Security\InputSanitizer;
use App\Security\RateLimiter;
use App\Security\SpamGuard;
use App\Services\QuotaService;
use App\Services\SchemaValidator;
use App\Services\WebhookService;
use MongoDB\BSON\UTCDateTime;

/**
 * Public Hosted Forms (/f/{slug}) auto-generated from Schema definitions.
 * Protected by the same 5-layer anti-spam engine (SVG CAPTCHA + PoW + Honeypot + Rate Limit)
 * and automatically triggers owner Webhooks / Telegram Bot alerts!
 */
class FormController
{
    private static function findActiveForm(string $slug): array
    {
        $slug = strtolower(trim($slug));
        if (!preg_match('/^[a-z0-9][a-z0-9\-]{2,47}$/', $slug)) {
            Response::error('Form not found', 404);
        }

        $doc = Database::schemas()->findOne([
            'form_slug'    => $slug,
            'form_enabled' => true,
        ]);
        if ($doc) {
            $owner = AuthController::getLiveUserStatus((string)$doc['user_id']);
            if (!$owner || ($owner['status'] ?? 'active') !== 'active') {
                Response::error('Form not found or currently disabled', 404);
            }
        }
        if (!$doc) {
            Response::error('Form not found or currently disabled', 404);
        }
        return $doc;
    }

    /**
     * GET /public/forms/{slug}
     * Returns public form metadata, input fields, and a single-use anti-spam challenge.
     */
    public static function getConfig(string $slug): void
    {
        $ip = ClientIp::get();
        RateLimiter::enforce('form_view', $ip, 30, 300, $ip);

        $doc = self::findActiveForm($slug);
        $schemaObj = is_array($doc['schema'] ?? null) ? $doc['schema'] : [];
        $props = is_array($schemaObj['properties'] ?? null) ? $schemaObj['properties'] : [];
        $required = is_array($schemaObj['required'] ?? null) ? $schemaObj['required'] : [];

        $fields = [];
        foreach ($props as $name => $rules) {
            if (!is_array($rules)) continue;
            $type = is_array($rules['type'] ?? null) ? (string)$rules['type'][0] : (string)($rules['type'] ?? 'string');
            if (!in_array($type, ['string', 'number', 'integer', 'boolean'], true)) {
                continue;
            }
            $fields[] = [
                'name'     => (string)$name,
                'label'    => ucwords(str_replace(['_', '-'], ' ', (string)$name)),
                'type'     => $type,
                'format'   => (string)($rules['format'] ?? ''),
                'required' => in_array($name, $required, true),
                'enum'     => is_array($rules['enum'] ?? null) ? $rules['enum'] : null,
            ];
        }

        // Fallback default contact fields if schema has no properties defined yet
        if (empty($fields)) {
            $fields = [
                ['name' => 'full_name', 'label' => 'Họ và tên', 'type' => 'string', 'format' => '', 'required' => true, 'enum' => null],
                ['name' => 'email', 'label' => 'Email', 'type' => 'string', 'format' => 'email', 'required' => true, 'enum' => null],
                ['name' => 'message', 'label' => 'Nội dung', 'type' => 'string', 'format' => 'textarea', 'required' => true, 'enum' => null],
            ];
        }

        $challenge = SpamGuard::issueChallenge($ip, 'form:' . $slug);
        QuotaService::recordAndEnforcePublicRequest((string)$doc['user_id'], 1, false);

        Response::json([
            'slug'            => (string)$doc['form_slug'],
            'schema'          => (string)$doc['name'],
            'title'           => (string)($doc['form_title'] ?: ucfirst((string)$doc['name'])),
            'description'     => $doc['form_description'] ?? $doc['description'] ?? null,
            'success_message' => (string)($doc['form_success_message'] ?: 'Cảm ơn bạn! Thông tin của bạn đã được ghi nhận thành công.'),
            'fields'          => $fields,
            'challenge'       => [
                'challenge_id'    => $challenge['challenge_id'],
                'challenge_token' => $challenge['challenge_token'],
                'pow_salt'        => $challenge['pow_salt'],
                'pow_difficulty'  => $challenge['pow_difficulty'],
                'captcha_enabled' => $challenge['captcha_enabled'],
                'captcha_svg'     => $challenge['captcha_svg'],
            ],
        ]);
    }

    /**
     * POST /public/forms/{slug}
     * Validates anti-spam challenge, schema rules, quota, saves document, and triggers webhooks/Telegram.
     */
    public static function submit(string $slug, array $body): void
    {
        $ip = ClientIp::get();
        RateLimiter::enforce('form_submit', $ip, 10, 600, $ip);

        $doc = self::findActiveForm($slug);

        // Verify Honeypot + Scope-Bound GD PNG CAPTCHA + SHA-256 PoW + Min Fill Time
        SpamGuard::verifyBotChallenge($body, $ip, 'spam_form', 'form:' . $slug);

        $ownerId = (string)$doc['user_id'];
        $projectId = (string)($doc['project_id'] ?? ProjectController::DEFAULT_PROJECT);
        $schemaName = (string)$doc['name'];

        QuotaService::recordAndEnforcePublicRequest($ownerId, 1);
        QuotaService::enforceResourceQuota($ownerId, 'documents', 1);

        $rawData = $body['data'] ?? [];
        if (!is_array($rawData) || empty($rawData)) {
            Response::error('Form data is required', 400);
        }

        unset($rawData['_id'], $rawData['id'], $rawData['user_id'], $rawData['schema'], $rawData['project_id']);
        $cleanData = InputSanitizer::sanitizeDocument($rawData);

        // Always validate against the form's schema rules if defined
        if (is_array($doc['schema'] ?? null)) {
            $errors = SchemaValidator::validate($cleanData, $doc['schema']);
            if (!empty($errors)) {
                Response::error('Please check your form inputs.', 422, ['validation_errors' => $errors]);
            }
        }

        $cleanData['_meta'] = [
            'form_slug' => $slug,
            'ip'        => $ip,
            'ua'        => isset($_SERVER['HTTP_USER_AGENT']) ? mb_substr((string)$_SERVER['HTTP_USER_AGENT'], 0, 256) : null,
        ];

        $insertDoc = [
            'user_id'    => $ownerId,
            'project_id' => $projectId,
            'schema'     => $schemaName,
            'source'     => 'hosted_form',
            'data'       => $cleanData,
            'created_at' => new UTCDateTime(),
            'updated_at' => new UTCDateTime(),
        ];

        $expiresAt = SchemaValidator::getExpiresAt($ownerId, $schemaName, $projectId);
        if ($expiresAt !== null) {
            $insertDoc['expires_at'] = $expiresAt;
        }

        $res = Database::documents()->insertOne($insertDoc);
        $insertedId = (string)$res->getInsertedId();
        QuotaService::adjustResourceCount($ownerId, 'documents', 1);

        WebhookService::dispatchDocumentEvent(
            $ownerId,
            'document.created',
            $schemaName,
            $insertedId,
            $cleanData,
            'hosted_form',
            $projectId
        );

        Response::json([
            'ok'      => true,
            'id'      => $insertedId,
            'message' => (string)($doc['form_success_message'] ?: 'Cảm ơn bạn! Thông tin của bạn đã được ghi nhận thành công.'),
        ], 201);
    }
}
