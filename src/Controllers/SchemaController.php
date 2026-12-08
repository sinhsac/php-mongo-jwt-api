<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Database;
use App\Response;
use App\Security\InputSanitizer;
use App\Services\QuotaService;
use App\Services\SchemaValidator;
use MongoDB\BSON\UTCDateTime;

class SchemaController
{
    private static function validateName(string $name): void
    {
        if (!preg_match('/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/', $name)) {
            Response::error('Invalid schema name. Must start with letter, 1-64 chars of [a-zA-Z0-9_-]', 400);
        }
    }

    private static function validateFormSlug(?string $slug, ?string $excludeSchemaId = null): ?string
    {
        if ($slug === null || trim($slug) === '') {
            return null;
        }
        $slug = strtolower(trim($slug));
        if (!preg_match('/^[a-z0-9][a-z0-9\-]{2,47}$/', $slug)) {
            Response::error('Form slug must be 3-48 chars of lowercase letters, numbers, and hyphens', 400);
        }

        $filter = ['form_slug' => $slug];
        if ($excludeSchemaId !== null) {
            $filter['_id'] = ['$ne' => new \MongoDB\BSON\ObjectId($excludeSchemaId)];
        }
        if (Database::schemas()->findOne($filter)) {
            Response::error("Hosted form URL slug '{$slug}' is already taken. Please choose another.", 409);
        }
        return $slug;
    }

    public static function list(array $user): void
    {
        $projectId = ProjectController::resolveProjectId($user['sub']);
        $filter = array_merge(['user_id' => $user['sub']], ProjectController::projectFilter($projectId));

        $cursor = Database::schemas()->find($filter, ['sort' => ['name' => 1]]);
        $data = [];
        foreach ($cursor as $doc) {
            $data[] = self::format($doc);
        }
        Response::json(['data' => $data, 'count' => count($data)]);
    }

    public static function create(array $user, array $body): void
    {
        QuotaService::enforceResourceQuota($user['sub'], 'schemas', 1, $user['role'] ?? null);

        $projectId = ProjectController::resolveProjectId($user['sub']);
        $name = trim((string)($body['name'] ?? ''));
        self::validateName($name);

        $existsFilter = array_merge(
            ['user_id' => $user['sub'], 'name' => $name],
            ProjectController::projectFilter($projectId)
        );
        if (Database::schemas()->findOne($existsFilter)) {
            Response::error('Schema name already exists in this project', 409);
        }

        $description = isset($body['description']) ? mb_substr(trim((string)$body['description']), 0, 500) : null;
        $schemaObj = isset($body['schema']) && is_array($body['schema'])
            ? InputSanitizer::sanitizeDocument($body['schema'])
            : null;
        $enforce = (bool)($body['enforce_validation'] ?? false);
        $ttlDays = max(0, min(3650, (int)($body['ttl_days'] ?? 0)));

        $formEnabled = (bool)($body['form_enabled'] ?? false);
        $rawSlug = isset($body['form_slug']) ? trim((string)$body['form_slug']) : '';
        if ($formEnabled && $rawSlug === '') {
            $rawSlug = strtolower(preg_replace('/[^a-zA-Z0-9]+/', '-', $name) ?? 'form') . '-' . bin2hex(random_bytes(3));
        }
        $formSlug = $rawSlug !== '' ? self::validateFormSlug($rawSlug) : null;

        $doc = [
            'user_id'              => $user['sub'],
            'project_id'           => $projectId,
            'name'                 => $name,
            'description'          => $description !== '' ? $description : null,
            'schema'               => $schemaObj,
            'enforce_validation'   => $enforce,
            'ttl_days'             => $ttlDays,
            'form_enabled'         => $formEnabled,
            'form_slug'            => $formSlug,
            'form_title'           => isset($body['form_title']) ? mb_substr(trim((string)$body['form_title']), 0, 120) : null,
            'form_description'     => isset($body['form_description']) ? mb_substr(trim((string)$body['form_description']), 0, 400) : null,
            'form_success_message' => isset($body['form_success_message']) ? mb_substr(trim((string)$body['form_success_message']), 0, 300) : null,
            'created_at'           => new UTCDateTime(),
            'updated_at'           => new UTCDateTime(),
        ];

        $result = Database::schemas()->insertOne($doc);
        $doc['_id'] = $result->getInsertedId();
        SchemaValidator::invalidate($user['sub'], $name, $projectId);
        QuotaService::adjustResourceCount($user['sub'], 'schemas', 1);

        Response::json([
            'message' => 'Schema created',
            'data'    => self::format($doc),
        ], 201);
    }

    public static function get(array $user, string $name): void
    {
        self::validateName($name);
        $projectId = ProjectController::resolveProjectId($user['sub']);
        $filter = array_merge(['user_id' => $user['sub'], 'name' => $name], ProjectController::projectFilter($projectId));

        $doc = Database::schemas()->findOne($filter);
        if (!$doc) {
            Response::error('Schema not found', 404);
        }
        Response::json(['data' => self::format($doc)]);
    }

    public static function update(array $user, string $name, array $body): void
    {
        self::validateName($name);
        $projectId = ProjectController::resolveProjectId($user['sub']);
        $filter = array_merge(['user_id' => $user['sub'], 'name' => $name], ProjectController::projectFilter($projectId));

        $existing = Database::schemas()->findOne($filter);
        if (!$existing) {
            Response::error('Schema not found', 404);
        }

        $update = ['updated_at' => new UTCDateTime()];
        if (array_key_exists('description', $body)) {
            $desc = $body['description'] !== null ? mb_substr(trim((string)$body['description']), 0, 500) : null;
            $update['description'] = $desc !== '' ? $desc : null;
        }
        if (array_key_exists('schema', $body)) {
            $update['schema'] = is_array($body['schema'])
                ? InputSanitizer::sanitizeDocument($body['schema'])
                : null;
        }
        if (array_key_exists('enforce_validation', $body)) {
            $update['enforce_validation'] = (bool)$body['enforce_validation'];
        }
        if (array_key_exists('ttl_days', $body)) {
            $update['ttl_days'] = max(0, min(3650, (int)$body['ttl_days']));
        }
        if (array_key_exists('form_enabled', $body)) {
            $update['form_enabled'] = (bool)$body['form_enabled'];
        }
        if (array_key_exists('form_slug', $body)) {
            $rawSlug = trim((string)($body['form_slug'] ?? ''));
            $update['form_slug'] = $rawSlug !== '' ? self::validateFormSlug($rawSlug, (string)$existing['_id']) : null;
        } elseif (!empty($update['form_enabled']) && empty($existing['form_slug'])) {
            $autoSlug = strtolower(preg_replace('/[^a-zA-Z0-9]+/', '-', $name) ?? 'form') . '-' . bin2hex(random_bytes(3));
            $update['form_slug'] = self::validateFormSlug($autoSlug, (string)$existing['_id']);
        }
        if (array_key_exists('form_title', $body)) {
            $update['form_title'] = $body['form_title'] ? mb_substr(trim((string)$body['form_title']), 0, 120) : null;
        }
        if (array_key_exists('form_description', $body)) {
            $update['form_description'] = $body['form_description'] ? mb_substr(trim((string)$body['form_description']), 0, 400) : null;
        }
        if (array_key_exists('form_success_message', $body)) {
            $update['form_success_message'] = $body['form_success_message'] ? mb_substr(trim((string)$body['form_success_message']), 0, 300) : null;
        }

        $result = Database::schemas()->findOneAndUpdate(
            ['_id' => $existing['_id']],
            ['$set' => $update],
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );

        SchemaValidator::invalidate($user['sub'], $name, $projectId);
        Response::json(['message' => 'Updated', 'data' => self::format($result)]);
    }

    public static function delete(array $user, string $name): void
    {
        self::validateName($name);
        $projectId = ProjectController::resolveProjectId($user['sub']);
        $filter = array_merge(['user_id' => $user['sub'], 'name' => $name], ProjectController::projectFilter($projectId));

        $result = Database::schemas()->deleteOne($filter);
        if ($result->getDeletedCount() === 0) {
            Response::error('Schema not found', 404);
        }
        SchemaValidator::invalidate($user['sub'], $name, $projectId);
        QuotaService::adjustResourceCount($user['sub'], 'schemas', -1);
        Response::json(['message' => 'Schema deleted']);
    }

    private static function format(array $doc): array
    {
        return [
            'id'                   => (string)$doc['_id'],
            'project_id'           => (string)($doc['project_id'] ?? ProjectController::DEFAULT_PROJECT),
            'name'                 => $doc['name'],
            'description'          => $doc['description'] ?? null,
            'schema'               => $doc['schema'] ?? null,
            'enforce_validation'   => (bool)($doc['enforce_validation'] ?? false),
            'ttl_days'             => (int)($doc['ttl_days'] ?? 0),
            'form_enabled'         => (bool)($doc['form_enabled'] ?? false),
            'form_slug'            => $doc['form_slug'] ?? null,
            'form_title'           => $doc['form_title'] ?? null,
            'form_description'     => $doc['form_description'] ?? null,
            'form_success_message' => $doc['form_success_message'] ?? null,
            'created_at'           => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
            'updated_at'           => isset($doc['updated_at']) ? $doc['updated_at']->toDateTime()->format(DATE_ATOM) : null,
        ];
    }
}
