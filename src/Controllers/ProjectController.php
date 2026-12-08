<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Database;
use App\Response;
use App\Services\QuotaService;
use MongoDB\BSON\UTCDateTime;

/**
 * Multi-Project / Workspace management.
 * Every user has an implicit 'default' workspace for 100% backward compatibility.
 * Clients select a workspace via header `X-Project-Id` or query `?project=`.
 */
class ProjectController
{
    public const DEFAULT_PROJECT = 'default';

    private const CACHE_TTL = 30;

    private static function cacheFile(string $userId): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/cache/projects';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir . '/' . hash('sha256', $userId) . '.json';
    }

    public static function invalidateUserProjectsCache(string $userId): void
    {
        $f = self::cacheFile($userId);
        if (file_exists($f)) {
            @unlink($f);
        }
    }

    private static function getUserProjectSlugs(string $userId): array
    {
        $file = self::cacheFile($userId);
        if (file_exists($file)) {
            $mt = @filemtime($file);
            if ($mt !== false && (time() - $mt) < self::CACHE_TTL) {
                $cached = json_decode((string)@file_get_contents($file), true);
                if (is_array($cached)) {
                    return $cached;
                }
            }
        }

        $slugs = [self::DEFAULT_PROJECT];
        try {
            $cursor = Database::projects()->find(['user_id' => $userId], ['projection' => ['slug' => 1]]);
            foreach ($cursor as $doc) {
                if (!empty($doc['slug'])) {
                    $slugs[] = (string)$doc['slug'];
                }
            }
        } catch (\Throwable $e) {
            // fail gracefully to default
        }

        @file_put_contents($file, json_encode($slugs), LOCK_EX);
        return $slugs;
    }

    /**
     * Resolve active project slug from request header or query parameter.
     * When $userId is supplied, verifies the slug actually exists in the user's projects
     * (prevents phantom workspace quota bypass via arbitrary X-Project-Id values).
     */
    public static function resolveProjectId(?string $userId = null): string
    {
        $raw = $_SERVER['HTTP_X_PROJECT_ID'] ?? $_GET['project'] ?? self::DEFAULT_PROJECT;
        $slug = strtolower(trim((string)$raw));
        if ($slug === '' || $slug === self::DEFAULT_PROJECT) {
            return self::DEFAULT_PROJECT;
        }
        if (!preg_match('/^[a-z0-9][a-z0-9_-]{0,31}$/', $slug)) {
            return self::DEFAULT_PROJECT;
        }
        if ($userId !== null) {
            $allowed = self::getUserProjectSlugs($userId);
            if (!in_array($slug, $allowed, true)) {
                Response::error("Project workspace '{$slug}' does not exist. Create it via POST /projects first.", 404);
            }
        }
        return $slug;
    }

    /**
     * Build a MongoDB filter fragment matching a project_id.
     * For 'default', also matches legacy documents that predate project_id.
     */
    public static function projectFilter(string $projectId): array
    {
        if ($projectId === self::DEFAULT_PROJECT) {
            return [
                '$or' => [
                    ['project_id' => self::DEFAULT_PROJECT],
                    ['project_id' => ['$exists' => false]],
                    ['project_id' => null],
                ],
            ];
        }
        return ['project_id' => $projectId];
    }

    public static function list(array $user): void
    {
        $projects = [
            [
                'slug'        => self::DEFAULT_PROJECT,
                'name'        => 'Default Workspace',
                'description' => 'Không gian làm việc mặc định',
                'is_default'  => true,
                'created_at'  => null,
            ],
        ];

        $cursor = Database::projects()->find(
            ['user_id' => $user['sub']],
            ['sort' => ['created_at' => 1]]
        );

        foreach ($cursor as $doc) {
            $projects[] = [
                'id'          => (string)$doc['_id'],
                'slug'        => (string)$doc['slug'],
                'name'        => (string)$doc['name'],
                'description' => $doc['description'] ?? null,
                'is_default'  => false,
                'created_at'  => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
            ];
        }

        Response::json(['data' => $projects, 'count' => count($projects)]);
    }

    public static function create(array $user, array $body): void
    {
        QuotaService::enforceResourceQuota($user['sub'], 'projects', 1, $user['role'] ?? null);

        $name = trim((string)($body['name'] ?? ''));
        $slug = strtolower(trim((string)($body['slug'] ?? '')));
        $desc = isset($body['description']) ? mb_substr(trim((string)$body['description']), 0, 240) : null;

        if ($name === '' || mb_strlen($name) > 60) {
            Response::error('Project name is required (max 60 chars)', 400);
        }

        if ($slug === '') {
            $slug = strtolower(preg_replace('/[^a-zA-Z0-9]+/', '-', $name) ?? '');
            $slug = trim($slug, '-');
            if ($slug === '' || strlen($slug) < 2) {
                $slug = 'proj-' . bin2hex(random_bytes(3));
            }
            $slug = substr($slug, 0, 32);
        }

        if ($slug === self::DEFAULT_PROJECT || !preg_match('/^[a-z0-9][a-z0-9_-]{1,31}$/', $slug)) {
            Response::error('Invalid project slug (2-32 chars of lowercase letters, numbers, -, _)', 400);
        }

        $exists = Database::projects()->findOne(['user_id' => $user['sub'], 'slug' => $slug]);
        if ($exists) {
            Response::error('Project slug already exists', 409);
        }

        $doc = [
            'user_id'     => $user['sub'],
            'slug'        => $slug,
            'name'        => $name,
            'description' => $desc !== '' ? $desc : null,
            'created_at'  => new UTCDateTime(),
        ];

        $res = Database::projects()->insertOne($doc);
        self::invalidateUserProjectsCache($user['sub']);
        QuotaService::adjustResourceCount($user['sub'], 'projects', 1);

        Response::json([
            'message' => 'Project created',
            'data'    => [
                'id'          => (string)$res->getInsertedId(),
                'slug'        => $slug,
                'name'        => $name,
                'description' => $doc['description'],
                'is_default'  => false,
                'created_at'  => gmdate('c'),
            ],
        ], 201);
    }

    public static function delete(array $user, string $slug): void
    {
        $slug = strtolower(trim($slug));
        if ($slug === self::DEFAULT_PROJECT) {
            Response::error('Cannot delete the default workspace', 400);
        }

        $res = Database::projects()->deleteOne(['user_id' => $user['sub'], 'slug' => $slug]);
        if ($res->getDeletedCount() === 0) {
            Response::error('Project not found', 404);
        }

        // Clean up project-scoped resources & invalidate caches
        ApiKeyController::invalidateUserKeysCache($user['sub'], $slug);
        Database::apiKeys()->deleteMany(['user_id' => $user['sub'], 'project_id' => $slug]);
        Database::schemas()->deleteMany(['user_id' => $user['sub'], 'project_id' => $slug]);
        Database::documents()->deleteMany(['user_id' => $user['sub'], 'project_id' => $slug]);
        Database::webhooks()->deleteMany(['user_id' => $user['sub'], 'project_id' => $slug]);
        self::invalidateUserProjectsCache($user['sub']);
        QuotaService::invalidateResourceCounts($user['sub']);

        Response::json(['message' => 'Project and its resources deleted']);
    }
}
