<?php
declare(strict_types=1);

namespace App\Services;

use App\Database;
use App\Response;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

/**
 * Dynamic SaaS Plans & Quotas Engine (Free / Pro / Business).
 *
 * Atlas-Safe Design:
 * - Monthly request counters (public + private) are stored 100% locally in atomic locked files
 *   under storage/usage/ (<0.3ms, ZERO MongoDB Atlas reads/writes per request).
 * - Resource counts (documents, api_keys, schemas, webhooks, projects) are cached locally for 30s
 *   and adjusted in-place on writes, preventing countDocuments() storms against MongoDB Atlas.
 */
class QuotaService
{
    private const PLANS_CACHE_TTL = 15;
    private const COUNTS_CACHE_TTL = 30;

    public const PLANS = [
        'free' => [
            'id'               => 'free',
            'label'            => 'Free',
            'price_usd'        => 0,
            'price_vnd'        => 0,
            'description_vi'   => 'Phù hợp dự án cá nhân, thử nghiệm API & blog nhỏ.',
            'description_en'   => 'Ideal for personal projects, API prototyping & small blogs.',
            'highlighted'      => false,
            'documents'        => 5000,
            'api_keys'         => 5,
            'schemas'          => 8,
            'webhooks'         => 3,
            'projects'         => 2,
            'public_req_month' => 25000,
        ],
        'pro' => [
            'id'               => 'pro',
            'label'            => 'Pro',
            'price_usd'        => 9,
            'price_vnd'        => 199000,
            'description_vi'   => 'Dành cho website sản phẩm, Headless CMS & thu thập lead tự động.',
            'description_en'   => 'Built for production websites, Headless CMS & automated lead capture.',
            'highlighted'      => true,
            'documents'        => 100000,
            'api_keys'         => 30,
            'schemas'          => 50,
            'webhooks'         => 15,
            'projects'         => 10,
            'public_req_month' => 500000,
        ],
        'business' => [
            'id'               => 'business',
            'label'            => 'Business',
            'price_usd'        => 29,
            'price_vnd'        => 699000,
            'description_vi'   => 'Hạn mức lớn cho doanh nghiệp, agency đa dự án & lưu lượng cao.',
            'description_en'   => 'High-volume quotas for businesses, multi-project agencies & teams.',
            'highlighted'      => false,
            'documents'        => 1000000,
            'api_keys'         => 100,
            'schemas'          => 200,
            'webhooks'         => 50,
            'projects'         => 50,
            'public_req_month' => 5000000,
        ],
    ];

    public static function defaultPlans(): array
    {
        return self::PLANS;
    }

    private static function cacheDir(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/cache';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir;
    }

    private static function plansCacheFile(): string
    {
        return self::cacheDir() . '/plans.json';
    }

    private static function usageDir(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/usage';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir;
    }

    private static function legacyMonthFile(string $userId): string
    {
        $ym = gmdate('Y-m');
        return self::usageDir() . '/' . $ym . '_' . hash('sha256', $userId) . '.cnt';
    }

    private static function monthStatsFile(string $userId): string
    {
        $ym = gmdate('Y-m');
        return self::usageDir() . '/' . $ym . '_' . hash('sha256', $userId) . '.json';
    }

    private static function countsCacheFile(string $userId): string
    {
        return self::usageDir() . '/counts_' . hash('sha256', $userId) . '.json';
    }

    /**
     * Load all plans (merged with admin overrides from MongoDB `settings._id = 'plans'`).
     */
    public static function getAllPlans(): array
    {
        $cacheFile = self::plansCacheFile();
        if (file_exists($cacheFile)) {
            $mt = @filemtime($cacheFile);
            if ($mt !== false && (time() - $mt) < self::PLANS_CACHE_TTL) {
                $cached = json_decode((string)@file_get_contents($cacheFile), true);
                if (is_array($cached) && isset($cached['free'])) {
                    return $cached;
                }
            }
        }

        $plans = self::PLANS;
        try {
            $doc = Database::getDb()->selectCollection('settings')->findOne(['_id' => 'plans']);
            if (is_array($doc) && is_array($doc['plans'] ?? null)) {
                foreach (array_keys(self::PLANS) as $pid) {
                    if (is_array($doc['plans'][$pid] ?? null)) {
                        $plans[$pid] = array_merge($plans[$pid], $doc['plans'][$pid]);
                        $plans[$pid]['id'] = $pid;
                    }
                }
            }
        } catch (\Throwable $e) {
            // graceful fallback to defaults
        }

        @file_put_contents($cacheFile, json_encode($plans), LOCK_EX);
        return $plans;
    }

    /**
     * Admin update of plan pricing, descriptions, and quota limits.
     */
    public static function updatePlans(array $input): array
    {
        $current = self::getAllPlans();
        $updated = $current;

        foreach (array_keys(self::PLANS) as $pid) {
            if (!isset($input[$pid]) || !is_array($input[$pid])) {
                continue;
            }
            $row = $input[$pid];
            $p = $updated[$pid];

            if (isset($row['label'])) {
                $lbl = trim((string)$row['label']);
                if ($lbl !== '') $p['label'] = mb_substr($lbl, 0, 40);
            }
            if (array_key_exists('price_usd', $row)) {
                $p['price_usd'] = max(0, min(99999, (int)$row['price_usd']));
            }
            if (array_key_exists('price_vnd', $row)) {
                $p['price_vnd'] = max(0, min(999999999, (int)$row['price_vnd']));
            }
            if (array_key_exists('description_vi', $row)) {
                $p['description_vi'] = mb_substr(trim((string)$row['description_vi']), 0, 220);
            }
            if (array_key_exists('description_en', $row)) {
                $p['description_en'] = mb_substr(trim((string)$row['description_en']), 0, 220);
            }
            if (array_key_exists('highlighted', $row)) {
                $p['highlighted'] = (bool)$row['highlighted'];
            }

            foreach (['documents', 'api_keys', 'schemas', 'webhooks', 'projects', 'public_req_month'] as $field) {
                if (array_key_exists($field, $row)) {
                    $p[$field] = max(1, min(100000000, (int)$row[$field]));
                }
            }

            $p['id'] = $pid;
            $updated[$pid] = $p;
        }

        Database::getDb()->selectCollection('settings')->updateOne(
            ['_id' => 'plans'],
            ['$set' => ['plans' => $updated, 'updated_at' => new UTCDateTime()]],
            ['upsert' => true]
        );

        @file_put_contents(self::plansCacheFile(), json_encode($updated), LOCK_EX);
        return $updated;
    }

    public static function getPlanDefinition(string $plan): array
    {
        $all = self::getAllPlans();
        return $all[$plan] ?? $all['free'];
    }

    public static function getUserPlan(string $userId, ?string $role = null): string
    {
        if ($role === 'admin') {
            return 'business';
        }
        $cacheFile = self::usageDir() . '/plan_' . hash('sha256', $userId) . '.txt';
        if (file_exists($cacheFile)) {
            $mt = @filemtime($cacheFile);
            if ($mt !== false && (time() - $mt) < 30) {
                $p = trim((string)@file_get_contents($cacheFile));
                if (isset(self::PLANS[$p])) {
                    return $p;
                }
            }
        }

        try {
            $doc = Database::users()->findOne(
                ['_id' => new ObjectId($userId)],
                ['projection' => ['plan' => 1, 'role' => 1]]
            );
            if ($doc) {
                $p = (($doc['role'] ?? 'user') === 'admin')
                    ? 'business'
                    : (string)($doc['plan'] ?? 'free');
                if (!isset(self::PLANS[$p])) {
                    $p = 'free';
                }
                @file_put_contents($cacheFile, $p, LOCK_EX);
                return $p;
            }
        } catch (\Throwable $e) {
            // fallback
        }
        return 'free';
    }

    public static function invalidatePlanCache(string $userId): void
    {
        $f = self::usageDir() . '/plan_' . hash('sha256', $userId) . '.txt';
        if (file_exists($f)) {
            @unlink($f);
        }
    }

    /**
     * Read monthly local request counters (0 MongoDB queries).
     *
     * @return array{public:int, private:int, total:int}
     */
    public static function getMonthlyRequests(string $userId): array
    {
        $file = self::monthStatsFile($userId);
        $public = 0;
        $private = 0;

        if (file_exists($file)) {
            $data = json_decode((string)@file_get_contents($file), true);
            if (is_array($data)) {
                $public = max(0, (int)($data['public'] ?? 0));
                $private = max(0, (int)($data['private'] ?? 0));
                return ['public' => $public, 'private' => $private, 'total' => $public + $private];
            }
        }

        $legacy = self::legacyMonthFile($userId);
        if (file_exists($legacy)) {
            $public = max(0, (int)trim((string)@file_get_contents($legacy)));
        }

        return ['public' => $public, 'private' => $private, 'total' => $public + $private];
    }

    public static function getMonthlyPublicRequests(string $userId): int
    {
        return self::getMonthlyRequests($userId)['public'];
    }

    /**
     * Atomically increment local monthly request counter (0 MongoDB writes).
     * Non-blocking fallback protects PHP workers under heavy concurrency.
     */
    private static function incrementMonthlyCounter(
        string $userId,
        string $bucket,
        int $count,
        ?int $enforceLimit = null
    ): bool {
        if ($count <= 0) {
            return true;
        }

        $file = self::monthStatsFile($userId);
        $isNew = !file_exists($file);
        $fp = @fopen($file, 'c+');
        if ($fp === false) {
            // Never crash or block the request if local disk is unwritable
            return true;
        }

        $allowed = true;
        // Acquire lock safely (short non-blocking retry for private counters, blocking for enforced public quota)
        $locked = false;
        if ($enforceLimit !== null) {
            $locked = flock($fp, LOCK_EX);
        } else {
            for ($i = 0; $i < 3; $i++) {
                if (flock($fp, LOCK_EX | LOCK_NB)) {
                    $locked = true;
                    break;
                }
                usleep(2000);
            }
        }

        if ($locked) {
            rewind($fp);
            $raw = (string)stream_get_contents($fp);
            $data = json_decode($raw, true);
            if (!is_array($data)) {
                $legacyCount = 0;
                $legacy = self::legacyMonthFile($userId);
                if (file_exists($legacy)) {
                    $legacyCount = max(0, (int)trim((string)@file_get_contents($legacy)));
                }
                $data = ['public' => $legacyCount, 'private' => 0];
            }

            $current = max(0, (int)($data[$bucket] ?? 0));
            if ($enforceLimit !== null && ($current + $count) > $enforceLimit) {
                $allowed = false;
            } else {
                $data[$bucket] = $current + $count;
                $data['updated_at'] = time();
                ftruncate($fp, 0);
                rewind($fp);
                fwrite($fp, json_encode($data));
                fflush($fp);
            }
            flock($fp, LOCK_UN);
        }
        fclose($fp);

        if ($isNew) {
            @chmod($file, 0640);
        }

        return $allowed;
    }

    public static function recordAndEnforcePublicRequest(string $userId, int $count = 1, bool $enforce = true): void
    {
        $plan = self::getUserPlan($userId);
        $limits = self::getPlanDefinition($plan);
        $max = (int)$limits['public_req_month'];

        $ok = self::incrementMonthlyCounter($userId, 'public', $count, $enforce ? $max : null);
        if (!$ok) {
            Response::error(
                "Monthly public API quota ({$max}) exceeded for plan '{$limits['label']}'. Please upgrade your plan.",
                429,
                ['code' => 'QUOTA_EXCEEDED', 'plan' => $plan]
            );
        }
    }

    /**
     * Track authenticated JWT API requests locally (0 MongoDB calls, never blocks).
     */
    public static function recordPrivateRequest(string $userId, int $count = 1): void
    {
        self::incrementMonthlyCounter($userId, 'private', $count, null);
    }

    /**
     * Get per-user resource counts with a 30s local cache to prevent MongoDB Atlas countDocuments() storms.
     *
     * @return array{documents:int, api_keys:int, schemas:int, webhooks:int, projects:int}
     */
    public static function getResourceCounts(string $userId, bool $forceRefresh = false): array
    {
        $file = self::countsCacheFile($userId);
        if (!$forceRefresh && file_exists($file)) {
            $mt = @filemtime($file);
            if ($mt !== false && (time() - $mt) < self::COUNTS_CACHE_TTL) {
                $cached = json_decode((string)@file_get_contents($file), true);
                if (is_array($cached) && isset($cached['documents'])) {
                    return [
                        'documents' => max(0, (int)$cached['documents']),
                        'api_keys'  => max(0, (int)($cached['api_keys'] ?? 0)),
                        'schemas'   => max(0, (int)($cached['schemas'] ?? 0)),
                        'webhooks'  => max(0, (int)($cached['webhooks'] ?? 0)),
                        'projects'  => max(1, (int)($cached['projects'] ?? 1)),
                    ];
                }
            }
        }

        $counts = [
            'documents' => Database::documents()->countDocuments(['user_id' => $userId]),
            'api_keys'  => Database::apiKeys()->countDocuments(['user_id' => $userId]),
            'schemas'   => Database::schemas()->countDocuments(['user_id' => $userId]),
            'webhooks'  => Database::webhooks()->countDocuments(['user_id' => $userId]),
            'projects'  => Database::projects()->countDocuments(['user_id' => $userId]) + 1,
        ];

        @file_put_contents($file, json_encode($counts), LOCK_EX);
        @chmod($file, 0640);
        return $counts;
    }

    public static function invalidateResourceCounts(string $userId): void
    {
        $file = self::countsCacheFile($userId);
        if (file_exists($file)) {
            @unlink($file);
        }
    }

    /**
     * Adjust a cached resource count in-place after insert/delete (0 MongoDB queries).
     */
    public static function adjustResourceCount(string $userId, string $resource, int $delta): void
    {
        $file = self::countsCacheFile($userId);
        if (!file_exists($file)) {
            return;
        }
        $fp = @fopen($file, 'r+');
        if ($fp === false) {
            return;
        }
        if (flock($fp, LOCK_EX | LOCK_NB)) {
            rewind($fp);
            $data = json_decode((string)stream_get_contents($fp), true);
            if (is_array($data) && isset($data[$resource])) {
                $minVal = $resource === 'projects' ? 1 : 0;
                $data[$resource] = max($minVal, (int)$data[$resource] + $delta);
                ftruncate($fp, 0);
                rewind($fp);
                fwrite($fp, json_encode($data));
                fflush($fp);
            }
            flock($fp, LOCK_UN);
        }
        fclose($fp);
    }

    public static function enforceResourceQuota(string $userId, string $resource, int $adding = 1, ?string $role = null): void
    {
        if ($role === 'admin') {
            return;
        }
        $plan = self::getUserPlan($userId, $role);
        $limits = self::getPlanDefinition($plan);
        $max = (int)($limits[$resource] ?? PHP_INT_MAX);

        $counts = self::getResourceCounts($userId);
        $current = (int)($counts[$resource] ?? 0);

        if (($current + $adding) > $max) {
            Response::error(
                "Quota limit reached: {$resource} ({$current}/{$max}) on plan '{$limits['label']}'. Upgrade plan to increase limits.",
                403,
                ['code' => 'QUOTA_EXCEEDED', 'resource' => $resource, 'limit' => $max, 'plan' => $plan]
            );
        }
    }

    public static function getUsageSummary(string $userId, ?string $role = null): array
    {
        $plan = self::getUserPlan($userId, $role);
        $limits = self::getPlanDefinition($plan);
        $counts = self::getResourceCounts($userId);
        $reqs = self::getMonthlyRequests($userId);

        $usage = [
            'documents'         => $counts['documents'],
            'api_keys'          => $counts['api_keys'],
            'schemas'           => $counts['schemas'],
            'webhooks'          => $counts['webhooks'],
            'projects'          => $counts['projects'],
            'public_req_month'  => $reqs['public'],
            'private_req_month' => $reqs['private'],
            'total_req_month'   => $reqs['total'],
        ];

        return [
            'plan'   => $plan,
            'label'  => $limits['label'],
            'limits' => [
                'documents'        => $limits['documents'],
                'api_keys'         => $limits['api_keys'],
                'schemas'          => $limits['schemas'],
                'webhooks'         => $limits['webhooks'],
                'projects'         => $limits['projects'],
                'public_req_month' => $limits['public_req_month'],
            ],
            'usage' => $usage,
        ];
    }
}
