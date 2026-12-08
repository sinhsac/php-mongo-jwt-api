<?php
declare(strict_types=1);

namespace App\Services;

use App\Database;
use App\Response;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

/**
 * Dynamic SaaS Plans & Quotas Engine (Free / Pro / Business).
 * Admin can configure prices, descriptions, and quota limits at runtime (stored in MongoDB `settings`).
 * Public requests are counted locally per month for <1ms enforcement without hammering MongoDB Atlas.
 */
class QuotaService
{
    private const PLANS_CACHE_TTL = 15;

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

    private static function cacheDir(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/cache';
        if (!is_dir($dir)) {
            @mkdir($dir, 0777, true);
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
            @mkdir($dir, 0777, true);
        }
        return $dir;
    }

    private static function monthFile(string $userId): string
    {
        $ym = gmdate('Y-m');
        return self::usageDir() . '/' . $ym . '_' . hash('sha256', $userId) . '.cnt';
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

    public static function getMonthlyPublicRequests(string $userId): int
    {
        $file = self::monthFile($userId);
        if (!file_exists($file)) {
            return 0;
        }
        return (int)trim((string)@file_get_contents($file));
    }

    public static function recordAndEnforcePublicRequest(string $userId, int $count = 1): void
    {
        $plan = self::getUserPlan($userId);
        $limits = self::getPlanDefinition($plan);
        $max = (int)$limits['public_req_month'];

        $file = self::monthFile($userId);
        $fp = @fopen($file, 'c+');
        if ($fp === false) {
            return;
        }

        $exceeded = false;
        if (flock($fp, LOCK_EX)) {
            $current = (int)trim((string)stream_get_contents($fp));
            if (($current + $count) > $max) {
                $exceeded = true;
            } else {
                $next = $current + $count;
                ftruncate($fp, 0);
                rewind($fp);
                fwrite($fp, (string)$next);
                fflush($fp);
            }
            flock($fp, LOCK_UN);
        }
        fclose($fp);

        if ($exceeded) {
            Response::error(
                "Monthly public API quota ({$max}) exceeded for plan '{$limits['label']}'. Please upgrade your plan.",
                429,
                ['code' => 'QUOTA_EXCEEDED', 'plan' => $plan]
            );
        }
    }

    public static function enforceResourceQuota(string $userId, string $resource, int $adding = 1, ?string $role = null): void
    {
        if ($role === 'admin') {
            return;
        }
        $plan = self::getUserPlan($userId, $role);
        $limits = self::getPlanDefinition($plan);
        $max = (int)($limits[$resource] ?? PHP_INT_MAX);

        $current = match ($resource) {
            'documents' => Database::documents()->countDocuments(['user_id' => $userId]),
            'api_keys'  => Database::apiKeys()->countDocuments(['user_id' => $userId]),
            'schemas'   => Database::schemas()->countDocuments(['user_id' => $userId]),
            'webhooks'  => Database::webhooks()->countDocuments(['user_id' => $userId]),
            'projects'  => Database::projects()->countDocuments(['user_id' => $userId]) + 1,
            default     => 0,
        };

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

        $usage = [
            'documents'        => Database::documents()->countDocuments(['user_id' => $userId]),
            'api_keys'         => Database::apiKeys()->countDocuments(['user_id' => $userId]),
            'schemas'          => Database::schemas()->countDocuments(['user_id' => $userId]),
            'webhooks'         => Database::webhooks()->countDocuments(['user_id' => $userId]),
            'projects'         => Database::projects()->countDocuments(['user_id' => $userId]) + 1,
            'public_req_month' => self::getMonthlyPublicRequests($userId),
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
