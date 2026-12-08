<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Database;
use App\Response;
use MongoDB\BSON\UTCDateTime;

/**
 * Provides time-series ingestion analytics and top schema distribution
 * for Dashboard SVG charts.
 */
class AnalyticsController
{
    private const CACHE_TTL = 30;

    private static function cacheDir(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/cache/analytics';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir;
    }

    public static function overview(array $user): void
    {
        $days = min(max((int)($_GET['days'] ?? 7), 7), 30);
        $isGlobal = (($user['role'] ?? 'user') === 'admin') && (($_GET['scope'] ?? '') === 'all');

        $startTs = strtotime(gmdate('Y-m-d 00:00:00') . ' -' . ($days - 1) . ' days');
        $startUtc = new UTCDateTime($startTs * 1000);

        $projectId = ProjectController::resolveProjectId($user['sub']);

        // 30-second local cache prevents repeated full-collection MongoDB aggregations
        $cacheKey = hash('sha256', ($isGlobal ? 'global' : $user['sub']) . '|' . $projectId . '|' . $days);
        $cacheFile = self::cacheDir() . '/' . $cacheKey . '.json';
        if (file_exists($cacheFile)) {
            $mt = @filemtime($cacheFile);
            if ($mt !== false && (time() - $mt) < self::CACHE_TTL) {
                $cached = json_decode((string)@file_get_contents($cacheFile), true);
                if (is_array($cached)) {
                    Response::json($cached);
                }
            }
        }
        $match = ['created_at' => ['$gte' => $startUtc]];
        if (!$isGlobal) {
            $match = array_merge($match, ['user_id' => $user['sub']], ProjectController::projectFilter($projectId));
        }

        // Daily series grouped by YYYY-MM-DD + public/private split
        $dailyCursor = Database::documents()->aggregate([
            ['$match' => $match],
            ['$group' => [
                '_id' => [
                    '$dateToString' => ['format' => '%Y-%m-%d', 'date' => '$created_at'],
                ],
                'total' => ['$sum' => 1],
                'public' => [
                    '$sum' => [
                        '$cond' => [
                            ['$in' => ['$source', ['public_api', 'public_pixel', 'hosted_form', 'public_batch']]],
                            1,
                            0,
                        ],
                    ],
                ],
            ]],
            ['$sort' => ['_id' => 1]],
        ], ['maxTimeMS' => 3000]);

        $byDate = [];
        foreach ($dailyCursor as $row) {
            $d = (string)$row['_id'];
            $total = (int)$row['total'];
            $pub = (int)$row['public'];
            $byDate[$d] = [
                'date'    => $d,
                'label'   => substr($d, 5), // MM-DD
                'total'   => $total,
                'public'  => $pub,
                'private' => max(0, $total - $pub),
            ];
        }

        // Fill zero-count days so the chart always has contiguous points
        $series = [];
        $periodTotal = 0;
        $periodPublic = 0;
        for ($i = 0; $i < $days; $i++) {
            $d = gmdate('Y-m-d', $startTs + $i * 86400);
            $point = $byDate[$d] ?? [
                'date'    => $d,
                'label'   => substr($d, 5),
                'total'   => 0,
                'public'  => 0,
                'private' => 0,
            ];
            $periodTotal += $point['total'];
            $periodPublic += $point['public'];
            $series[] = $point;
        }

        // Top schemas distribution (all-time for the scope)
        $schemaMatch = $isGlobal ? [] : array_merge(['user_id' => $user['sub']], ProjectController::projectFilter($projectId));
        $topCursor = Database::documents()->aggregate([
            ['$match' => $schemaMatch],
            ['$group' => [
                '_id'   => '$schema',
                'count' => ['$sum' => 1],
            ]],
            ['$sort' => ['count' => -1]],
            ['$limit' => 6],
        ], ['maxTimeMS' => 3000]);

        $topSchemas = [];
        foreach ($topCursor as $row) {
            $topSchemas[] = [
                'name'  => (string)$row['_id'],
                'count' => (int)$row['count'],
            ];
        }

        $payload = [
            'days'          => $days,
            'scope'         => $isGlobal ? 'all' : 'user',
            'period_total'  => $periodTotal,
            'period_public' => $periodPublic,
            'series'        => $series,
            'top_schemas'   => $topSchemas,
        ];
        @file_put_contents($cacheFile, json_encode($payload), LOCK_EX);
        if (mt_rand(1, 100) === 1) {
            foreach ((@glob(self::cacheDir() . '/*.json') ?: []) as $f) {
                $mt = @filemtime($f);
                if ($mt !== false && $mt < (time() - 3600)) @unlink($f);
            }
        }

        Response::json($payload);
    }
}
