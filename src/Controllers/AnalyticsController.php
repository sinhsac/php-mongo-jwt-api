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
    public static function overview(array $user): void
    {
        $days = min(max((int)($_GET['days'] ?? 7), 7), 30);
        $isGlobal = (($user['role'] ?? 'user') === 'admin') && (($_GET['scope'] ?? '') === 'all');

        $startTs = strtotime(gmdate('Y-m-d 00:00:00') . ' -' . ($days - 1) . ' days');
        $startUtc = new UTCDateTime($startTs * 1000);

        $projectId = ProjectController::resolveProjectId($user['sub']);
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
        ]);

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
        ]);

        $topSchemas = [];
        foreach ($topCursor as $row) {
            $topSchemas[] = [
                'name'  => (string)$row['_id'],
                'count' => (int)$row['count'],
            ];
        }

        Response::json([
            'days'          => $days,
            'scope'         => $isGlobal ? 'all' : 'user',
            'period_total'  => $periodTotal,
            'period_public' => $periodPublic,
            'series'        => $series,
            'top_schemas'   => $topSchemas,
        ]);
    }
}
