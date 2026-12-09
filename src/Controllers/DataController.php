<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Database;
use App\Response;
use App\Security\InputSanitizer;
use App\Services\QuotaService;
use App\Services\SchemaValidator;
use App\Services\WebhookService;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

class DataController
{
    private const DEFAULT_SEARCH_FIELDS = [
        'title', 'name', 'full_name', 'email', 'message', 'path', 'url', 'sku', 'description', 'status',
    ];

    private static function validateSchemaName(string $name): void
    {
        if (!preg_match('/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/', $name)) {
            Response::error('Invalid schema/collection name', 400);
        }
    }

    private static function formatDoc(array $doc, ?array $selectedFields = null): array
    {
        $data = is_array($doc['data'] ?? null) ? $doc['data'] : [];
        if ($selectedFields !== null && !empty($selectedFields)) {
            $filtered = [];
            foreach ($selectedFields as $f) {
                if (array_key_exists($f, $data)) {
                    $filtered[$f] = $data[$f];
                }
            }
            $data = $filtered;
        }

        return [
            'id'         => (string)$doc['_id'],
            'schema'     => $doc['schema'],
            'project_id' => (string)($doc['project_id'] ?? ProjectController::DEFAULT_PROJECT),
            'source'     => $doc['source'] ?? 'private_api',
            'data'       => empty($data) ? new \stdClass() : $data,
            'expires_at' => isset($doc['expires_at']) && $doc['expires_at'] instanceof UTCDateTime
                ? $doc['expires_at']->toDateTime()->format(DATE_ATOM)
                : null,
            'created_at' => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
            'updated_at' => isset($doc['updated_at']) ? $doc['updated_at']->toDateTime()->format(DATE_ATOM) : null,
        ];
    }

    /**
     * Parse optional `?fields=title,price,status` projection parameter.
     */
    public static function parseFieldsParam(?string $raw): ?array
    {
        if ($raw === null || trim($raw) === '') {
            return null;
        }
        $parts = array_map('trim', explode(',', $raw));
        $clean = [];
        foreach ($parts as $p) {
            if (preg_match('/^[a-zA-Z0-9_\-]{1,64}$/', $p)) {
                $clean[] = $p;
            }
            if (count($clean) >= 30) break;
        }
        return empty($clean) ? null : array_values(array_unique($clean));
    }

    /**
     * Check whether a field path targets `_meta` or any hidden/blocked field (prevents Blind Oracle exfiltration).
     */
    private static function isFieldBlocked(string $field, array $blockedFields): bool
    {
        $f = strtolower(trim($field));
        if ($f === '' || $f === '_meta' || str_starts_with($f, '_meta.')) {
            return true;
        }
        foreach ($blockedFields as $bf) {
            $bf = strtolower(trim((string)$bf));
            if ($bf !== '' && ($f === $bf || str_starts_with($f, $bf . '.'))) {
                return true;
            }
        }
        return false;
    }

    /**
     * Apply advanced safe querying (?filter=, ?q=, ?q_field=, ?from=, ?to=, ?range=)
     * to a base MongoDB filter. Shared by Private List & Public Read-Only List.
     * Enforces $blockedFields (e.g. API key hidden_fields) to prevent blind oracle leaks.
     */
    public static function applyAdvancedFilters(
        array $baseFilter,
        array $query,
        ?string $userId = null,
        ?string $schema = null,
        string $projectId = 'default',
        array $blockedFields = []
    ): array {
        $conditions = [$baseFilter];

        // 1. Scalar equality filter (?filter={"status":"paid"})
        if (!empty($query['filter']) && is_string($query['filter']) && strlen($query['filter']) <= 2048) {
            $extra = json_decode($query['filter'], true);
            if (is_array($extra)) {
                $san = InputSanitizer::sanitizeQueryFilter($extra);
                if (!empty($san)) {
                    $safeSan = [];
                    foreach ($san as $mongoKey => $val) {
                        $rawField = str_starts_with($mongoKey, 'data.') ? substr($mongoKey, 5) : $mongoKey;
                        if (!self::isFieldBlocked($rawField, $blockedFields)) {
                            $safeSan[$mongoKey] = $val;
                        }
                    }
                    if (!empty($safeSan)) {
                        $conditions[] = $safeSan;
                    }
                }
            }
        }

        // 2. Date range on created_at (?from=2026-12-01&to=2026-12-31)
        $createdRange = [];
        if (!empty($query['from']) && is_string($query['from'])) {
            $ts = strtotime($query['from']);
            if ($ts !== false) {
                $createdRange['$gte'] = new UTCDateTime($ts * 1000);
            }
        }
        if (!empty($query['to']) && is_string($query['to'])) {
            $rawTo = trim($query['to']);
            // If YYYY-MM-DD, include entire end day
            if (preg_match('/^\d{4}-\d{2}-\d{2}$/', $rawTo)) {
                $rawTo .= ' 23:59:59 UTC';
            }
            $ts = strtotime($rawTo);
            if ($ts !== false) {
                $createdRange['$lte'] = new UTCDateTime($ts * 1000);
            }
        }
        if (!empty($createdRange)) {
            $conditions[] = ['created_at' => $createdRange];
        }

        // 3. Safe numeric/string range filter (?range={"price":{"gte":100,"lte":500}})
        if (!empty($query['range']) && is_string($query['range']) && strlen($query['range']) <= 1024) {
            $rangeDecoded = json_decode($query['range'], true);
            if (is_array($rangeDecoded)) {
                $opMap = ['gte' => '$gte', 'lte' => '$lte', 'gt' => '$gt', 'lt' => '$lt'];
                $rangeCond = [];
                $fieldCount = 0;
                foreach ($rangeDecoded as $field => $ops) {
                    if ($fieldCount >= 6) break;
                    $field = (string)$field;
                    if (!preg_match('/^[a-zA-Z0-9_][a-zA-Z0-9_.\-]{0,63}$/', $field) || str_contains($field, '..') || !is_array($ops)) {
                        continue;
                    }
                    if (self::isFieldBlocked($field, $blockedFields)) {
                        continue;
                    }
                    $mongoOps = [];
                    foreach ($ops as $op => $val) {
                        if (!isset($opMap[$op])) continue;
                        if (is_int($val) || is_float($val) || (is_string($val) && strlen($val) <= 64)) {
                            $mongoOps[$opMap[$op]] = $val;
                        }
                    }
                    if (!empty($mongoOps)) {
                        $rangeCond['data.' . $field] = $mongoOps;
                        $fieldCount++;
                    }
                }
                if (!empty($rangeCond)) {
                    $conditions[] = $rangeCond;
                }
            }
        }

        // 4. Safe keyword search (?q=keyword&q_field=optional_field)
        if (!empty($query['q']) && is_string($query['q'])) {
            $safeRegex = InputSanitizer::escapeRegex($query['q'], 64);
            if ($safeRegex !== '') {
                $searchFields = [];
                if (!empty($query['q_field']) && is_string($query['q_field']) && preg_match('/^[a-zA-Z0-9_.\-]{1,64}$/', $query['q_field'])) {
                    if (!self::isFieldBlocked($query['q_field'], $blockedFields)) {
                        $searchFields = [$query['q_field']];
                    }
                } else {
                    // Use defined schema string properties if available + common fallback fields
                    if ($userId && $schema) {
                        $def = SchemaValidator::loadDefinition($userId, $schema, $projectId);
                        if (is_array($def['schema']['properties'] ?? null)) {
                            foreach ($def['schema']['properties'] as $propName => $propDef) {
                                $t = is_array($propDef['type'] ?? null) ? $propDef['type'][0] : ($propDef['type'] ?? 'string');
                                if ($t === 'string') {
                                    $searchFields[] = (string)$propName;
                                }
                            }
                        }
                    }
                    $searchFields = array_values(array_unique(array_merge($searchFields, self::DEFAULT_SEARCH_FIELDS)));
                    $searchFields = array_values(array_filter(
                        $searchFields,
                        fn(string $sf): bool => !self::isFieldBlocked($sf, $blockedFields)
                    ));
                    $searchFields = array_slice($searchFields, 0, 12);
                }

                if (!empty($searchFields)) {
                    $orClause = [];
                    foreach ($searchFields as $sf) {
                        $orClause[] = ['data.' . $sf => ['$regex' => $safeRegex, '$options' => 'i']];
                    }
                    $conditions[] = ['$or' => $orClause];
                }
            }
        }

        return count($conditions) === 1 ? $conditions[0] : ['$and' => $conditions];
    }

    public static function listSchemas(array $user): void
    {
        $projectId = ProjectController::resolveProjectId($user['sub']);
        $match = array_merge(['user_id' => $user['sub']], ProjectController::projectFilter($projectId));

        $pipeline = [
            ['$match' => $match],
            ['$group' => [
                '_id'     => '$schema',
                'count'   => ['$sum' => 1],
                'last_at' => ['$max' => '$created_at'],
            ]],
            ['$sort' => ['count' => -1, '_id' => 1]],
        ];

        $cursor = Database::documents()->aggregate($pipeline, ['maxTimeMS' => 3000]);
        $list = [];
        foreach ($cursor as $row) {
            $list[] = [
                'name'    => (string)$row['_id'],
                'count'   => (int)$row['count'],
                'last_at' => isset($row['last_at']) && $row['last_at'] instanceof UTCDateTime
                    ? $row['last_at']->toDateTime()->format(DATE_ATOM)
                    : null,
            ];
        }

        Response::json(['data' => $list, 'count' => count($list)]);
    }

    public static function userSummary(array $user): void
    {
        $uid = $user['sub'];
        $projectId = ProjectController::resolveProjectId($user['sub']);
        $pf = ProjectController::projectFilter($projectId);

        $keysCount     = Database::apiKeys()->countDocuments(array_merge(['user_id' => $uid], $pf));
        $activeKeys    = Database::apiKeys()->countDocuments(array_merge(['user_id' => $uid, 'enabled' => true], $pf));
        $schemasCount  = Database::schemas()->countDocuments(array_merge(['user_id' => $uid], $pf));
        $docsCount     = Database::documents()->countDocuments(array_merge(['user_id' => $uid], $pf));
        $webhooksCount = Database::webhooks()->countDocuments(array_merge(['user_id' => $uid], $pf));
        $publicHits    = Database::documents()->countDocuments(array_merge([
            'user_id' => $uid,
            'source'  => ['$in' => ['public_api', 'public_pixel', 'hosted_form', 'public_batch']],
        ], $pf));

        Response::json([
            'project_id'      => $projectId,
            'api_keys'        => $keysCount,
            'active_api_keys' => $activeKeys,
            'schemas'         => $schemasCount,
            'documents'       => $docsCount,
            'webhooks'        => $webhooksCount,
            'public_hits'     => $publicHits,
            'quota'           => QuotaService::getUsageSummary($uid, $user['role'] ?? null),
        ]);
    }

    /**
     * GET /events/recent?since=<iso>&schema=<opt>&limit=30
     * Powers the real-time Live Event Monitor in Dashboard.
     */
    public static function recentEvents(array $user): void
    {
        $projectId = ProjectController::resolveProjectId($user['sub']);
        $limit = min(max((int)($_GET['limit'] ?? 30), 1), 60);

        $conditions = [
            ['user_id' => $user['sub']],
            ProjectController::projectFilter($projectId),
        ];

        if (!empty($_GET['schema']) && is_string($_GET['schema']) && preg_match('/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/', $_GET['schema'])) {
            $conditions[] = ['schema' => $_GET['schema']];
        }
        if (!empty($_GET['since']) && is_string($_GET['since'])) {
            $ts = strtotime($_GET['since']);
            if ($ts !== false) {
                $conditions[] = ['created_at' => ['$gt' => new UTCDateTime($ts * 1000)]];
            }
        }

        $cursor = Database::documents()->find(['$and' => $conditions], [
            'limit' => $limit,
            'sort'  => ['created_at' => -1],
        ]);

        $events = [];
        foreach ($cursor as $doc) {
            $events[] = self::formatDoc($doc);
        }

        Response::json([
            'data'        => $events,
            'count'       => count($events),
            'server_time' => gmdate('c'),
        ]);
    }

    public static function list(array $user, string $schema): void
    {
        self::validateSchemaName($schema);
        $projectId = ProjectController::resolveProjectId($user['sub']);

        $limit = min(max((int)($_GET['limit'] ?? 20), 1), 100);
        $skip  = max((int)($_GET['skip'] ?? 0), 0);

        $sortField = ($_GET['sort'] ?? 'created_at') === 'updated_at' ? 'updated_at' : 'created_at';
        $sortOrder = strtolower((string)($_GET['order'] ?? 'desc')) === 'asc' ? 1 : -1;

        $baseFilter = array_merge(
            ['user_id' => $user['sub'], 'schema' => $schema],
            ProjectController::projectFilter($projectId)
        );
        $filter = self::applyAdvancedFilters($baseFilter, $_GET, $user['sub'], $schema, $projectId);
        $selectedFields = self::parseFieldsParam(isset($_GET['fields']) ? (string)$_GET['fields'] : null);

        $cursor = Database::documents()->find($filter, [
            'limit'     => $limit,
            'skip'      => $skip,
            'sort'      => [$sortField => $sortOrder],
            'maxTimeMS' => 3000,
        ]);

        $data = [];
        foreach ($cursor as $doc) {
            $data[] = self::formatDoc($doc, $selectedFields);
        }

        $total = Database::documents()->countDocuments($filter, ['maxTimeMS' => 3000]);

        Response::json([
            'data'  => $data,
            'count' => count($data),
            'total' => $total,
            'limit' => $limit,
            'skip'  => $skip,
        ]);
    }

    public static function create(array $user, string $schema, array $body): void
    {
        self::validateSchemaName($schema);
        QuotaService::enforceResourceQuota($user['sub'], 'documents', 1, $user['role'] ?? null);

        $projectId = ProjectController::resolveProjectId($user['sub']);

        $data = $body['data'] ?? $body;
        if (!is_array($data)) {
            Response::error('Body must be a JSON object', 400);
        }

        unset($data['_id'], $data['id'], $data['user_id'], $data['schema'], $data['project_id']);
        $data = InputSanitizer::sanitizeDocument($data);

        SchemaValidator::enforce($user['sub'], $schema, $data, $projectId);

        $doc = [
            'user_id'    => $user['sub'],
            'project_id' => $projectId,
            'schema'     => $schema,
            'source'     => 'private_api',
            'data'       => $data,
            'created_at' => new UTCDateTime(),
            'updated_at' => new UTCDateTime(),
        ];

        $expiresAt = SchemaValidator::getExpiresAt($user['sub'], $schema, $projectId);
        if ($expiresAt !== null) {
            $doc['expires_at'] = $expiresAt;
        }

        $result = Database::documents()->insertOne($doc);
        $doc['_id'] = $result->getInsertedId();
        QuotaService::adjustResourceCount($user['sub'], 'documents', 1);

        WebhookService::dispatchDocumentEvent(
            $user['sub'],
            'document.created',
            $schema,
            (string)$doc['_id'],
            $data,
            'private_api',
            $projectId
        );

        Response::json([
            'message' => 'Created',
            'data'    => self::formatDoc($doc),
        ], 201);
    }

    public static function bulkDelete(array $user, string $schema, array $body): void
    {
        self::validateSchemaName($schema);
        $projectId = ProjectController::resolveProjectId($user['sub']);

        $ids = $body['ids'] ?? [];
        if (!is_array($ids) || empty($ids)) {
            Response::error('ids must be a non-empty array of document IDs', 400);
        }
        if (count($ids) > 100) {
            Response::error('Maximum 100 IDs per bulk delete', 400);
        }

        $oids = [];
        foreach ($ids as $id) {
            try {
                $oids[] = new ObjectId((string)$id);
            } catch (\Exception $e) {
                // skip malformed
            }
        }
        if (empty($oids)) {
            Response::error('No valid document IDs provided', 400);
        }

        $filter = array_merge(
            ['_id' => ['$in' => $oids], 'user_id' => $user['sub'], 'schema' => $schema],
            ProjectController::projectFilter($projectId)
        );
        $res = Database::documents()->deleteMany($filter);
        if ($res->getDeletedCount() > 0) {
            QuotaService::adjustResourceCount($user['sub'], 'documents', -$res->getDeletedCount());
        }

        Response::json([
            'message' => 'Bulk delete completed',
            'deleted' => $res->getDeletedCount(),
        ]);
    }

    public static function bulkImport(array $user, string $schema, array $body): void
    {
        self::validateSchemaName($schema);
        $projectId = ProjectController::resolveProjectId($user['sub']);

        $items = $body['items'] ?? (array_is_list($body) ? $body : []);
        if (!is_array($items) || empty($items)) {
            Response::error('items must be a non-empty JSON array of objects', 400);
        }
        if (count($items) > 100) {
            Response::error('Maximum 100 items per bulk import', 400);
        }

        QuotaService::enforceResourceQuota($user['sub'], 'documents', count($items), $user['role'] ?? null);

        $now = new UTCDateTime();
        $expiresAt = SchemaValidator::getExpiresAt($user['sub'], $schema, $projectId);
        $docs = [];
        foreach ($items as $idx => $item) {
            if (!is_array($item) || array_is_list($item)) {
                Response::error("Item at index {$idx} must be a JSON object", 400);
            }
            unset($item['_id'], $item['id'], $item['user_id'], $item['schema'], $item['project_id']);
            $clean = InputSanitizer::sanitizeDocument($item);
            SchemaValidator::enforce($user['sub'], $schema, $clean, $projectId);
            $d = [
                'user_id'    => $user['sub'],
                'project_id' => $projectId,
                'schema'     => $schema,
                'source'     => 'bulk_import',
                'data'       => $clean,
                'created_at' => $now,
                'updated_at' => $now,
            ];
            if ($expiresAt !== null) {
                $d['expires_at'] = $expiresAt;
            }
            $docs[] = $d;
        }

        $res = Database::documents()->insertMany($docs);
        QuotaService::adjustResourceCount($user['sub'], 'documents', $res->getInsertedCount());
        Response::json([
            'message'  => 'Imported successfully',
            'inserted' => $res->getInsertedCount(),
        ], 201);
    }

    public static function get(array $user, string $schema, string $id): void
    {
        self::validateSchemaName($schema);
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $projectId = ProjectController::resolveProjectId($user['sub']);
        $filter = array_merge(
            ['_id' => $oid, 'user_id' => $user['sub'], 'schema' => $schema],
            ProjectController::projectFilter($projectId)
        );
        $doc = Database::documents()->findOne($filter);
        if (!$doc) {
            Response::error('Document not found', 404);
        }
        Response::json(['data' => self::formatDoc($doc)]);
    }

    public static function update(array $user, string $schema, string $id, array $body, bool $replace = false): void
    {
        self::validateSchemaName($schema);
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $projectId = ProjectController::resolveProjectId($user['sub']);
        $data = $body['data'] ?? $body;
        if (!is_array($data)) {
            Response::error('Body must be a JSON object', 400);
        }
        unset($data['_id'], $data['id'], $data['user_id'], $data['schema'], $data['project_id']);

        $matchFilter = array_merge(
            ['_id' => $oid, 'user_id' => $user['sub'], 'schema' => $schema],
            ProjectController::projectFilter($projectId)
        );

        if ($replace) {
            $cleanData = InputSanitizer::sanitizeDocument($data);
            SchemaValidator::enforce($user['sub'], $schema, $cleanData, $projectId);
            $update = [
                '$set' => [
                    'data'       => $cleanData,
                    'updated_at' => new UTCDateTime(),
                ],
            ];
        } else {
            $cleanData = InputSanitizer::sanitizeDocument($data, true);
            $existing = Database::documents()->findOne($matchFilter);
            if (!$existing) {
                Response::error('Document not found', 404);
            }
            $merged = array_merge(is_array($existing['data'] ?? null) ? $existing['data'] : [], $cleanData);
            SchemaValidator::enforce($user['sub'], $schema, $merged, $projectId);

            $set = ['updated_at' => new UTCDateTime()];
            foreach ($cleanData as $k => $v) {
                $set['data.' . $k] = $v;
            }
            $update = ['$set' => $set];
        }

        $result = Database::documents()->findOneAndUpdate(
            $matchFilter,
            $update,
            ['returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER]
        );

        if (!$result) {
            Response::error('Document not found', 404);
        }

        WebhookService::dispatchDocumentEvent(
            $user['sub'],
            'document.updated',
            $schema,
            (string)$result['_id'],
            is_array($result['data'] ?? null) ? $result['data'] : [],
            'private_api',
            $projectId
        );

        Response::json(['message' => 'Updated', 'data' => self::formatDoc($result)]);
    }

    public static function delete(array $user, string $schema, string $id): void
    {
        self::validateSchemaName($schema);
        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $projectId = ProjectController::resolveProjectId($user['sub']);
        $filter = array_merge(
            ['_id' => $oid, 'user_id' => $user['sub'], 'schema' => $schema],
            ProjectController::projectFilter($projectId)
        );
        $existing = Database::documents()->findOne($filter);
        if (!$existing) {
            Response::error('Document not found', 404);
        }
        $result = Database::documents()->deleteOne($filter);
        if ($result->getDeletedCount() === 0) {
            Response::error('Document not found', 404);
        }
        QuotaService::adjustResourceCount($user['sub'], 'documents', -1);

        WebhookService::dispatchDocumentEvent(
            $user['sub'],
            'document.deleted',
            $schema,
            (string)$existing['_id'],
            is_array($existing['data'] ?? null) ? $existing['data'] : [],
            'private_api',
            $projectId
        );

        Response::json(['message' => 'Deleted']);
    }
}
