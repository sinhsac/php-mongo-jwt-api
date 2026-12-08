<?php
declare(strict_types=1);

namespace App\Services;

use App\Controllers\ProjectController;
use App\Database;
use App\Response;
use MongoDB\BSON\UTCDateTime;

/**
 * Lightweight JSON Schema validator + Auto-TTL lookup with local file caching (15s TTL).
 */
class SchemaValidator
{
    private const CACHE_TTL = 15;

    private static function cacheDir(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/cache/schemas';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir;
    }

    private static function cacheFile(string $userId, string $schemaName, string $projectId = 'default'): string
    {
        return self::cacheDir() . '/' . hash('sha256', $userId . '|' . $projectId . '|' . $schemaName) . '.json';
    }

    public static function invalidate(string $userId, string $schemaName, string $projectId = 'default'): void
    {
        $f = self::cacheFile($userId, $schemaName, $projectId);
        if (file_exists($f)) {
            @unlink($f);
        }
    }

    public static function loadDefinition(string $userId, string $schemaName, string $projectId = 'default'): ?array
    {
        $file = self::cacheFile($userId, $schemaName, $projectId);
        if (file_exists($file)) {
            $mt = @filemtime($file);
            if ($mt !== false && (time() - $mt) < self::CACHE_TTL) {
                $cached = json_decode((string)@file_get_contents($file), true);
                if (is_array($cached)) {
                    return !empty($cached['_none']) ? null : $cached;
                }
            }
        }

        $filter = array_merge(
            ['user_id' => $userId, 'name' => $schemaName],
            ProjectController::projectFilter($projectId)
        );
        $doc = Database::schemas()->findOne(
            $filter,
            ['projection' => ['enforce_validation' => 1, 'schema' => 1, 'ttl_days' => 1]]
        );

        if (!$doc) {
            // Do NOT create cache files for nonexistent schemas (prevents Inode/Disk DoS)
            return null;
        }

        $def = [
            'enforce_validation' => (bool)($doc['enforce_validation'] ?? false),
            'schema'             => is_array($doc['schema'] ?? null) ? $doc['schema'] : null,
            'ttl_days'           => max(0, (int)($doc['ttl_days'] ?? 0)),
        ];
        @file_put_contents($file, json_encode($def), LOCK_EX);
        if (mt_rand(1, 200) === 1) {
            self::gcCache();
        }
        return $def;
    }

    private static function gcCache(): void
    {
        $files = @glob(self::cacheDir() . '/*.json') ?: [];
        $cutoff = time() - 3600;
        foreach ($files as $f) {
            $mt = @filemtime($f);
            if ($mt !== false && $mt < $cutoff) {
                @unlink($f);
            }
        }
    }

    /**
     * Compute MongoDB UTCDateTime `expires_at` if schema defines `ttl_days > 0`.
     */
    public static function getExpiresAt(string $userId, string $schemaName, string $projectId = 'default'): ?UTCDateTime
    {
        $def = self::loadDefinition($userId, $schemaName, $projectId);
        $ttlDays = (int)($def['ttl_days'] ?? 0);
        if ($ttlDays <= 0) {
            return null;
        }
        return new UTCDateTime((time() + $ttlDays * 86400) * 1000);
    }

    /**
     * Validate data against the user's schema if `enforce_validation` is enabled.
     * Terminates with HTTP 422 on validation failure.
     */
    public static function enforce(string $userId, string $schemaName, array $data, string $projectId = 'default'): void
    {
        $def = self::loadDefinition($userId, $schemaName, $projectId);
        if (!$def || empty($def['enforce_validation']) || !is_array($def['schema'])) {
            return;
        }

        $errors = self::validate($data, $def['schema']);
        if (!empty($errors)) {
            Response::error('Schema validation failed', 422, [
                'schema'            => $schemaName,
                'validation_errors' => $errors,
            ]);
        }
    }

    public static function validate(array $data, array $schema): array
    {
        $errors = [];
        $properties = is_array($schema['properties'] ?? null) ? $schema['properties'] : [];
        $required = is_array($schema['required'] ?? null) ? $schema['required'] : [];

        foreach ($required as $reqField) {
            $reqField = (string)$reqField;
            if (!array_key_exists($reqField, $data) || $data[$reqField] === null || $data[$reqField] === '') {
                $errors[] = "Field '{$reqField}' is required.";
            }
        }

        if (array_key_exists('additionalProperties', $schema) && $schema['additionalProperties'] === false) {
            foreach (array_keys($data) as $key) {
                if ($key === '_meta') {
                    continue;
                }
                if (!array_key_exists($key, $properties)) {
                    $errors[] = "Unknown field '{$key}' is not allowed.";
                }
            }
        }

        foreach ($properties as $field => $rules) {
            if (!is_array($rules) || !array_key_exists($field, $data)) {
                continue;
            }
            $val = $data[$field];
            if ($val === null) {
                $allowedTypes = isset($rules['type']) ? (array)$rules['type'] : [];
                if (!empty($allowedTypes) && !in_array('null', $allowedTypes, true)) {
                    $errors[] = "Field '{$field}' cannot be null.";
                }
                continue;
            }

            if (isset($rules['type'])) {
                $types = (array)$rules['type'];
                $matched = false;
                foreach ($types as $t) {
                    if (self::matchesType($val, (string)$t)) {
                        $matched = true;
                        break;
                    }
                }
                if (!$matched) {
                    $errors[] = "Field '{$field}' must be of type " . implode('|', $types) . '.';
                    continue;
                }
            }

            if (is_string($val)) {
                $len = mb_strlen($val);
                if (isset($rules['minLength']) && $len < (int)$rules['minLength']) {
                    $errors[] = "Field '{$field}' must be at least {$rules['minLength']} characters.";
                }
                if (isset($rules['maxLength']) && $len > (int)$rules['maxLength']) {
                    $errors[] = "Field '{$field}' must be at most {$rules['maxLength']} characters.";
                }
                if (isset($rules['format'])) {
                    $fmt = (string)$rules['format'];
                    if ($fmt === 'email' && !filter_var($val, FILTER_VALIDATE_EMAIL)) {
                        $errors[] = "Field '{$field}' must be a valid email address.";
                    } elseif (($fmt === 'uri' || $fmt === 'url') && !filter_var($val, FILTER_VALIDATE_URL)) {
                        $errors[] = "Field '{$field}' must be a valid URL.";
                    } elseif ($fmt === 'date' && !preg_match('/^\d{4}-\d{2}-\d{2}$/', $val)) {
                        $errors[] = "Field '{$field}' must be a valid date (YYYY-MM-DD).";
                    }
                }
            }

            if (is_int($val) || is_float($val)) {
                if (isset($rules['minimum']) && $val < $rules['minimum']) {
                    $errors[] = "Field '{$field}' must be >= {$rules['minimum']}.";
                }
                if (isset($rules['maximum']) && $val > $rules['maximum']) {
                    $errors[] = "Field '{$field}' must be <= {$rules['maximum']}.";
                }
            }

            if (isset($rules['enum']) && is_array($rules['enum'])) {
                if (!in_array($val, $rules['enum'], true)) {
                    $errors[] = "Field '{$field}' must be one of: " . implode(', ', array_map('strval', $rules['enum'])) . '.';
                }
            }
        }

        return $errors;
    }

    private static function matchesType(mixed $val, string $type): bool
    {
        return match ($type) {
            'string'  => is_string($val),
            'integer' => is_int($val),
            'number'  => is_int($val) || is_float($val),
            'boolean' => is_bool($val),
            'array'   => is_array($val) && array_is_list($val),
            'object'  => is_array($val) && (!array_is_list($val) || empty($val)),
            'null'    => $val === null,
            default   => true,
        };
    }
}
