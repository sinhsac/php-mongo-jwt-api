<?php
declare(strict_types=1);

namespace App\Security;

use App\Response;

/**
 * Input validation, payload size protection, JSON depth guard, and NoSQL injection sanitizer.
 */
class InputSanitizer
{
    private static ?string $cachedRawBody = null;

    /**
     * Safely read and decode JSON request body with strict byte-length and depth bounds.
     */
    public static function readJsonBody(int $maxBytes = 262144, int $maxDepth = 16): array
    {
        $contentLength = isset($_SERVER['CONTENT_LENGTH']) ? (int)$_SERVER['CONTENT_LENGTH'] : 0;
        if ($contentLength > $maxBytes) {
            Response::error("Payload too large (max {$maxBytes} bytes)", 413);
        }

        if (self::$cachedRawBody === null) {
            $stream = fopen('php://input', 'rb');
            if ($stream === false) {
                return [];
            }
            $raw = stream_get_contents($stream, $maxBytes + 1);
            fclose($stream);
            if ($raw === false) {
                return [];
            }
            if (strlen($raw) > $maxBytes) {
                Response::error("Payload too large (max {$maxBytes} bytes)", 413);
            }
            self::$cachedRawBody = $raw;
        }

        $raw = self::$cachedRawBody;
        if ($raw === '') {
            return [];
        }

        try {
            $decoded = json_decode($raw, true, $maxDepth, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            Response::error('Invalid JSON payload or nesting depth exceeded', 400);
        }

        return is_array($decoded) ? $decoded : [];
    }

    /**
     * Recursively strip dangerous MongoDB operator keys (keys starting with '$' or containing null bytes)
     * and optionally strip dotted keys to prevent operator / path injection.
     */
    public static function sanitizeDocument(mixed $value, bool $stripDots = false, int $depth = 0): mixed
    {
        if ($depth > 16) {
            return null;
        }

        if (is_array($value)) {
            $isList = array_is_list($value);
            if ($isList) {
                $clean = [];
                foreach ($value as $item) {
                    $clean[] = self::sanitizeDocument($item, $stripDots, $depth + 1);
                }
                return $clean;
            }

            $clean = [];
            foreach ($value as $k => $v) {
                $key = (string)$k;
                if ($key === '' || str_starts_with($key, '$') || str_contains($key, "\0")) {
                    continue;
                }
                if ($stripDots && str_contains($key, '.')) {
                    continue;
                }
                $clean[$key] = self::sanitizeDocument($v, $stripDots, $depth + 1);
            }
            return $clean;
        }

        if (is_string($value)) {
            return str_replace("\0", '', $value);
        }

        return $value;
    }

    /**
     * Sanitize user-supplied query filter for DataController::list.
     * Allows only scalar equality matches on valid field names (no $ operators).
     */
    public static function sanitizeQueryFilter(array $extra): array
    {
        $clean = [];
        $count = 0;
        foreach ($extra as $k => $v) {
            if ($count >= 15) {
                break;
            }
            $key = (string)$k;
            // Allow safe alphanumeric/underscore/dot field paths (no leading $, no ..)
            if (!preg_match('/^[a-zA-Z0-9_][a-zA-Z0-9_.\-]{0,63}$/', $key) || str_contains($key, '..')) {
                continue;
            }
            // Reject array/object values (blocks {"$ne": ""}, {"$regex": ...}, {"$where": ...})
            if (is_array($v) || is_object($v)) {
                continue;
            }
            if (is_string($v)) {
                $v = str_replace("\0", '', $v);
                if (strlen($v) > 256) {
                    continue;
                }
            }
            $clean['data.' . $key] = $v;
            $count++;
        }
        return $clean;
    }

    /**
     * Safely escape a regex search term to prevent MongoDB ReDoS.
     */
    public static function escapeRegex(string $term, int $maxLen = 64): string
    {
        $term = mb_substr(trim($term), 0, $maxLen);
        return preg_quote($term, '/');
    }
}
