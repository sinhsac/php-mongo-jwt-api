<?php
declare(strict_types=1);

namespace App\Controllers;

use App\Database;
use App\Response;
use App\Security\ClientIp;
use App\Security\GeoIpService;
use App\Security\InputSanitizer;
use App\Security\RateLimiter;
use App\Security\SecurityDemographics;
use App\Security\SecurityLogger;
use App\Security\SettingsStore;
use App\Security\TokenRevocation;
use App\Services\QuotaService;
use MongoDB\BSON\ObjectId;
use MongoDB\BSON\UTCDateTime;

class AdminController
{
    private static function requireAdmin(array $user): void
    {
        if (($user['role'] ?? '') !== 'admin') {
            Response::error('Admin access required', 403);
        }
    }

    private static function invalidateUserStatusCache(string $userId): void
    {
        AuthController::invalidateUserStatusCache($userId);
    }

    public static function listUsers(array $user): void
    {
        self::requireAdmin($user);

        $limit = min(max((int)($_GET['limit'] ?? 50), 1), 200);
        $skip  = max((int)($_GET['skip'] ?? 0), 0);
        $q     = trim((string)($_GET['q'] ?? ''));

        $filter = [];
        if ($q !== '') {
            $safeRegex = InputSanitizer::escapeRegex($q, 64);
            $filter['$or'] = [
                ['username' => ['$regex' => $safeRegex, '$options' => 'i']],
                ['email'    => ['$regex' => $safeRegex, '$options' => 'i']],
            ];
        }

        $cursor = Database::users()->find($filter, [
            'limit'      => $limit,
            'skip'       => $skip,
            'sort'       => ['created_at' => -1],
            'projection' => ['password_hash' => 0],
        ]);

        $data = [];
        foreach ($cursor as $doc) {
            $data[] = [
                'id'            => (string)$doc['_id'],
                'username'      => $doc['username'],
                'email'         => $doc['email'] ?? null,
                'role'          => $doc['role'] ?? 'user',
                'plan'          => (($doc['role'] ?? 'user') === 'admin') ? 'business' : (string)($doc['plan'] ?? 'free'),
                'status'        => $doc['status'] ?? 'active',
                'registered_ip' => $doc['registered_ip'] ?? null,
                'last_login_at' => isset($doc['last_login_at']) ? $doc['last_login_at']->toDateTime()->format(DATE_ATOM) : null,
                'created_at'    => isset($doc['created_at']) ? $doc['created_at']->toDateTime()->format(DATE_ATOM) : null,
            ];
        }

        $total = Database::users()->countDocuments($filter);
        Response::json(['data' => $data, 'count' => count($data), 'total' => $total]);
    }

    public static function updateUser(array $user, string $id, array $body): void
    {
        self::requireAdmin($user);

        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        if ($id === $user['sub']) {
            if (isset($body['role']) && $body['role'] !== 'admin') {
                Response::error('You cannot remove your own admin role', 400);
            }
            if (isset($body['status']) && $body['status'] !== 'active') {
                Response::error('You cannot disable your own account', 400);
            }
        }

        $update = ['updated_at' => new UTCDateTime()];
        $revokeNeeded = false;

        if (isset($body['role']) && in_array($body['role'], ['user', 'admin'], true)) {
            $update['role'] = $body['role'];
            $revokeNeeded = true;
        }
        if (isset($body['status']) && in_array($body['status'], ['active', 'disabled'], true)) {
            $update['status'] = $body['status'];
            if ($body['status'] === 'disabled') {
                $revokeNeeded = true;
            }
        }
        if (isset($body['plan']) && isset(QuotaService::PLANS[$body['plan']])) {
            $update['plan'] = (string)$body['plan'];
            QuotaService::invalidatePlanCache($id);
        }
        if (array_key_exists('email', $body)) {
            $email = $body['email'] ? strtolower(trim((string)$body['email'])) : null;
            if ($email !== null && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
                Response::error('Invalid email format', 400);
            }
            $update['email'] = $email;
        }

        $result = Database::users()->findOneAndUpdate(
            ['_id' => $oid],
            ['$set' => $update],
            [
                'returnDocument' => \MongoDB\Operation\FindOneAndUpdate::RETURN_DOCUMENT_AFTER,
                'projection'     => ['password_hash' => 0],
            ]
        );

        if (!$result) {
            Response::error('User not found', 404);
        }

        self::invalidateUserStatusCache($id);
        if ($revokeNeeded) {
            TokenRevocation::invalidateUserTokens($id, time());
            if (($update['status'] ?? '') === 'disabled') {
                ApiKeyController::invalidateUserKeysCache($id);
            }
        }

        Response::json([
            'message' => 'User updated',
            'data'    => [
                'id'       => (string)$result['_id'],
                'username' => $result['username'],
                'email'    => $result['email'] ?? null,
                'role'     => $result['role'] ?? 'user',
                'plan'     => (($result['role'] ?? 'user') === 'admin') ? 'business' : (string)($result['plan'] ?? 'free'),
                'status'   => $result['status'] ?? 'active',
            ],
        ]);
    }

    public static function deleteUser(array $user, string $id): void
    {
        self::requireAdmin($user);

        if ($id === $user['sub']) {
            Response::error('You cannot delete your own account', 400);
        }

        try {
            $oid = new ObjectId($id);
        } catch (\Exception $e) {
            Response::error('Invalid id', 400);
        }

        $result = Database::users()->deleteOne(['_id' => $oid]);
        if ($result->getDeletedCount() === 0) {
            Response::error('User not found', 404);
        }

        // Clean up user's keys, schemas, documents, webhooks & revoke sessions
        ApiKeyController::invalidateUserKeysCache($id);
        Database::projects()->deleteMany(['user_id' => $id]);
        Database::apiKeys()->deleteMany(['user_id' => $id]);
        Database::schemas()->deleteMany(['user_id' => $id]);
        Database::documents()->deleteMany(['user_id' => $id]);
        Database::webhooks()->deleteMany(['user_id' => $id]);
        Database::webhookDeliveries()->deleteMany(['user_id' => $id]);
        Database::passkeys()->deleteMany(['user_id' => $id]);
        Database::oauthClients()->deleteMany(['user_id' => $id]);
        Database::oauthCodes()->deleteMany(['user_id' => $id]);
        Database::oauthTokens()->deleteMany(['user_id' => $id]);
        Database::oauthConsents()->deleteMany(['user_id' => $id]);
        Database::approvals()->deleteMany(['user_id' => $id]);
        Database::confirmations()->deleteMany(['user_id' => $id]);
        self::invalidateUserStatusCache($id);
        QuotaService::invalidateResourceCounts($id);
        TokenRevocation::invalidateUserTokens($id, time() + 86400);

        Response::json(['message' => 'User and associated resources deleted']);
    }

    public static function stats(array $user): void
    {
        self::requireAdmin($user);

        $usersCount   = Database::users()->countDocuments([]);
        $keysCount    = Database::apiKeys()->countDocuments([]);
        $docsCount    = Database::documents()->countDocuments([]);
        $schemasCount = Database::schemas()->countDocuments([]);
        $publicHits   = Database::documents()->countDocuments([
            'source' => ['$in' => ['public_api', 'public_pixel']],
        ]);
        $security24h  = SecurityLogger::summary24h();
        $activeBans   = count(RateLimiter::listBans());

        Response::json([
            'users'           => $usersCount,
            'api_keys'        => $keysCount,
            'documents'       => $docsCount,
            'schemas'         => $schemasCount,
            'public_hits'     => $publicHits,
            'blocked_24h'     => $security24h['total'],
            'active_bans'     => $activeBans,
            'security_24h'    => $security24h,
            'settings'        => SettingsStore::getAll(),
        ]);
    }

    /**
     * GET /admin/security
     * Returns Security Center overview: 24h metrics, active IP bans, recent logs, settings.
     */
    public static function securityOverview(array $user): void
    {
        self::requireAdmin($user);

        $eventFilter = isset($_GET['event']) && is_string($_GET['event']) && $_GET['event'] !== ''
            ? $_GET['event']
            : null;
        $limit = min(max((int)($_GET['limit'] ?? 80), 10), 200);

        $bans   = RateLimiter::listBans();
        $events = SecurityLogger::recent($limit, $eventFilter);

        // Batch-enrich bans and recent security events with cached GeoIP metadata
        $ipsToResolve = [];
        foreach ($bans as $b) {
            if (!empty($b['ip'])) {
                $ipsToResolve[] = (string)$b['ip'];
            }
        }
        foreach ($events as $ev) {
            if (!empty($ev['ip'])) {
                $ipsToResolve[] = (string)$ev['ip'];
            }
        }
        $geoMap = GeoIpService::lookupMany($ipsToResolve, 60);

        foreach ($bans as &$b) {
            $bip = (string)($b['ip'] ?? '');
            if ($bip !== '' && isset($geoMap[$bip])) {
                $b['geo'] = GeoIpService::compact($geoMap[$bip]);
            }
        }
        unset($b);

        foreach ($events as &$ev) {
            $eip = (string)($ev['ip'] ?? '');
            if ($eip !== '' && isset($geoMap[$eip])) {
                $ev['geo'] = GeoIpService::compact($geoMap[$eip]);
            }
        }
        unset($ev);

        Response::json([
            'summary_24h' => SecurityLogger::summary24h(),
            'bans'        => $bans,
            'events'      => $events,
            'settings'    => SettingsStore::getAll(),
            'your_ip'     => ClientIp::get(),
        ]);
    }

    /**
     * GET /admin/security/demographics?window=7d&event=...
     * Returns geographic & demographic analytics of attacking IPs (countries, cities, ISPs, networks, clients, map points).
     */
    public static function securityDemographics(array $user): void
    {
        self::requireAdmin($user);

        $window = isset($_GET['window']) && is_string($_GET['window']) ? trim($_GET['window']) : '7d';
        $eventFilter = isset($_GET['event']) && is_string($_GET['event']) && $_GET['event'] !== ''
            ? trim($_GET['event'])
            : null;

        Response::json(SecurityDemographics::analyze($window, $eventFilter));
    }

    /**
     * POST /admin/security/ban
     */
    public static function banIp(array $user, array $body): void
    {
        self::requireAdmin($user);

        $ip = trim((string)($body['ip'] ?? ''));
        $minutes = (int)($body['minutes'] ?? 60);
        $reason = mb_substr(trim((string)($body['reason'] ?? 'manual_admin_ban')), 0, 120);

        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            Response::error('Valid IP address is required', 400);
        }
        if ($ip === ClientIp::get()) {
            Response::error('You cannot ban your own current IP address', 400);
        }

        $record = RateLimiter::banIp($ip, max(0, min(43200, $minutes)), $reason !== '' ? $reason : 'manual_admin_ban');
        Response::json(['message' => "IP {$ip} has been banned", 'data' => $record], 201);
    }

    /**
     * DELETE /admin/security/ban?ip=...
     */
    public static function unbanIp(array $user): void
    {
        self::requireAdmin($user);

        $ip = trim((string)($_GET['ip'] ?? ''));
        if (!filter_var($ip, FILTER_VALIDATE_IP)) {
            Response::error('Valid ip query parameter is required', 400);
        }

        RateLimiter::unbanIp($ip);
        Response::json(['message' => "IP {$ip} unbanned"]);
    }

    /**
     * PUT /admin/security/settings
     */
    public static function updateSecuritySettings(array $user, array $body): void
    {
        self::requireAdmin($user);

        $updated = SettingsStore::update($body);
        SecurityLogger::log('settings_updated', ClientIp::get(), [
            'admin' => $user['username'] ?? $user['sub'],
            'under_attack_mode' => $updated['under_attack_mode'],
            'registration_enabled' => $updated['registration_enabled'],
        ]);

        Response::json([
            'message'  => 'Security settings updated',
            'settings' => $updated,
        ]);
    }

    /**
     * PUT /admin/plans
     * Configure plan pricing, descriptions, and quota limits at runtime.
     */
    public static function updatePlans(array $user, array $body): void
    {
        self::requireAdmin($user);

        $plansInput = is_array($body['plans'] ?? null) ? $body['plans'] : $body;
        $updated = QuotaService::updatePlans($plansInput);

        SecurityLogger::log('settings_updated', ClientIp::get(), [
            'admin'  => $user['username'] ?? $user['sub'],
            'action' => 'plans_updated',
        ]);

        Response::json([
            'message' => 'Plans configuration updated',
            'plans'   => $updated,
        ]);
    }
}
