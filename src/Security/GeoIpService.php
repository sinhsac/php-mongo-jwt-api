<?php
declare(strict_types=1);

namespace App\Security;

/**
 * Lightweight, local file-cached IP Geolocation & Network Classification service.
 *
 * Design principles:
 * - Never blocks the hot request path (called on-demand from Admin Security endpoints).
 * - Persistent sharded local JSON cache in storage/cache/geoip (7 days for hits, 6h for misses).
 * - Batch lookup via ip-api.com (up to 100 IPs per single HTTP call) with HTTPS fallback to ipwho.is.
 * - Handles private/loopback/reserved ranges locally without external network calls.
 */
class GeoIpService
{
    private const CACHE_TTL_HIT  = 604800; // 7 days
    private const CACHE_TTL_MISS = 21600;  // 6 hours
    private const MAX_BATCH_SIZE = 100;
    private const MAX_FALLBACK_PER_REQUEST = 10;

    private static function cacheDir(): string
    {
        $dir = dirname(__DIR__, 2) . '/storage/cache/geoip';
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir;
    }

    private static function cacheFile(string $ip): string
    {
        $hash = hash('sha256', $ip);
        $shard = substr($hash, 0, 2);
        $dir = self::cacheDir() . '/' . $shard;
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        return $dir . '/' . $hash . '.json';
    }

    /**
     * Check whether an IP is a public routable address.
     */
    public static function isPublicIp(string $ip): bool
    {
        return filter_var(
            $ip,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
        ) !== false;
    }

    /**
     * Extract zero-cost geolocation hints from Cloudflare proxy headers (only when behind trusted proxy).
     */
    public static function fromProxyHeaders(): array
    {
        if (!ClientIp::isFromTrustedProxy()) {
            return [];
        }
        $countryCode = strtoupper(trim((string)($_SERVER['HTTP_CF_IPCOUNTRY'] ?? '')));
        if ($countryCode === '' || strlen($countryCode) !== 2 || in_array($countryCode, ['XX', 'T1'], true)) {
            return [];
        }
        $hint = ['country_code' => $countryCode];
        if (!empty($_SERVER['HTTP_CF_IPCITY'])) {
            $hint['city'] = mb_substr(trim((string)$_SERVER['HTTP_CF_IPCITY']), 0, 64);
        }
        if (!empty($_SERVER['HTTP_CF_REGION'])) {
            $hint['region'] = mb_substr(trim((string)$_SERVER['HTTP_CF_REGION']), 0, 64);
        }
        return $hint;
    }

    /**
     * Lookup a single IP address (uses local cache first).
     */
    public static function lookup(string $ip): array
    {
        $results = self::lookupMany([$ip]);
        return $results[$ip] ?? self::unknownRecord($ip);
    }

    /**
     * Batch-lookup multiple IP addresses with local caching and bounded external calls.
     *
     * @param string[] $ips
     * @param int $maxExternalLookups Hard cap on uncached public IPs queried externally per request
     * @return array<string, array> Map of ip => geo record
     */
    public static function lookupMany(array $ips, int $maxExternalLookups = 100): array
    {
        $uniqueIps = [];
        foreach ($ips as $ip) {
            $ip = trim((string)$ip);
            if ($ip !== '' && filter_var($ip, FILTER_VALIDATE_IP)) {
                $uniqueIps[$ip] = true;
            }
        }
        $ipList = array_keys($uniqueIps);
        if (empty($ipList)) {
            return [];
        }

        $results = [];
        $uncached = [];

        foreach ($ipList as $ip) {
            if (!self::isPublicIp($ip)) {
                $results[$ip] = self::localRecord($ip);
                continue;
            }

            $cached = self::readCache($ip);
            if ($cached !== null) {
                $results[$ip] = $cached;
            } else {
                $uncached[] = $ip;
            }
        }

        if (!empty($uncached) && $maxExternalLookups > 0) {
            $toQuery = array_slice($uncached, 0, $maxExternalLookups);
            $deferred = array_slice($uncached, $maxExternalLookups);

            // Primary batch query via ip-api.com (up to 100 IPs in 1 request)
            $stillMissing = [];
            foreach (array_chunk($toQuery, self::MAX_BATCH_SIZE) as $chunk) {
                $batchRes = self::queryIpApiBatch($chunk);
                foreach ($chunk as $ip) {
                    if (isset($batchRes[$ip])) {
                        $results[$ip] = $batchRes[$ip];
                        self::writeCache($ip, $batchRes[$ip]);
                    } else {
                        $stillMissing[] = $ip;
                    }
                }
            }

            // HTTPS Fallback via ipwho.is for any unresolved IPs (strictly bounded)
            if (!empty($stillMissing)) {
                $fallbackSlice = array_slice($stillMissing, 0, self::MAX_FALLBACK_PER_REQUEST);
                foreach ($fallbackSlice as $ip) {
                    $fb = self::queryIpWhoIs($ip);
                    if ($fb !== null) {
                        $results[$ip] = $fb;
                        self::writeCache($ip, $fb);
                    } else {
                        $miss = self::unknownRecord($ip);
                        $results[$ip] = $miss;
                        self::writeCache($ip, $miss);
                    }
                }
                foreach (array_slice($stillMissing, self::MAX_FALLBACK_PER_REQUEST) as $ip) {
                    $results[$ip] = self::unknownRecord($ip);
                }
            }

            foreach ($deferred as $ip) {
                $results[$ip] = self::unknownRecord($ip);
            }
        } else {
            foreach ($uncached as $ip) {
                $results[$ip] = self::unknownRecord($ip);
            }
        }

        return $results;
    }

    private static function readCache(string $ip): ?array
    {
        $file = self::cacheFile($ip);
        if (!file_exists($file)) {
            return null;
        }
        $raw = @file_get_contents($file);
        if ($raw === false || $raw === '') {
            return null;
        }
        $data = json_decode($raw, true);
        if (!is_array($data)) {
            @unlink($file);
            return null;
        }
        $cachedAt = (int)($data['cached_at'] ?? 0);
        $ttl = !empty($data['resolved']) ? self::CACHE_TTL_HIT : self::CACHE_TTL_MISS;
        if ($cachedAt <= 0 || (time() - $cachedAt) >= $ttl) {
            return null;
        }
        return $data;
    }

    private static function writeCache(string $ip, array $record): void
    {
        $record['cached_at'] = time();
        $file = self::cacheFile($ip);
        @file_put_contents($file, json_encode($record, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), LOCK_EX);
    }

    /**
     * Batch query ip-api.com (up to 100 IPs per POST request).
     *
     * @param string[] $ips
     * @return array<string, array>
     */
    private static function queryIpApiBatch(array $ips): array
    {
        if (empty($ips) || !function_exists('curl_init')) {
            return [];
        }

        $url = 'http://ip-api.com/batch?fields=status,query,continent,continentCode,country,countryCode,regionName,city,lat,lon,isp,org,as,mobile,proxy,hosting';
        $payload = json_encode(array_values($ips));

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_POST           => true,
            CURLOPT_POSTFIELDS     => $payload,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT        => 4,
            CURLOPT_HTTPHEADER     => [
                'Content-Type: application/json',
                'Accept: application/json',
                'User-Agent: DynamicAPI-SecurityShield/3.9',
            ],
        ]);

        $raw = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if (!is_string($raw) || $raw === '' || $code !== 200) {
            return [];
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            return [];
        }

        $out = [];
        foreach ($decoded as $row) {
            if (!is_array($row) || ($row['status'] ?? '') !== 'success') {
                continue;
            }
            $ip = (string)($row['query'] ?? '');
            if ($ip === '') {
                continue;
            }
            $isProxy   = !empty($row['proxy']);
            $isHosting = !empty($row['hosting']);
            $isMobile  = !empty($row['mobile']);

            $out[$ip] = [
                'ip'             => $ip,
                'resolved'       => true,
                'continent_code' => strtoupper((string)($row['continentCode'] ?? '')),
                'continent'      => (string)($row['continent'] ?? 'Unknown'),
                'country_code'   => strtoupper((string)($row['countryCode'] ?? 'XX')),
                'country'        => (string)($row['country'] ?? 'Unknown'),
                'region'         => (string)($row['regionName'] ?? ''),
                'city'           => (string)($row['city'] ?? ''),
                'lat'            => isset($row['lat']) ? round((float)$row['lat'], 4) : null,
                'lon'            => isset($row['lon']) ? round((float)$row['lon'], 4) : null,
                'isp'            => (string)($row['isp'] ?? ''),
                'org'            => (string)($row['org'] ?? ''),
                'asn'            => (string)($row['as'] ?? ''),
                'is_proxy'       => $isProxy,
                'is_hosting'     => $isHosting,
                'is_mobile'      => $isMobile,
                'network_type'   => self::classifyNetwork($isProxy, $isHosting, $isMobile, (string)($row['isp'] ?? ''), (string)($row['org'] ?? '')),
                'source'         => 'ip-api',
            ];
        }

        return $out;
    }

    /**
     * Single-IP HTTPS fallback via ipwho.is.
     */
    private static function queryIpWhoIs(string $ip): ?array
    {
        if (!function_exists('curl_init')) {
            return null;
        }

        $ch = curl_init('https://ipwho.is/' . rawurlencode($ip));
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT        => 3,
            CURLOPT_HTTPHEADER     => [
                'Accept: application/json',
                'User-Agent: DynamicAPI-SecurityShield/3.9',
            ],
        ]);

        $raw = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        if (!is_string($raw) || $raw === '' || $code !== 200) {
            return null;
        }

        $row = json_decode($raw, true);
        if (!is_array($row) || empty($row['success'])) {
            return null;
        }

        $conn = is_array($row['connection'] ?? null) ? $row['connection'] : [];
        $isp = (string)($conn['isp'] ?? '');
        $org = (string)($conn['org'] ?? '');
        $asnNum = isset($conn['asn']) && $conn['asn'] ? 'AS' . $conn['asn'] : '';
        $asn = trim($asnNum . ($org !== '' ? ' ' . $org : ($isp !== '' ? ' ' . $isp : '')));
        $networkType = self::classifyNetwork(false, false, false, $isp, $org);

        return [
            'ip'             => $ip,
            'resolved'       => true,
            'continent_code' => strtoupper((string)($row['continent_code'] ?? '')),
            'continent'      => (string)($row['continent'] ?? 'Unknown'),
            'country_code'   => strtoupper((string)($row['country_code'] ?? 'XX')),
            'country'        => (string)($row['country'] ?? 'Unknown'),
            'region'         => (string)($row['region'] ?? ''),
            'city'           => (string)($row['city'] ?? ''),
            'lat'            => isset($row['latitude']) ? round((float)$row['latitude'], 4) : null,
            'lon'            => isset($row['longitude']) ? round((float)$row['longitude'], 4) : null,
            'isp'            => $isp,
            'org'            => $org,
            'asn'            => $asn,
            'is_proxy'       => $networkType === 'proxy',
            'is_hosting'     => $networkType === 'hosting',
            'is_mobile'      => $networkType === 'mobile',
            'network_type'   => $networkType,
            'source'         => 'ipwho.is',
        ];
    }

    private static function classifyNetwork(bool $isProxy, bool $isHosting, bool $isMobile, string $isp, string $org): string
    {
        if ($isProxy) {
            return 'proxy';
        }
        if ($isHosting) {
            return 'hosting';
        }
        if ($isMobile) {
            return 'mobile';
        }

        // Heuristic fallback when provider doesn't expose proxy/hosting flags
        $haystack = strtolower($isp . ' ' . $org);
        if ($haystack !== '') {
            if (preg_match('/\b(vpn|proxy|tor|mullvad|nordvpn|expressvpn|surfshark|proton|private internet)\b/', $haystack)) {
                return 'proxy';
            }
            if (preg_match('/\b(amazon|aws|google cloud|microsoft|azure|digitalocean|linode|akamai|vultr|hetzner|ovh|choopa|datacamp|cloudflare|oracle cloud|alibaba|tencent|contabo|leaseweb|hostinger|scaleway|hosting|datacenter|cloud)\b/', $haystack)) {
                return 'hosting';
            }
        }

        return 'residential';
    }

    private static function localRecord(string $ip): array
    {
        return [
            'ip'             => $ip,
            'resolved'       => true,
            'continent_code' => 'LO',
            'continent'      => 'Local / Private',
            'country_code'   => 'LOCAL',
            'country'        => 'Mạng nội bộ / Local',
            'region'         => '',
            'city'           => 'Localhost / LAN',
            'lat'            => null,
            'lon'            => null,
            'isp'            => 'Private Network',
            'org'            => 'RFC1918 / Loopback',
            'asn'            => '',
            'is_proxy'       => false,
            'is_hosting'     => false,
            'is_mobile'      => false,
            'network_type'   => 'local',
            'source'         => 'local',
        ];
    }

    private static function unknownRecord(string $ip): array
    {
        return [
            'ip'             => $ip,
            'resolved'       => false,
            'continent_code' => 'XX',
            'continent'      => 'Unknown',
            'country_code'   => 'XX',
            'country'        => 'Chưa xác định',
            'region'         => '',
            'city'           => '',
            'lat'            => null,
            'lon'            => null,
            'isp'            => '',
            'org'            => '',
            'asn'            => '',
            'is_proxy'       => false,
            'is_hosting'     => false,
            'is_mobile'      => false,
            'network_type'   => 'unknown',
            'source'         => 'none',
        ];
    }

    /**
     * Compact geo summary attached to individual event/ban rows to keep payloads lean.
     */
    public static function compact(array $geo): array
    {
        return [
            'country_code' => (string)($geo['country_code'] ?? 'XX'),
            'country'      => (string)($geo['country'] ?? 'Chưa xác định'),
            'region'       => (string)($geo['region'] ?? ''),
            'city'         => (string)($geo['city'] ?? ''),
            'isp'          => (string)($geo['isp'] ?? ''),
            'asn'          => (string)($geo['asn'] ?? ''),
            'network_type' => (string)($geo['network_type'] ?? 'unknown'),
            'is_proxy'     => !empty($geo['is_proxy']),
            'is_hosting'   => !empty($geo['is_hosting']),
        ];
    }
}
