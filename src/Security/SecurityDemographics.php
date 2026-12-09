<?php
declare(strict_types=1);

namespace App\Security;

/**
 * Security & DDoS Attack Demographics / Origin Analytics Engine.
 *
 * Aggregates attacking IP origins by:
 * - Country, Continent, and City/Region (with coordinates for world map)
 * - Network / Infrastructure type (Datacenter/Hosting, VPN/Proxy, Residential ISP, Mobile, Local)
 * - ISP / ASN concentration
 * - Client / User-Agent demographics (Automated bots/scripts vs Desktop vs Mobile)
 * - Top offending IPs with ban status and per-event breakdown
 * - Attack timeline buckets (hourly for 24h, daily for 7d/30d/all)
 */
class SecurityDemographics
{
    private const WINDOW_HOURS = [
        '24h' => 24,
        '7d'  => 168,
        '30d' => 720,
        'all' => 0,
    ];

    /**
     * Build comprehensive security demographics report.
     */
    public static function analyze(string $window = '7d', ?string $eventFilter = null): array
    {
        if (!array_key_exists($window, self::WINDOW_HOURS)) {
            $window = '7d';
        }
        $hours = self::WINDOW_HOURS[$window];

        $events = SecurityLogger::eventsInWindow($hours, $eventFilter, 5000, true);
        $bans   = RateLimiter::listBans();

        $bannedMap = [];
        foreach ($bans as $b) {
            if (!empty($b['ip'])) {
                $bannedMap[(string)$b['ip']] = $b;
            }
        }

        // Collect all unique IPs from events + active bans for batch GeoIP resolution
        $allIps = array_keys($bannedMap);
        foreach ($events as $ev) {
            $ip = (string)($ev['ip'] ?? '');
            if ($ip !== '') {
                $allIps[] = $ip;
            }
        }
        $geoMap = GeoIpService::lookupMany($allIps, 100);

        $totalEvents = count($events);
        $ipStats = [];
        $countryStats = [];
        $cityStats = [];
        $continentStats = [];
        $ispStats = [];
        $networkStats = [
            'hosting'     => ['type' => 'hosting',     'events' => 0, 'ips' => []],
            'proxy'       => ['type' => 'proxy',       'events' => 0, 'ips' => []],
            'residential' => ['type' => 'residential', 'events' => 0, 'ips' => []],
            'mobile'      => ['type' => 'mobile',      'events' => 0, 'ips' => []],
            'local'       => ['type' => 'local',       'events' => 0, 'ips' => []],
            'unknown'     => ['type' => 'unknown',     'events' => 0, 'ips' => []],
        ];
        $deviceStats = [
            'bot_script' => ['category' => 'bot_script', 'events' => 0, 'ips' => []],
            'desktop'    => ['category' => 'desktop',    'events' => 0, 'ips' => []],
            'mobile'     => ['category' => 'mobile',     'events' => 0, 'ips' => []],
            'other'      => ['category' => 'other',      'events' => 0, 'ips' => []],
        ];
        $clientStats = [];
        $eventTypeStats = [];
        $mapBuckets = [];
        $timelineBuckets = self::initTimeline($window);

        $suspiciousInfraEvents = 0;
        $botEvents = 0;

        foreach ($events as $ev) {
            $ip     = (string)($ev['ip'] ?? '0.0.0.0');
            $evType = (string)($ev['event'] ?? 'unknown');
            $ua     = (string)($ev['ua'] ?? '');
            $tsStr  = (string)($ev['ts'] ?? '');
            $ts     = $tsStr !== '' ? (int)strtotime($tsStr) : 0;

            $geo = $geoMap[$ip] ?? self::fallbackGeo($ip, $ev['geo_hint'] ?? []);

            $countryCode   = (string)($geo['country_code'] ?? 'XX');
            $countryName   = (string)($geo['country'] ?? 'Chưa xác định');
            $continentCode = (string)($geo['continent_code'] ?? 'XX');
            $continentName = (string)($geo['continent'] ?? 'Unknown');
            $region        = (string)($geo['region'] ?? '');
            $city          = (string)($geo['city'] ?? '');
            $isp           = (string)($geo['isp'] ?? '');
            $org           = (string)($geo['org'] ?? '');
            $asn           = (string)($geo['asn'] ?? '');
            $netType       = (string)($geo['network_type'] ?? 'unknown');
            $lat           = isset($geo['lat']) && is_numeric($geo['lat']) ? (float)$geo['lat'] : null;
            $lon           = isset($geo['lon']) && is_numeric($geo['lon']) ? (float)$geo['lon'] : null;

            if ($netType === 'hosting' || $netType === 'proxy') {
                $suspiciousInfraEvents++;
            }

            // Event type counts
            $eventTypeStats[$evType] = ($eventTypeStats[$evType] ?? 0) + 1;

            // User-Agent / Client demographics
            $uaInfo = self::parseUserAgent($ua);
            $devCat = $uaInfo['category'];
            $clientName = $uaInfo['client'];
            if ($devCat === 'bot_script') {
                $botEvents++;
            }
            if (!isset($deviceStats[$devCat])) {
                $devCat = 'other';
            }
            $deviceStats[$devCat]['events']++;
            $deviceStats[$devCat]['ips'][$ip] = true;

            if (!isset($clientStats[$clientName])) {
                $clientStats[$clientName] = [
                    'name'     => $clientName,
                    'category' => $devCat,
                    'events'   => 0,
                    'ips'      => [],
                ];
            }
            $clientStats[$clientName]['events']++;
            $clientStats[$clientName]['ips'][$ip] = true;

            // Network type stats
            if (!isset($networkStats[$netType])) {
                $netType = 'unknown';
            }
            $networkStats[$netType]['events']++;
            $networkStats[$netType]['ips'][$ip] = true;

            // Country stats
            if (!isset($countryStats[$countryCode])) {
                $countryStats[$countryCode] = [
                    'country_code' => $countryCode,
                    'country'      => $countryName,
                    'continent'    => $continentName,
                    'events'       => 0,
                    'ips'          => [],
                    'event_counts' => [],
                    'cities'       => [],
                    'lat'          => $lat,
                    'lon'          => $lon,
                ];
            }
            $countryStats[$countryCode]['events']++;
            $countryStats[$countryCode]['ips'][$ip] = true;
            $countryStats[$countryCode]['event_counts'][$evType] = ($countryStats[$countryCode]['event_counts'][$evType] ?? 0) + 1;
            if ($city !== '') {
                $countryStats[$countryCode]['cities'][$city] = ($countryStats[$countryCode]['cities'][$city] ?? 0) + 1;
            }
            if ($countryStats[$countryCode]['lat'] === null && $lat !== null) {
                $countryStats[$countryCode]['lat'] = $lat;
                $countryStats[$countryCode]['lon'] = $lon;
            }

            // Continent stats
            if (!isset($continentStats[$continentCode])) {
                $continentStats[$continentCode] = [
                    'continent_code' => $continentCode,
                    'continent'      => $continentName,
                    'events'         => 0,
                    'ips'            => [],
                ];
            }
            $continentStats[$continentCode]['events']++;
            $continentStats[$continentCode]['ips'][$ip] = true;

            // City/Region stats
            $cityLabel = $city !== '' ? $city : ($region !== '' ? $region : $countryName);
            $cityKey = $countryCode . '|' . $region . '|' . $cityLabel;
            if (!isset($cityStats[$cityKey])) {
                $cityStats[$cityKey] = [
                    'city'         => $cityLabel,
                    'region'       => $region,
                    'country_code' => $countryCode,
                    'country'      => $countryName,
                    'lat'          => $lat,
                    'lon'          => $lon,
                    'events'       => 0,
                    'ips'          => [],
                ];
            }
            $cityStats[$cityKey]['events']++;
            $cityStats[$cityKey]['ips'][$ip] = true;

            // Map hotspot aggregation (only entries with valid coordinates)
            if ($lat !== null && $lon !== null) {
                // Cluster points within ~0.5 degree grid for clean map markers
                $mapKey = round($lat * 2) . ':' . round($lon * 2) . ':' . $countryCode;
                if (!isset($mapBuckets[$mapKey])) {
                    $mapBuckets[$mapKey] = [
                        'lat'          => $lat,
                        'lon'          => $lon,
                        'city'         => $cityLabel,
                        'region'       => $region,
                        'country'      => $countryName,
                        'country_code' => $countryCode,
                        'events'       => 0,
                        'ips'          => [],
                        'banned_ips'   => 0,
                        'net_counts'   => [],
                    ];
                }
                $mapBuckets[$mapKey]['events']++;
                if (!isset($mapBuckets[$mapKey]['ips'][$ip])) {
                    $mapBuckets[$mapKey]['ips'][$ip] = true;
                    if (isset($bannedMap[$ip])) {
                        $mapBuckets[$mapKey]['banned_ips']++;
                    }
                }
                $mapBuckets[$mapKey]['net_counts'][$netType] = ($mapBuckets[$mapKey]['net_counts'][$netType] ?? 0) + 1;
            }

            // ISP / ASN stats
            $ispLabel = $isp !== '' ? $isp : ($org !== '' ? $org : 'Chưa xác định');
            $ispKey = ($asn !== '' ? $asn : $ispLabel) . '|' . $countryCode;
            if (!isset($ispStats[$ispKey])) {
                $ispStats[$ispKey] = [
                    'isp'          => $ispLabel,
                    'org'          => $org,
                    'asn'          => $asn,
                    'country_code' => $countryCode,
                    'country'      => $countryName,
                    'network_type' => $netType,
                    'events'       => 0,
                    'ips'          => [],
                ];
            }
            $ispStats[$ispKey]['events']++;
            $ispStats[$ispKey]['ips'][$ip] = true;

            // Per-IP profile
            if (!isset($ipStats[$ip])) {
                $ipStats[$ip] = [
                    'ip'               => $ip,
                    'events'           => 0,
                    'country_code'     => $countryCode,
                    'country'          => $countryName,
                    'region'           => $region,
                    'city'             => $city,
                    'isp'              => $ispLabel,
                    'asn'              => $asn,
                    'network_type'     => $netType,
                    'is_proxy'         => !empty($geo['is_proxy']),
                    'is_hosting'       => !empty($geo['is_hosting']),
                    'is_banned'        => isset($bannedMap[$ip]),
                    'ban_reason'       => $bannedMap[$ip]['reason'] ?? null,
                    'events_breakdown' => [],
                    'sample_ua'        => $ua,
                    'client_label'     => $clientName,
                    'device_category'  => $devCat,
                    'first_seen'       => $tsStr,
                    'last_seen'        => $tsStr,
                    'first_ts'         => $ts,
                    'last_ts'          => $ts,
                ];
            }
            $ipStats[$ip]['events']++;
            $ipStats[$ip]['events_breakdown'][$evType] = ($ipStats[$ip]['events_breakdown'][$evType] ?? 0) + 1;
            if ($ts > 0) {
                if ($ipStats[$ip]['first_ts'] === 0 || $ts < $ipStats[$ip]['first_ts']) {
                    $ipStats[$ip]['first_ts'] = $ts;
                    $ipStats[$ip]['first_seen'] = $tsStr;
                }
                if ($ts > $ipStats[$ip]['last_ts']) {
                    $ipStats[$ip]['last_ts'] = $ts;
                    $ipStats[$ip]['last_seen'] = $tsStr;
                }
            }

            // Timeline bucket
            if ($ts > 0) {
                $bucketKey = $window === '24h' ? gmdate('Y-m-d H:00', $ts) : gmdate('Y-m-d', $ts);
                if (isset($timelineBuckets[$bucketKey])) {
                    $timelineBuckets[$bucketKey]['events']++;
                    $timelineBuckets[$bucketKey]['ips'][$ip] = true;
                } elseif ($window === 'all') {
                    $timelineBuckets[$bucketKey] = [
                        'key'    => $bucketKey,
                        'label'  => substr($bucketKey, 5),
                        'events' => 1,
                        'ips'    => [$ip => true],
                    ];
                }
            }
        }

        // Format Countries
        $countries = [];
        foreach ($countryStats as $c) {
            arsort($c['event_counts']);
            arsort($c['cities']);
            $bannedInCountry = 0;
            foreach (array_keys($c['ips']) as $cip) {
                if (isset($bannedMap[$cip])) {
                    $bannedInCountry++;
                }
            }
            $countries[] = [
                'country_code' => $c['country_code'],
                'country'      => $c['country'],
                'continent'    => $c['continent'],
                'events'       => $c['events'],
                'unique_ips'   => count($c['ips']),
                'banned_ips'   => $bannedInCountry,
                'share_pct'    => $totalEvents > 0 ? round(($c['events'] / $totalEvents) * 100, 1) : 0.0,
                'top_event'    => (string)array_key_first($c['event_counts']),
                'top_cities'   => array_slice(array_keys($c['cities']), 0, 3),
                'lat'          => $c['lat'],
                'lon'          => $c['lon'],
            ];
        }
        usort($countries, fn($a, $b) => $b['events'] <=> $a['events']);

        // Format Cities
        $cities = [];
        foreach ($cityStats as $ct) {
            $cities[] = [
                'city'         => $ct['city'],
                'region'       => $ct['region'],
                'country_code' => $ct['country_code'],
                'country'      => $ct['country'],
                'lat'          => $ct['lat'],
                'lon'          => $ct['lon'],
                'events'       => $ct['events'],
                'unique_ips'   => count($ct['ips']),
                'share_pct'    => $totalEvents > 0 ? round(($ct['events'] / $totalEvents) * 100, 1) : 0.0,
            ];
        }
        usort($cities, fn($a, $b) => $b['events'] <=> $a['events']);

        // Format Continents
        $continents = [];
        foreach ($continentStats as $co) {
            $continents[] = [
                'continent_code' => $co['continent_code'],
                'continent'      => $co['continent'],
                'events'         => $co['events'],
                'unique_ips'     => count($co['ips']),
                'share_pct'      => $totalEvents > 0 ? round(($co['events'] / $totalEvents) * 100, 1) : 0.0,
            ];
        }
        usort($continents, fn($a, $b) => $b['events'] <=> $a['events']);

        // Format Network Types
        $networkTypes = [];
        foreach ($networkStats as $nt) {
            if ($nt['events'] === 0) {
                continue;
            }
            $networkTypes[] = [
                'type'       => $nt['type'],
                'events'     => $nt['events'],
                'unique_ips' => count($nt['ips']),
                'share_pct'  => $totalEvents > 0 ? round(($nt['events'] / $totalEvents) * 100, 1) : 0.0,
            ];
        }
        usort($networkTypes, fn($a, $b) => $b['events'] <=> $a['events']);

        // Format ISPs
        $isps = [];
        foreach ($ispStats as $row) {
            $isps[] = [
                'isp'          => $row['isp'],
                'org'          => $row['org'],
                'asn'          => $row['asn'],
                'country_code' => $row['country_code'],
                'country'      => $row['country'],
                'network_type' => $row['network_type'],
                'events'       => $row['events'],
                'unique_ips'   => count($row['ips']),
                'share_pct'    => $totalEvents > 0 ? round(($row['events'] / $totalEvents) * 100, 1) : 0.0,
            ];
        }
        usort($isps, fn($a, $b) => $b['events'] <=> $a['events']);

        // Format Devices
        $devices = [];
        foreach ($deviceStats as $d) {
            if ($d['events'] === 0) {
                continue;
            }
            $devices[] = [
                'category'   => $d['category'],
                'events'     => $d['events'],
                'unique_ips' => count($d['ips']),
                'share_pct'  => $totalEvents > 0 ? round(($d['events'] / $totalEvents) * 100, 1) : 0.0,
            ];
        }
        usort($devices, fn($a, $b) => $b['events'] <=> $a['events']);

        // Format Clients
        $clients = [];
        foreach ($clientStats as $cl) {
            $clients[] = [
                'name'       => $cl['name'],
                'category'   => $cl['category'],
                'events'     => $cl['events'],
                'unique_ips' => count($cl['ips']),
                'share_pct'  => $totalEvents > 0 ? round(($cl['events'] / $totalEvents) * 100, 1) : 0.0,
            ];
        }
        usort($clients, fn($a, $b) => $b['events'] <=> $a['events']);

        // Format Top Attacking IPs
        $topIps = [];
        foreach ($ipStats as $row) {
            arsort($row['events_breakdown']);
            $row['top_event'] = (string)array_key_first($row['events_breakdown']);
            unset($row['first_ts'], $row['last_ts']);
            $topIps[] = $row;
        }
        usort($topIps, fn($a, $b) => $b['events'] <=> $a['events']);

        // Format Map Points
        $mapPoints = [];
        foreach ($mapBuckets as $pt) {
            arsort($pt['net_counts']);
            $mapPoints[] = [
                'lat'          => $pt['lat'],
                'lon'          => $pt['lon'],
                'city'         => $pt['city'],
                'region'       => $pt['region'],
                'country'      => $pt['country'],
                'country_code' => $pt['country_code'],
                'events'       => $pt['events'],
                'unique_ips'   => count($pt['ips']),
                'banned_ips'   => $pt['banned_ips'],
                'network_type' => (string)array_key_first($pt['net_counts']),
            ];
        }
        usort($mapPoints, fn($a, $b) => $b['events'] <=> $a['events']);

        // Format Timeline
        if ($window === 'all') {
            ksort($timelineBuckets);
            $timelineBuckets = array_slice($timelineBuckets, -30, null, true);
        }
        $timeline = [];
        foreach ($timelineBuckets as $tb) {
            $timeline[] = [
                'key'        => $tb['key'],
                'label'      => $tb['label'],
                'events'     => $tb['events'],
                'unique_ips' => count($tb['ips']),
            ];
        }

        // Format Event Types
        arsort($eventTypeStats);
        $eventTypes = [];
        foreach ($eventTypeStats as $evName => $cnt) {
            $eventTypes[] = [
                'event'     => $evName,
                'count'     => $cnt,
                'share_pct' => $totalEvents > 0 ? round(($cnt / $totalEvents) * 100, 1) : 0.0,
            ];
        }

        $uniqueCountries = 0;
        foreach ($countries as $c) {
            if (!in_array($c['country_code'], ['XX', 'LOCAL'], true)) {
                $uniqueCountries++;
            }
        }
        $topCountry = $countries[0] ?? null;

        return [
            'window'       => $window,
            'event_filter' => $eventFilter ?: '',
            'generated_at' => gmdate('c'),
            'kpi'          => [
                'total_events'            => $totalEvents,
                'unique_ips'              => count($ipStats),
                'unique_countries'        => $uniqueCountries,
                'unique_cities'           => count($cities),
                'active_bans'             => count($bans),
                'suspicious_infra_events' => $suspiciousInfraEvents,
                'suspicious_infra_pct'    => $totalEvents > 0 ? round(($suspiciousInfraEvents / $totalEvents) * 100, 1) : 0.0,
                'bot_events'              => $botEvents,
                'bot_pct'                 => $totalEvents > 0 ? round(($botEvents / $totalEvents) * 100, 1) : 0.0,
                'top_country'             => $topCountry['country'] ?? null,
                'top_country_code'        => $topCountry['country_code'] ?? null,
                'top_country_pct'         => $topCountry['share_pct'] ?? 0.0,
            ],
            'countries'     => array_slice($countries, 0, 15),
            'cities'        => array_slice($cities, 0, 15),
            'continents'    => $continents,
            'network_types' => $networkTypes,
            'isps'          => array_slice($isps, 0, 12),
            'devices'       => $devices,
            'clients'       => array_slice($clients, 0, 10),
            'event_types'   => $eventTypes,
            'top_ips'       => array_slice($topIps, 0, 25),
            'map_points'    => array_slice($mapPoints, 0, 60),
            'timeline'      => $timeline,
        ];
    }

    private static function initTimeline(string $window): array
    {
        $buckets = [];
        $now = time();

        if ($window === '24h') {
            $start = $now - 23 * 3600;
            for ($i = 0; $i < 24; $i++) {
                $t = $start + $i * 3600;
                $k = gmdate('Y-m-d H:00', $t);
                $buckets[$k] = [
                    'key'    => $k,
                    'label'  => gmdate('H:00', $t),
                    'events' => 0,
                    'ips'    => [],
                ];
            }
            return $buckets;
        }

        if ($window === '7d' || $window === '30d') {
            $days = $window === '7d' ? 7 : 30;
            $start = strtotime(gmdate('Y-m-d 00:00:00', $now) . ' -' . ($days - 1) . ' days');
            for ($i = 0; $i < $days; $i++) {
                $t = $start + $i * 86400;
                $k = gmdate('Y-m-d', $t);
                $buckets[$k] = [
                    'key'    => $k,
                    'label'  => gmdate('m-d', $t),
                    'events' => 0,
                    'ips'    => [],
                ];
            }
        }

        return $buckets;
    }

    private static function fallbackGeo(string $ip, array $hint): array
    {
        return [
            'ip'             => $ip,
            'continent_code' => 'XX',
            'continent'      => 'Unknown',
            'country_code'   => strtoupper((string)($hint['country_code'] ?? 'XX')),
            'country'        => (string)($hint['country_code'] ?? 'Chưa xác định'),
            'region'         => (string)($hint['region'] ?? ''),
            'city'           => (string)($hint['city'] ?? ''),
            'lat'            => null,
            'lon'            => null,
            'isp'            => '',
            'org'            => '',
            'asn'            => '',
            'is_proxy'       => false,
            'is_hosting'     => false,
            'is_mobile'      => false,
            'network_type'   => 'unknown',
        ];
    }

    /**
     * Classify User-Agent into demographic client family & device category.
     *
     * @return array{category: string, client: string}
     */
    public static function parseUserAgent(string $ua): array
    {
        $ua = trim($ua);
        if ($ua === '') {
            return ['category' => 'bot_script', 'client' => 'Empty User-Agent'];
        }

        $low = strtolower($ua);

        // Automated scripts, HTTP libraries, scanners & bots
        $botPatterns = [
            'python-requests' => 'python-requests',
            'python-urllib'   => 'python-urllib',
            'aiohttp'         => 'Python aiohttp',
            'httpx'           => 'Python httpx',
            'curl/'           => 'cURL',
            'wget/'           => 'Wget',
            'go-http-client'  => 'Go-http-client',
            'axios/'          => 'Axios / Node.js',
            'node-fetch'      => 'Node-fetch',
            'undici'          => 'Node Undici',
            'postmanruntime'  => 'Postman',
            'insomnia'        => 'Insomnia',
            'headlesschrome'  => 'Headless Chrome',
            'playwright'      => 'Playwright Bot',
            'puppeteer'       => 'Puppeteer Bot',
            'selenium'        => 'Selenium Bot',
            'sqlmap'          => 'SQLMap Scanner',
            'nikto'           => 'Nikto Scanner',
            'nuclei'          => 'Nuclei Scanner',
            'masscan'         => 'Masscan',
            'zgrab'           => 'ZGrab Scanner',
            'nmap'            => 'Nmap',
            'scrapy'          => 'Scrapy Bot',
            'libwww-perl'     => 'Perl LWP',
            'guzzlehttp'      => 'PHP Guzzle',
            'okhttp'          => 'OkHttp Client',
            'java/'           => 'Java HTTP',
            'apache-http'     => 'Apache HttpClient',
            'bot'             => 'Generic Bot / Crawler',
            'spider'          => 'Web Spider',
            'crawler'         => 'Web Crawler',
            'scanner'         => 'Security Scanner',
        ];

        foreach ($botPatterns as $needle => $label) {
            if (str_contains($low, $needle)) {
                return ['category' => 'bot_script', 'client' => $label];
            }
        }

        $isMobile = str_contains($low, 'iphone')
            || str_contains($low, 'ipad')
            || str_contains($low, 'android')
            || str_contains($low, 'mobile');

        if ($isMobile) {
            if (str_contains($low, 'iphone') || str_contains($low, 'ipad')) {
                if (str_contains($low, 'crios')) {
                    return ['category' => 'mobile', 'client' => 'Chrome (iOS)'];
                }
                return ['category' => 'mobile', 'client' => 'Safari (iOS)'];
            }
            if (str_contains($low, 'chrome/')) {
                return ['category' => 'mobile', 'client' => 'Chrome (Android)'];
            }
            if (str_contains($low, 'firefox/')) {
                return ['category' => 'mobile', 'client' => 'Firefox (Mobile)'];
            }
            return ['category' => 'mobile', 'client' => 'Mobile Browser'];
        }

        if (str_contains($low, 'mozilla/')) {
            if (str_contains($low, 'edg/')) {
                return ['category' => 'desktop', 'client' => 'Microsoft Edge'];
            }
            if (str_contains($low, 'opr/') || str_contains($low, 'opera')) {
                return ['category' => 'desktop', 'client' => 'Opera'];
            }
            if (str_contains($low, 'chrome/')) {
                return ['category' => 'desktop', 'client' => 'Google Chrome'];
            }
            if (str_contains($low, 'firefox/')) {
                return ['category' => 'desktop', 'client' => 'Mozilla Firefox'];
            }
            if (str_contains($low, 'safari/')) {
                return ['category' => 'desktop', 'client' => 'Safari (Desktop)'];
            }
            return ['category' => 'desktop', 'client' => 'Desktop Browser'];
        }

        return ['category' => 'other', 'client' => mb_substr($ua, 0, 32)];
    }
}
