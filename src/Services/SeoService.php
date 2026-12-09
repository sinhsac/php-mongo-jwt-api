<?php
declare(strict_types=1);

namespace App\Services;

use App\Config;
use App\Security\SecurityHeaders;

/**
 * Dynamic SEO Engine for Google Search compliance:
 * - Dynamic robots.txt & multilingual XML sitemap (with xhtml:link hreflang)
 * - Server-side canonical URL, Open Graph, Twitter Card, hreflang & JSON-LD injection
 * - Server-side rendered Pricing cards (prevents CLS & ensures Googlebot indexes offers)
 */
class SeoService
{
    public static function baseUrl(): string
    {
        return Config::appUrl();
    }

    public static function detectLang(): string
    {
        $q = strtolower(trim((string)($_GET['lang'] ?? '')));
        return $q === 'en' ? 'en' : 'vi';
    }

    public static function serveRobotsTxt(string $method = 'GET'): void
    {
        $base = self::baseUrl();
        SecurityHeaders::apply(false);
        header('Content-Type: text/plain; charset=utf-8');
        header('Cache-Control: public, max-age=3600');
        header_remove('X-Robots-Tag');

        $lines = [
            'User-agent: *',
            'Allow: /',
            'Allow: /docs',
            'Disallow: /dashboard/',
            'Disallow: /f/',
            'Disallow: /admin/',
            'Disallow: /auth/',
            'Disallow: /login',
            'Disallow: /register',
            'Disallow: /logout',
            'Disallow: /me',
            'Disallow: /data/',
            'Disallow: /schemas',
            'Disallow: /api-keys',
            'Disallow: /webhooks',
            'Disallow: /projects',
            'Disallow: /public/',
            'Disallow: /plan-requests',
            'Disallow: /analytics/',
            'Disallow: /events/',
            'Disallow: /health',
            'Disallow: /plans',
            'Disallow: /openapi.yaml',
            'Disallow: /openapi.json',
            '',
            "Sitemap: {$base}/sitemap.xml",
            '',
        ];

        if ($method !== 'HEAD') {
            echo implode("\n", $lines);
        }
        exit;
    }

    public static function serveSitemapXml(string $method = 'GET'): void
    {
        $base = self::baseUrl();
        $lastmod = gmdate('Y-m-d');
        $e = static fn(string $s): string => htmlspecialchars($s, ENT_XML1 | ENT_QUOTES, 'UTF-8');

        $homeVi = $e($base . '/');
        $homeEn = $e($base . '/?lang=en');
        $docsUrl = $e($base . '/docs');

        SecurityHeaders::apply(false);
        header('Content-Type: application/xml; charset=utf-8');
        header('Cache-Control: public, max-age=3600');
        header_remove('X-Robots-Tag');

        $xml = <<<XML
<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"
        xmlns:xhtml="http://www.w3.org/1999/xhtml">
  <url>
    <loc>{$homeVi}</loc>
    <xhtml:link rel="alternate" hreflang="vi" href="{$homeVi}" />
    <xhtml:link rel="alternate" hreflang="en" href="{$homeEn}" />
    <xhtml:link rel="alternate" hreflang="x-default" href="{$homeVi}" />
    <lastmod>{$lastmod}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>1.0</priority>
  </url>
  <url>
    <loc>{$homeEn}</loc>
    <xhtml:link rel="alternate" hreflang="vi" href="{$homeVi}" />
    <xhtml:link rel="alternate" hreflang="en" href="{$homeEn}" />
    <xhtml:link rel="alternate" hreflang="x-default" href="{$homeVi}" />
    <lastmod>{$lastmod}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>0.9</priority>
  </url>
  <url>
    <loc>{$docsUrl}</loc>
    <lastmod>{$lastmod}</lastmod>
    <changefreq>weekly</changefreq>
    <priority>0.8</priority>
  </url>
</urlset>
XML;

        if ($method !== 'HEAD') {
            echo $xml;
        }
        exit;
    }

    public static function renderLanding(string $templatePath, string $method = 'GET'): void
    {
        $html = (string)file_get_contents($templatePath);
        $base = self::baseUrl();
        $lang = self::detectLang();
        $e = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        $homeVi = $base . '/';
        $homeEn = $base . '/?lang=en';
        $canonical = $lang === 'en' ? $homeEn : $homeVi;
        $ogImage = $base . '/og-image.png';

        if ($lang === 'en') {
            $title = 'Dynamic API Platform — REST API, FIDO2 Passkeys, OAuth 2.0/OIDC SSO & Anti-DDoS Shield';
            $desc  = 'Launch dynamic REST APIs on MongoDB with FIDO2 Passkeys, OAuth 2.0/OIDC SSO, CIBA transaction signing, Public Analytics, Headless CMS, 7-channel Webhooks & Pre-DB Anti-DDoS.';
            $ogLocale = 'en_US';
            $ogLocaleAlt = 'vi_VN';
        } else {
            $title = 'Dynamic API Platform — REST API động, FIDO2 Passkeys, OAuth/OIDC SSO & Khiên Anti-DDoS';
            $desc  = 'Khởi tạo REST API động trên MongoDB, xác thực FIDO2 Passkeys, OAuth 2.0/OIDC SSO, ký duyệt giao dịch CIBA, Public Analytics, 7 kênh Webhook và khiên Anti-DDoS kèm GeoIP.';
            $ogLocale = 'vi_VN';
            $ogLocaleAlt = 'en_US';
        }

        $hreflang = implode("\n  ", [
            '<link rel="alternate" hreflang="vi" href="' . $e($homeVi) . '" />',
            '<link rel="alternate" hreflang="en" href="' . $e($homeEn) . '" />',
            '<link rel="alternate" hreflang="x-default" href="' . $e($homeVi) . '" />',
        ]);

        // Load live plans safely (fallback to defaults if DB temporarily unavailable)
        try {
            $plans = QuotaService::getAllPlans();
        } catch (\Throwable $ex) {
            $plans = QuotaService::defaultPlans();
        }

        $jsonLd = self::buildLandingJsonLd($base, $canonical, $ogImage, $lang, $plans);
        $ssrPricing = self::renderPricingCardsHtml($plans, $lang);

        $replacements = [
            '{{SEO_LANG}}'           => $lang,
            '{{SEO_TITLE}}'          => $e($title),
            '{{SEO_DESCRIPTION}}'    => $e($desc),
            '{{SEO_CANONICAL}}'      => $e($canonical),
            '{{SEO_OG_LOCALE}}'      => $ogLocale,
            '{{SEO_OG_LOCALE_ALT}}'  => $ogLocaleAlt,
            '{{SEO_OG_IMAGE}}'       => $e($ogImage),
            '{{SEO_HREFLANG_LINKS}}' => $hreflang,
            '{{SEO_JSON_LD}}'        => $jsonLd,
            '{{SSR_PRICING_HTML}}'   => $ssrPricing,
        ];

        $rendered = strtr($html, $replacements);

        SecurityHeaders::apply(true, false);
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: public, max-age=60, stale-while-revalidate=300');
        header('Vary: Accept-Encoding');
        if ($method !== 'HEAD') {
            echo $rendered;
        }
        exit;
    }

    public static function renderDocs(string $templatePath, string $method = 'GET'): void
    {
        $html = (string)file_get_contents($templatePath);
        $base = self::baseUrl();
        $e = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

        $canonical = $base . '/docs';
        $ogImage   = $base . '/og-image.png';
        $title     = 'Tài liệu API tương tác (OpenAPI 3.1) — Dynamic API Platform';
        $desc      = 'Tài liệu OpenAPI 3.1 tương tác cho Dynamic API Platform: JWT Auth, Dynamic CRUD /data/{schema}, Public Analytics, Batch Ingest, Headless CMS, Hosted Forms và Webhooks.';

        $jsonLdObj = [
            '@context'    => 'https://schema.org',
            '@type'       => 'TechArticle',
            'headline'    => $title,
            'description' => $desc,
            'url'         => $canonical,
            'inLanguage'  => ['vi', 'en'],
            'publisher'   => [
                '@type' => 'Organization',
                'name'  => 'Dynamic API Platform',
                'url'   => $base . '/',
                'logo'  => [
                    '@type' => 'ImageObject',
                    'url'   => $base . '/apple-touch-icon.png',
                ],
            ],
        ];

        $jsonLd = json_encode($jsonLdObj, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);

        $rendered = strtr($html, [
            '{{SEO_TITLE}}'       => $e($title),
            '{{SEO_DESCRIPTION}}' => $e($desc),
            '{{SEO_CANONICAL}}'   => $e($canonical),
            '{{SEO_OG_IMAGE}}'    => $e($ogImage),
            '{{SEO_JSON_LD}}'     => $jsonLd ?: '{}',
        ]);

        SecurityHeaders::apply(true, true);
        header('Content-Type: text/html; charset=utf-8');
        header('Cache-Control: public, max-age=300');
        if ($method !== 'HEAD') {
            echo $rendered;
        }
        exit;
    }

    private static function buildLandingJsonLd(string $base, string $canonical, string $ogImage, string $lang, array $plans): string
    {
        $offers = [];
        foreach (['free', 'pro', 'business'] as $key) {
            if (empty($plans[$key])) {
                continue;
            }
            $p = $plans[$key];
            $price = $lang === 'en' ? (float)($p['price_usd'] ?? 0) : (float)($p['price_vnd'] ?? 0);
            $currency = $lang === 'en' ? 'USD' : 'VND';
            $offers[] = [
                '@type'         => 'Offer',
                'name'          => (string)($p['label'] ?? ucfirst($key)),
                'price'         => (string)$price,
                'priceCurrency' => $currency,
                'availability'  => 'https://schema.org/InStock',
                'url'           => $base . '/#pricing',
            ];
        }

        $faqs = $lang === 'en' ? [
            [
                'q' => 'What is Dynamic API Platform used for?',
                'a' => 'Dynamic API Platform lets developers launch instant MongoDB REST APIs, add FIDO2 Passkeys & OAuth 2.0/OIDC SSO, sign transactions with biometric Dynamic Linking, collect website analytics, serve Headless CMS content, publish Hosted Forms, and dispatch alerts across 7 Webhook channels.',
            ],
            [
                'q' => 'How do Passkeys, OAuth 2.0/OIDC SSO, and FIDO2 Transaction Confirmations work?',
                'a' => 'The platform includes native WebAuthn/FIDO2 Passkeys (Web & Android via /.well-known/assetlinks.json), an RS256 OAuth 2.0/OIDC Identity Provider (PKCE S256, Refresh Token Rotation), inline Step-Up transaction signing (/approvals/execute), and decoupled CIBA confirmations (/confirmations) with signed PATCH callbacks.',
            ],
            [
                'q' => 'How does the Anti-DDoS, GeoIP, and Anti-Spam protection work?',
                'a' => 'Every request passes through a sub-1ms local sliding-window rate limiter before touching MongoDB, with automatic IP banning, real-time GeoIP/ASN attack demographics, wave-warped GD PNG CAPTCHA, SHA-256 Proof-of-Work, honeypot traps, and disposable email blocking.',
            ],
            [
                'q' => 'Can I use the free hosted Cloud or self-host with Docker?',
                'a' => 'Both! The Free Cloud plan includes Dynamic CRUD, Passkeys, OIDC Apps, Public API Keys, Hosted Forms, and 7-channel Webhooks. Or self-host the complete stack in one command using our multi-arch GHCR Docker image (amd64/arm64) and standalone docker-compose.yml.',
            ],
        ] : [
            [
                'q' => 'Dynamic API Platform dùng để làm gì?',
                'a' => 'Dynamic API Platform giúp khởi tạo REST API động trên MongoDB tức thì, cung cấp định danh FIDO2 Passkeys & OAuth 2.0/OIDC SSO, ký duyệt giao dịch sinh trắc học, thu thập Analytics, làm Headless CMS, tạo Hosted Form chống spam và gửi cảnh báo qua 7 kênh Webhook.',
            ],
            [
                'q' => 'Nền tảng hỗ trợ Passkeys, OAuth 2.0/OIDC và ký duyệt giao dịch FIDO2 như thế nào?',
                'a' => 'Hệ thống tích hợp sẵn WebAuthn/FIDO2 Passkeys (Web & Android qua /.well-known/assetlinks.json), OAuth 2.0/OIDC Identity Provider (RS256 JWKS, PKCE S256, Refresh Token Rotation) cùng API duyệt giao dịch Step-Up (/approvals/execute) và xác nhận ngoài băng CIBA (/confirmations) có callback PATCH tự động.',
            ],
            [
                'q' => 'Cơ chế chống DDoS, GeoIP và chống Spam hoạt động ra sao?',
                'a' => 'Mọi request đi qua Sliding-Window Rate Limiter cục bộ dưới 1ms trước khi chạm MongoDB, tự động khóa IP tấn công kèm thống kê địa lý GeoIP/ASN, kết hợp ảnh GD PNG CAPTCHA uốn sóng, SHA-256 Proof-of-Work, Honeypot và chặn email tạm.',
            ],
            [
                'q' => 'Tôi có thể dùng Cloud miễn phí hoặc tự triển khai bằng Docker không?',
                'a' => 'Cả hai! Gói Free trên Cloud cung cấp đầy đủ Dynamic CRUD, Passkeys, OIDC Apps, Public API Keys, Hosted Forms và 7 kênh Webhooks. Ngoài ra bạn có thể tự host trọn gói bằng đúng 1 lệnh Docker Compose từ image đa kiến trúc GHCR (amd64/arm64).',
            ],
        ];

        $faqEntities = array_map(static fn(array $item): array => [
            '@type'          => 'Question',
            'name'           => $item['q'],
            'acceptedAnswer' => [
                '@type' => 'Answer',
                'text'  => $item['a'],
            ],
        ], $faqs);

        $graph = [
            '@context' => 'https://schema.org',
            '@graph'   => [
                [
                    '@type' => 'Organization',
                    '@id'   => $base . '/#organization',
                    'name'  => 'Dynamic API Platform',
                    'url'   => $base . '/',
                    'logo'  => [
                        '@type'  => 'ImageObject',
                        'url'    => $base . '/apple-touch-icon.png',
                        'width'  => 180,
                        'height' => 180,
                    ],
                ],
                [
                    '@type'      => 'WebSite',
                    '@id'        => $base . '/#website',
                    'url'        => $base . '/',
                    'name'       => 'Dynamic API Platform',
                    'inLanguage' => ['vi', 'en'],
                    'publisher'  => ['@id' => $base . '/#organization'],
                ],
                [
                    '@type'               => 'SoftwareApplication',
                    '@id'                 => $base . '/#software',
                    'name'                => 'Dynamic API Platform',
                    'applicationCategory' => 'DeveloperApplication',
                    'operatingSystem'     => 'Web, Linux, Cloud',
                    'softwareVersion'     => '4.0',
                    'url'                 => $canonical,
                    'image'               => $ogImage,
                    'description'         => $lang === 'en'
                        ? 'Dynamic REST API, FIDO2 Passkeys, OAuth 2.0/OIDC SSO, Transaction Confirmations, 7-Channel Webhooks & Pre-DB Anti-DDoS Platform built on PHP 8 and MongoDB.'
                        : 'Nền tảng Dynamic REST API, FIDO2 Passkeys, OAuth 2.0/OIDC SSO, Ký duyệt giao dịch, 7 kênh Webhook và Khiên Anti-DDoS trên PHP 8 và MongoDB.',
                    'offers'              => $offers,
                    'publisher'           => ['@id' => $base . '/#organization'],
                ],
                [
                    '@type'      => 'FAQPage',
                    '@id'        => $base . '/#faq',
                    'mainEntity' => $faqEntities,
                ],
            ],
        ];

        return json_encode($graph, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE) ?: '{}';
    }

    private static function renderPricingCardsHtml(array $plans, string $lang): string
    {
        $e = static fn(string $s): string => htmlspecialchars($s, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $labels = $lang === 'en' ? [
            'popular'   => 'Most Popular',
            'per_month' => '/ month',
            'free'      => 'Free',
            'cta_free'  => 'Start Free',
            'cta_paid'  => 'Choose This Plan',
            'rows'      => [
                'documents'        => 'Documents',
                'public_req_month' => 'Public API / month',
                'api_keys'         => 'API Keys',
                'schemas'          => 'Schemas & Forms',
                'webhooks'         => 'Webhooks / Telegram',
                'projects'         => 'Projects / Workspaces',
            ],
        ] : [
            'popular'   => 'Phổ biến nhất',
            'per_month' => '/ tháng',
            'free'      => 'Miễn phí',
            'cta_free'  => 'Bắt đầu miễn phí',
            'cta_paid'  => 'Đăng ký gói này',
            'rows'      => [
                'documents'        => 'Bản ghi (Documents)',
                'public_req_month' => 'Public API / tháng',
                'api_keys'         => 'API Keys',
                'schemas'          => 'Schemas & Forms',
                'webhooks'         => 'Webhooks / Telegram',
                'projects'         => 'Projects / Workspaces',
            ],
        ];

        $cards = [];
        foreach (['free', 'pro', 'business'] as $key) {
            if (empty($plans[$key])) {
                continue;
            }
            $p = $plans[$key];
            $desc = $lang === 'en'
                ? (string)($p['description_en'] ?? $p['description_vi'] ?? '')
                : (string)($p['description_vi'] ?? $p['description_en'] ?? '');
            $numPrice = $lang === 'en' ? (float)($p['price_usd'] ?? 0) : (float)($p['price_vnd'] ?? 0);
            $isFree = $numPrice <= 0;
            $priceStr = $isFree
                ? $labels['free']
                : ($lang === 'en' ? ('$' . number_format($numPrice, 0)) : (number_format($numPrice, 0, ',', '.') . 'đ'));

            $highlighted = !empty($p['highlighted']);
            $borderCls = $highlighted
                ? 'border-2 border-brand-600 dark:border-brand-500 shadow-xl shadow-brand-600/10 ring-1 ring-brand-600/10'
                : 'border border-slate-200 dark:border-slate-800';
            $btnCls = $highlighted
                ? 'bg-brand-600 hover:bg-brand-700 text-white shadow-md shadow-brand-600/25'
                : 'bg-slate-900 dark:bg-slate-800 hover:bg-brand-600 text-white';

            $badge = $highlighted
                ? '<span class="text-[10px] font-bold uppercase tracking-wider px-2.5 py-1 rounded-full bg-brand-100 dark:bg-brand-950 text-brand-700 dark:text-brand-300">' . $e($labels['popular']) . '</span>'
                : '';

            $liHtml = '';
            foreach ($labels['rows'] as $field => $rowLabel) {
                $val = number_format((int)($p[$field] ?? 0));
                $liHtml .= '<li class="flex items-center justify-between gap-2">'
                    . '<span class="inline-flex items-center gap-2">'
                    . '<span class="w-4 h-4 rounded-full bg-emerald-100 dark:bg-emerald-950/70 text-emerald-600 dark:text-emerald-400 flex items-center justify-center text-[10px] font-bold shrink-0">✓</span>'
                    . '<span>' . $e($rowLabel) . '</span>'
                    . '</span>'
                    . '<strong class="font-mono text-slate-900 dark:text-white">' . $e($val) . '</strong>'
                    . '</li>';
            }

            $href = $isFree ? './dashboard/#register' : "./dashboard/?plan={$key}#register";
            $cta  = $isFree ? $labels['cta_free'] : $labels['cta_paid'];
            $per  = $isFree ? '' : '<span class="text-xs text-slate-500">' . $e($labels['per_month']) . '</span>';

            $cards[] = '<div class="relative rounded-2xl bg-white dark:bg-slate-900 ' . $borderCls . ' p-6 sm:p-7 flex flex-col justify-between">'
                . '<div>'
                . '<div class="flex items-center justify-between gap-2">'
                . '<h3 class="text-lg font-bold text-slate-900 dark:text-white">' . $e((string)($p['label'] ?? ucfirst($key))) . '</h3>'
                . $badge
                . '</div>'
                . '<p class="mt-2 text-xs sm:text-sm text-slate-500 dark:text-slate-400 min-h-[2.5rem]">' . $e($desc) . '</p>'
                . '<div class="mt-5 flex items-baseline gap-1.5">'
                . '<span class="text-3xl sm:text-4xl font-extrabold tracking-tight text-slate-900 dark:text-white">' . $e($priceStr) . '</span>'
                . $per
                . '</div>'
                . '<ul class="mt-6 space-y-2.5 text-xs sm:text-sm text-slate-600 dark:text-slate-300 border-t border-slate-100 dark:border-slate-800 pt-5">'
                . $liHtml
                . '</ul>'
                . '</div>'
                . '<a href="' . $e($href) . '" class="mt-7 w-full text-center py-3 rounded-xl text-sm font-semibold transition ' . $btnCls . '">' . $e($cta) . '</a>'
                . '</div>';
        }

        return implode("\n", $cards);
    }
}
