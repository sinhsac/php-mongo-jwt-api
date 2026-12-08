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
        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
            || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
            || ((int)($_SERVER['SERVER_PORT'] ?? 80) === 443);

        $scheme = $isHttps ? 'https' : 'http';
        $rawHost = (string)($_SERVER['HTTP_HOST'] ?? 'localhost');
        // Strip any unexpected characters from Host header
        $host = preg_replace('/[^a-zA-Z0-9\.\-:\[\]]/', '', $rawHost) ?: 'localhost';
        $basePath = rtrim((string)Config::get('base_path', ''), '/');

        return "{$scheme}://{$host}{$basePath}";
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
            $title = 'Dynamic API Platform — REST API, Headless CMS, Analytics & Anti-DDoS Shield';
            $desc  = 'Launch dynamic REST APIs on MongoDB Atlas with JWT auth, Public Analytics, Headless CMS, Hosted Forms, Telegram alerts, SMTP/DKIM email & multi-layer Anti-DDoS shield.';
            $ogLocale = 'en_US';
            $ogLocaleAlt = 'vi_VN';
        } else {
            $title = 'Dynamic API Platform — Nền tảng REST API động, Analytics & Khiên Anti-DDoS';
            $desc  = 'Khởi tạo REST API động tức thì trên MongoDB Atlas, tích hợp Public Analytics, Headless CMS, Hosted Form, cảnh báo Telegram, SMTP chống Spam và khiên Anti-DDoS đa tầng.';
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
                'a' => 'Dynamic API Platform lets developers launch instant MongoDB Atlas REST APIs, collect website analytics via sendBeacon or pixel, serve Headless CMS content, publish anti-spam Hosted Forms, and receive instant Telegram or Webhook alerts without building a backend from scratch.',
            ],
            [
                'q' => 'How does the Anti-DDoS and Anti-Spam protection work?',
                'a' => 'Every request passes through a pre-database local sliding-window rate limiter (<1ms) with automatic IP banning, Apache request-size guards, and a 5-layer registration shield combining SVG CAPTCHA, SHA-256 Proof-of-Work, honeypot traps, and disposable email blocking.',
            ],
            [
                'q' => 'Can I start for free and upgrade later?',
                'a' => 'Yes. The Free plan includes full Dynamic CRUD, Public API Keys, Hosted Forms, and Webhooks. You can submit an upgrade request to Pro or Business directly from the Dashboard at any time.',
            ],
        ] : [
            [
                'q' => 'Dynamic API Platform dùng để làm gì?',
                'a' => 'Dynamic API Platform giúp khởi tạo REST API động trên MongoDB Atlas tức thì, thu thập dữ liệu website (Analytics / Lead), làm Headless CMS, tạo biểu mẫu công khai Hosted Form chống spam và nhận thông báo Telegram / Webhook mà không cần tự viết backend.',
            ],
            [
                'q' => 'Cơ chế chống DDoS và chống Spam hoạt động như thế nào?',
                'a' => 'Mọi request đi qua bộ lọc Sliding-Window Rate Limiter cục bộ trước khi chạm MongoDB (<1ms), tự động khóa IP tấn công, kết hợp 5 lớp chống spam đăng ký gồm SVG CAPTCHA, SHA-256 Proof-of-Work, Honeypot và chặn email tạm.',
            ],
            [
                'q' => 'Tôi có thể dùng miễn phí trước rồi nâng cấp gói sau không?',
                'a' => 'Có. Gói Free hỗ trợ đầy đủ Dynamic CRUD, Public API Key, Hosted Forms và Webhooks. Khi nhu cầu tăng lên, bạn có thể gửi yêu cầu nâng cấp lên gói Pro hoặc Business ngay trong Dashboard.',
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
                    'softwareVersion'     => '3.2',
                    'url'                 => $canonical,
                    'image'               => $ogImage,
                    'description'         => $lang === 'en'
                        ? 'Dynamic REST API, Public Analytics, Headless CMS, Hosted Forms & Pre-DB Anti-DDoS Platform built on PHP 8 and MongoDB Atlas.'
                        : 'Nền tảng Dynamic REST API, Public Analytics, Headless CMS, Hosted Forms và Khiên Anti-DDoS trên PHP 8 và MongoDB Atlas.',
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
