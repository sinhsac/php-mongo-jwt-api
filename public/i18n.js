/**
 * Shared Multilingual i18n Engine (Vietnamese / English)
 * Used across Landing Page, Dashboard, Hosted Form, and API Docs.
 */
(function (global) {
  const dict = {
    vi: {
      // Common
      lang_code: 'VI',
      brand_sub: 'Nền tảng API & Analytics Doanh nghiệp',
      home: 'Trang chủ',
      dashboard: 'Dashboard',
      api_docs: 'Tài liệu API',
      login: 'Đăng nhập',
      register: 'Đăng ký',
      logout: 'Đăng xuất',
      get_started: 'Bắt đầu',
      get_started_now: 'Bắt đầu ngay',
      save: 'Lưu',
      save_changes: 'Lưu thay đổi',
      cancel: 'Hủy',
      close: 'Đóng',
      confirm: 'Xác nhận',
      delete: 'Xóa',
      edit: 'Sửa',
      view: 'Xem',
      create: 'Tạo',
      copy: 'Sao chép',
      copied: 'Đã chép ✓',
      refresh: 'Làm mới',
      search: 'Tìm',
      loading: 'Đang xử lý...',
      on: 'Đang bật',
      off: 'Tạm tắt',
      all: 'Tất cả',
      none: 'Không có',
      free_label: 'Miễn phí',
      per_month: '/ tháng',
      popular: 'Phổ biến nhất',
      current_plan: 'Gói hiện tại',

      // Landing Navbar & Hero
      nav_features: 'Tính năng',
      nav_identity: 'FIDO2 & OIDC',
      nav_security: 'Khiên bảo mật',
      nav_sdk: 'SDK',
      nav_pricing: 'Bảng giá',
      nav_faq: 'FAQ',
      nav_quickstart: 'Tích hợp',
      status_checking: 'Đang kiểm tra...',
      status_online: 'Hệ thống hoạt động',
      status_maint: 'Đang bảo trì',
      status_offline: 'Không thể kết nối',
      hero_badge: 'FIDO2 Passkeys & OAuth/OIDC SSO • Pre-DB Anti-DDoS • Docker Ready',
      hero_h1_pre: 'Nền tảng ',
      hero_h1_highlight: 'Dynamic API & Identity',
      hero_h1_post: ' chuẩn doanh nghiệp',
      hero_desc: 'Khởi tạo REST API động trên MongoDB, xác thực không mật khẩu với FIDO2 Passkeys, cấp phát OAuth 2.0/OIDC SSO, ký duyệt giao dịch CIBA, cảnh báo 7 kênh Webhook và khiên Anti-DDoS kèm GeoIP Demographics.',
      hero_cta_dash: 'Mở Dashboard quản trị',
      hero_cta_docs: 'Tài liệu API tương tác',
      trust_1_val: '<1ms',
      trust_1_lbl: 'Chặn DDoS + GeoIP',
      trust_2_val: 'FIDO2 + OIDC',
      trust_2_lbl: 'Passkeys & SSO IdP',
      trust_3_val: '7 Kênh',
      trust_3_lbl: 'Webhook & Templates',

      // Landing Features (9 Cards)
      feat_eyebrow: 'Tính năng cốt lõi',
      feat_title: 'Mọi thứ bạn cần để vận hành API, Định danh & Bảo mật',
      feat_sub: 'Từ Dynamic CRUD, Headless CMS, Passkeys/OIDC SSO đến duyệt giao dịch FIDO2 và Anti-DDoS đa tầng — sẵn sàng dùng Cloud miễn phí hoặc tự triển khai Docker.',
      f1_title: 'Dynamic CRUD, Strict Schema & Auto-TTL',
      f1_desc: 'Lưu trữ và truy vấn JSON tức thì qua /data/{schema} với lọc ?q=, khoảng giá/ngày, kiểm tra JSON Schema nghiêm ngặt và tự động dọn dữ liệu cũ theo ngày.',
      f2_title: 'Public Analytics, Headless CMS & Batch',
      f2_desc: 'Nhúng sendBeacon, Batch Ingest 50 sự kiện/lần, Pixel 1x1 hoặc đọc dữ liệu công khai (scope read) có ẩn trường nhạy cảm và Domain Whitelist.',
      f3_title: 'WebAuthn / FIDO2 Passkeys & Android App Links',
      f3_desc: 'Đăng nhập không mật khẩu bằng Face ID, Touch ID, Windows Hello, YubiKey và Android Passkeys qua /.well-known/assetlinks.json & apk-key-hash.',
      f4_title: 'OAuth 2.0 & OpenID Connect (OIDC) SSO IdP',
      f4_desc: 'Identity Provider chuẩn RFC với /.well-known/openid-configuration, RS256 JWKS, PKCE S256, Refresh Token Rotation, màn hình Consent và quản lý OAuth Apps.',
      f5_title: 'Duyệt giao dịch FIDO2 & Decoupled Confirmation',
      f5_desc: 'Step-Up Signing (/approvals/execute) gắn chữ ký sinh trắc với SHA-256 payload_hash và CIBA Out-of-Band (/confirmations) kèm callback PATCH tự động.',
      f6_title: 'Hosted Forms & 7 Kênh Webhook / Custom Template',
      f6_desc: 'Tự sinh Form chống spam (/f/{slug}) và gửi cảnh báo tức thì qua Telegram, Slack, Discord, MS Teams, Lark, Google Chat hoặc HTTP với Header & Template tuỳ biến.',
      f7_title: 'Khiên Anti-DDoS Pre-DB & GeoIP Demographics',
      f7_desc: 'Sliding-Window Rate Limiter cục bộ dưới 1ms, Auto-Ban IP, Under Attack Mode và phân tích địa lý IP (Quốc gia, ASN/ISP, vector tấn công) thời gian thực.',
      f8_title: 'Chống Spam 5 Tầng (GD PNG CAPTCHA) & Invite-Only',
      f8_desc: 'Kết hợp ảnh CAPTCHA GD uốn sóng ràng buộc mục đích, SHA-256 Proof-of-Work, Honeypot, chặn 80+ email rác và đăng ký bằng Mã mời gửi qua SMTP/DKIM.',
      f9_title: 'Multi-Project, SaaS Quotas & Docker Multi-Arch',
      f9_desc: 'Cô lập dữ liệu theo Project, theo dõi Live Event Monitor, đổi/hủy gói linh hoạt và tự triển khai 1 lệnh với Docker Compose + GHCR (amd64/arm64).',

      // Landing Identity & FIDO2 Spotlight
      id_eyebrow: 'Định danh & Ký số thế hệ mới',
      id_title: 'Tích hợp sẵn Passkeys, OAuth 2.0 / OIDC SSO & FIDO2 Transaction Signing',
      id_sub: 'Biến nền tảng thành Identity Provider và trung tâm xác nhận giao dịch sinh trắc học cho Web & Mobile (Android/iOS) mà không cần xây thêm dịch vụ rời.',
      id_c1_tag: 'WEBAUTHN / FIDO2',
      id_c1_title: 'Passkeys đa thiết bị & Android Asset Links',
      id_c1_desc: 'Hỗ trợ đăng ký & đăng nhập không mật khẩu với xác thực UV, chống nhân bản signCount và xác minh trực tiếp nguồn Android apk-key-hash qua /.well-known/assetlinks.json.',
      id_c2_tag: 'OAUTH 2.0 & OIDC',
      id_c2_title: 'SSO Identity Provider chuẩn RS256 JWKS',
      id_c2_desc: 'Hỗ trợ Authorization Code + PKCE S256, Client Credentials, Refresh Token Rotation phát hiện tái sử dụng, /oauth/userinfo, Revoke (RFC 7009) & Introspect (RFC 7662).',
      id_c3_tag: 'STEP-UP & CIBA',
      id_c3_title: 'Duyệt giao dịch 401→Sign→200 & Callback PATCH',
      id_c3_desc: 'Ràng buộc mật mã challenge vào payload_hash (Dynamic Linking) cho /approvals/execute và luồng xác nhận ngoài băng /confirmations kèm acr_values & callback có xác thực.',

      // Landing Security
      sec_eyebrow: 'Kiến trúc phòng thủ chuyên sâu',
      sec_title: 'Luồng lọc tấn công & phân tích GeoIP trước khi chạm cơ sở dữ liệu',
      sec_sub: 'Mọi request đều đi qua 5 trạm kiểm soát tốc độ cao để loại bỏ bot spam, DDoS và ghi nhận thống kê địa lý tấn công ngay từ biên ứng dụng.',
      s1_title: 'Apache & Header Guard',
      s1_desc: 'Giới hạn body 512KB, chặn method lạ, áp dụng CSP nghiêm ngặt, HSTS & X-Frame-Options cho cả API và Dashboard.',
      s2_title: 'Rate Limit, GeoIP & Auto-Ban',
      s2_desc: 'Kiểm tra IP Banlist & Sliding Window cục bộ <1ms, chống giả mạo XFF, tự động khóa IP và thống kê GeoIP/ASN.',
      s3_title: 'GD CAPTCHA + PoW',
      s3_desc: 'Ảnh GD PNG CAPTCHA uốn sóng dùng 1 lần gắn theo endpoint, SHA-256 Proof-of-Work, Honeypot & lọc email tạm.',
      s4_title: 'FIDO2, OIDC & Quotas',
      s4_desc: 'Passkeys, RS256 OIDC, thu hồi JWT tức thì, API Key SHA-256, kiểm tra chủ sở hữu & hạn mức gói.',
      s5_title: 'Sanitized MongoDB & SSRF Guard',
      s5_desc: 'Lọc NoSQL $, giới hạn độ sâu JSON, chống SSRF DNS-pinning cho Webhook/SMTP và cô lập theo Project.',

      // Landing SDK
      sdk_eyebrow: 'Official SDK Hub — TS/JS • PHP • Python • Java',
      sdk_title: 'Tích hợp vào mọi dự án chỉ với vài dòng mã',
      sdk_sub: 'Bộ 4 thư viện SDK chính thức (Client & Server-side) hỗ trợ Browser/Node.js, PHP 8.1+ (Laravel/WordPress), Python 3.9+ (FastAPI/Django) và Java 11+ (Spring Boot/Maven/Gradle).',
      sdk_b1: 'Nhẹ tối đa (0 dependency cho JS/PHP/Python) — chống xung đột',
      sdk_b2: 'Hỗ trợ đầy đủ Analytics, Batch, Headless CMS & JWT CRUD',
      sdk_b3: 'Tự động Retry exponential backoff, Timeout & phân tách Workspace',
      sdk_b4: 'Đóng gói & phát hành tự động qua GitHub Actions Releases',
      sdk_btn_repo: 'Xem mã nguồn SDK trên GitHub',
      sdk_btn_release: 'Tải gói Release',

      // Landing Pricing
      price_eyebrow: 'Bảng giá & Gói dịch vụ',
      price_title: 'Linh hoạt theo quy mô dự án của bạn',
      price_sub: 'Bắt đầu hoàn toàn miễn phí. Nâng cấp hạn mức Documents, Public Requests và Workspace bất kỳ lúc nào.',
      price_cta_free: 'Bắt đầu miễn phí',
      price_cta_paid: 'Chọn gói này',
      quota_docs: 'Documents lưu trữ',
      quota_pub_req: 'Public Requests / tháng',
      quota_keys: 'API Keys',
      quota_schemas: 'Schemas & Hosted Forms',
      quota_webhooks: 'Webhooks / Telegram',
      quota_projects: 'Workspaces / Projects',

      // Landing FAQ
      faq_eyebrow: 'Câu hỏi thường gặp',
      faq_title: 'Giải đáp nhanh về Dynamic API Platform',
      faq_q1: 'Dynamic API Platform dùng để làm gì?',
      faq_a1: 'Dynamic API Platform giúp khởi tạo REST API động trên MongoDB tức thì, cung cấp định danh FIDO2 Passkeys & OAuth 2.0/OIDC SSO, ký duyệt giao dịch sinh trắc học, thu thập Analytics, làm Headless CMS, tạo Hosted Form chống spam và gửi cảnh báo qua 7 kênh Webhook.',
      faq_q2: 'Nền tảng hỗ trợ Passkeys, OAuth 2.0/OIDC và ký duyệt giao dịch FIDO2 như thế nào?',
      faq_a2: 'Hệ thống tích hợp sẵn WebAuthn/FIDO2 Passkeys (Web & Android qua /.well-known/assetlinks.json), OAuth 2.0/OIDC Identity Provider (RS256 JWKS, PKCE S256, Refresh Token Rotation) cùng API duyệt giao dịch Step-Up (/approvals/execute) và xác nhận ngoài băng CIBA (/confirmations) có callback PATCH tự động.',
      faq_q3: 'Cơ chế chống DDoS, GeoIP và chống Spam hoạt động ra sao?',
      faq_a3: 'Mọi request đi qua Sliding-Window Rate Limiter cục bộ dưới 1ms trước khi chạm MongoDB, tự động khóa IP tấn công kèm thống kê địa lý GeoIP/ASN, kết hợp ảnh GD PNG CAPTCHA uốn sóng, SHA-256 Proof-of-Work, Honeypot và chặn email tạm.',
      faq_q4: 'Tôi có thể dùng Cloud miễn phí hoặc tự triển khai bằng Docker không?',
      faq_a4: 'Cả hai! Gói Free trên Cloud cung cấp đầy đủ Dynamic CRUD, Passkeys, OIDC Apps, Public API Keys, Hosted Forms và 7 kênh Webhooks. Ngoài ra bạn có thể tự host trọn gói bằng đúng 1 lệnh Docker Compose từ image đa kiến trúc GHCR (amd64/arm64).',

      // Landing Quickstart
      qs_title: 'Sẵn sàng triển khai trong 3 bước đơn giản',
      qs_sub: 'Dùng ngay trên Cloud miễn phí hoặc chạy 1 lệnh Docker Compose — tích hợp API, Passkeys/OIDC và 7 kênh Webhook chỉ trong vài phút.',
      qs_s1: 'Bước 1', qs_s1_t: 'Đăng ký & Bật Passkey', qs_s1_d: 'Xác thực chống spam nhanh gọn, hỗ trợ Face ID / Touch ID.',
      qs_s2: 'Bước 2', qs_s2_t: 'Tạo Key, OAuth App & Webhook', qs_s2_d: 'Khóa Domain Whitelist, cấp OIDC SSO hoặc kết nối Telegram/Slack/Discord.',
      qs_s3: 'Bước 3', qs_s3_t: 'Thu thập, Duyệt & Giám sát', qs_s3_d: 'Live Event Monitor, duyệt FIDO2 & thống kê GeoIP bảo mật.',
      qs_btn_reg: 'Tạo tài khoản miễn phí',
      qs_btn_login: 'Đăng nhập Dashboard',

      // Dashboard Auth
      auth_showcase_badge: 'Bảo vệ Anti-DDoS & Anti-Spam đa tầng',
      auth_showcase_title: 'Quản lý API Keys, Schema, Hosted Form & Dữ liệu ở một nơi duy nhất',
      auth_showcase_desc: 'Tích hợp sẵn Rate Limiter Pre-Database, phân quyền Public Read/Write, cảnh báo Telegram, Multi-Project và Trung tâm bảo mật cho Admin.',
      auth_b1: 'Chống spam đăng ký bằng SVG CAPTCHA + SHA-256 Proof-of-Work',
      auth_b2: 'API Key sinh mã nhúng đa ngôn ngữ, Batch Ingest & Rotate tức thì',
      auth_b3: 'Data Explorer bảng tự động, Hosted Form & cảnh báo Telegram',
      auth_back_home: '← Về trang chủ',
      auth_welcome: 'Chào mừng trở lại',
      auth_create_acc: 'Tạo tài khoản mới',
      auth_login_sub: 'Đăng nhập vào bảng điều khiển quản trị API',
      auth_reg_sub: 'Được bảo vệ chống spam đăng ký bằng CAPTCHA & Proof-of-Work',
      auth_reg_closed: 'Quản trị viên hiện đã tạm đóng đăng ký công khai. Vui lòng quay lại sau hoặc đăng nhập bằng tài khoản đã có.',
      auth_username: 'Tên đăng nhập',
      auth_email: 'Email',
      auth_email_req: '(bắt buộc)',
      auth_email_opt: '(tuỳ chọn, chặn email tạm)',
      auth_invite: 'Mã mời (Invite Code)',
      auth_invite_req: '(bắt buộc)',
      auth_invite_opt: '(tuỳ chọn — nhập để nhận gói Pro)',
      auth_password: 'Mật khẩu',
      auth_antispam: 'Xác thực chống Spam',
      auth_refresh_code: 'Đổi mã',
      auth_captcha_ph: 'Nhập 5 ký tự',
      auth_pow_solved: 'Đã xác thực trình duyệt (SHA-256 PoW)',
      auth_pow_solving: 'Đang xác thực trình duyệt...',
      auth_btn_login: 'Đăng nhập vào hệ thống',
      auth_btn_reg: 'Tạo tài khoản an toàn',
      auth_footer: 'Bảo vệ bằng Rate Limiter • Chống Brute-Force • JWT Revocation',

      // Dashboard Sidebar & Menus
      ws_label: 'Workspace / Project',
      ws_new: '+ Mới',
      ws_group_main: 'Không gian làm việc',
      ws_group_admin: 'Quản trị hệ thống',
      menu_dashboard: 'Tổng quan',
      menu_keys: 'API Keys',
      menu_schemas: 'Schemas & Forms',
      menu_data: 'Dữ liệu',
      menu_live: 'Live Monitor',
      menu_webhooks: 'Webhooks & Alert',
      menu_oauth: 'OAuth / SSO',
      menu_playground: 'API Playground',
      menu_users: 'Quản trị Users',
      menu_invites: 'Mã mời (Invites)',
      menu_plans: 'Gói & Yêu cầu',
      menu_mail: 'Email & SMTP',
      menu_security: 'Bảo mật & DDoS',
      menu_profile: 'Tài khoản',

      inv_page_title: 'Quản lý Mã mời đăng ký (Invite Codes)',
      inv_page_sub: 'Tạo mã mời giới hạn lượt dùng, tặng sẵn gói Pro/Business và gửi lời mời trực tiếp qua Email SMTP.',
      inv_create_title: 'Tạo Mã mời & Gửi lời mời',
      inv_code_lbl: 'Mã mời (để trống = tự sinh)',
      inv_plan_lbl: 'Gói tặng kèm',
      inv_uses_lbl: 'Lượt dùng tối đa',
      inv_exp_lbl: 'Hạn dùng (ngày)',
      inv_send_email_lbl: 'Gửi email mời ngay (tuỳ chọn)',
      inv_note_ph: 'Ghi chú chiến dịch / khách hàng...',
      plans_tab_requests: 'Yêu cầu đăng ký gói',
      plans_tab_config: 'Cấu hình bảng giá & hạn mức',
      mail_page_title: 'Email SMTP, Chống Spam & Templates',
      mail_page_sub: 'Cấu hình SMTP TLS/SSL, ký số DKIM, quét DNS (SPF/DMARC/DKIM) tránh vào Spam và quản lý mẫu email đa ngôn ngữ.',

      // Overview
      ov_traffic_title: 'Lưu lượng dữ liệu ghi nhận',
      ov_total_records: 'Tổng',
      ov_records_unit: 'bản ghi',
      ov_top_schemas: 'Phân bổ theo Schema',
      ov_top_schemas_sub: 'Top collection có nhiều bản ghi nhất',
      ov_no_data: 'Chưa có dữ liệu ghi nhận.',
      ov_setup_alerts: 'Cài đặt cảnh báo Telegram / Webhook →',
      ov_endpoint_title: 'Điểm kết nối API của bạn',
      ov_endpoint_sub: 'Sử dụng Base URL này cho mọi ứng dụng client và script thu thập',
      ov_quick_key: '+ Tạo API Key',
      ov_quick_key_sub: 'Domain whitelist & scopes',
      ov_quick_schema: '+ Tạo Schema / Form',
      ov_quick_schema_sub: 'Strict validation & TTL',
      ov_quick_ws: '+ Tạo Workspace',
      ov_quick_ws_sub: 'Tách dữ liệu theo dự án',
      ov_plan_title: 'Gói dịch vụ & Hạn mức',
      ov_view_plans: 'Xem bảng gói →',
      ov_cur_ws: 'Workspace hiện tại',

      // API Keys
      keys_title: 'Quản lý API Keys',
      keys_sub: 'Dùng cho Public Analytics, Batch Ingest và Public Read Headless CMS với Domain Whitelist.',
      keys_create: 'Tạo API Key',
      keys_embed: '</> Mã nhúng',
      keys_empty: 'Chưa có API Key nào',
      keys_empty_sub: 'Tạo API Key đầu tiên để nhúng tracking hoặc đọc Headless CMS.',
      keys_last_used: 'Dùng lần cuối',

      // Schemas & Forms
      schemas_title: 'Schemas & Hosted Forms',
      schemas_sub: 'Định nghĩa cấu trúc JSON Schema, bật Strict Validation, Auto-TTL và tạo trang Form công khai (/f/...).',
      schemas_create: 'Tạo Schema',
      schemas_open_data: 'Mở dữ liệu →',
      schemas_copy_form: 'Chép link',
      schemas_empty: 'Chưa có định nghĩa Schema nào',
      schemas_empty_sub: 'Bạn có thể ghi dữ liệu tự do hoặc tạo Schema để bật kiểm tra chặt, Auto-TTL và Hosted Form.',

      // Data Explorer
      data_title: 'Trình duyệt Dữ liệu (Data Explorer)',
      data_sub: 'Chế độ Bảng tự động / JSON, lọc từ khóa & khoảng ngày, xóa hàng loạt, import JSON & xuất CSV/JSON.',
      data_table: 'Bảng',
      data_import: 'Import JSON',
      data_export_json: 'Xuất JSON',
      data_export_csv: 'Xuất CSV',
      data_add: '+ Thêm',
      data_query_btn: 'Truy vấn',
      data_newest: 'Mới nhất',
      data_oldest: 'Cũ nhất',
      data_selected: 'Đã chọn',
      data_unselect: 'Bỏ chọn',
      data_bulk_del: 'Xóa đã chọn',
      data_prev: 'Trước',
      data_next: 'Sau',

      // Live Monitor
      live_title: 'Live Event Monitor',
      live_sub: 'Quan sát trực tiếp dữ liệu đổ về từ Public API, Hosted Form, Pixel và Private API.',
      live_running: 'Đang nghe (3s)',
      live_paused: 'Tạm dừng',
      live_pause: 'Tạm dừng',
      live_resume: 'Tiếp tục',
      live_fire_test: 'Bắn 1 sự kiện thử',

      // Webhooks
      wh_title: 'Webhooks & Cảnh báo Telegram',
      wh_sub: 'Nhận thông báo tức thì qua Telegram Bot hoặc HTTP POST ký HMAC-SHA256 khi có dữ liệu mới (chống SSRF).',
      wh_create: 'Thêm kênh cảnh báo',
      wh_test: 'Gửi thử',
      wh_testing: 'Đang gửi...',
      wh_empty: 'Chưa có Webhook hoặc Telegram Bot nào',
      wh_empty_sub: 'Cấu hình để tự động nhận tin nhắn Telegram ngay khi có khách gửi form hoặc đơn hàng mới.',
      wh_logs: 'Lịch sử gửi gần đây',

      // Admin Plans
      plans_admin_title: 'Cấu hình Bảng giá & Hạn mức Gói (Admin)',
      plans_admin_sub: 'Thay đổi giá, mô tả và giới hạn của 3 gói Free / Pro / Business. Mọi thay đổi tự động áp dụng lên Landing Page và bộ kiểm soát Quota.',
      plans_save_all: 'Lưu cấu hình tất cả các gói',
      plans_highlight: 'Đánh dấu gói nổi bật (Popular)',
      plans_modal_title: 'Bảng gói dịch vụ & Hạn mức',
      plans_modal_sub: 'Liên hệ quản trị viên hoặc sử dụng mã mời để nâng cấp gói tài khoản của bạn.',

      // Admin Users & Security
      users_title: 'Quản trị Người dùng',
      users_sub: 'Phân quyền, gán gói Free/Pro/Business, khóa tức thì (thu hồi JWT) hoặc xóa tài khoản spam.',
      sec_title: 'Trung tâm Bảo mật & Chống DDoS',
      sec_sub: 'Giám sát lưu lượng độc hại, chặn IP tự động, quản lý Mã mời và điều khiển lớp phòng thủ đăng ký.',
      sec_save: 'Lưu cấu hình bảo mật',
      sec_invites_title: 'Mã mời đăng ký (Invite Codes)',
      sec_invites_sub: 'Tạo mã mời cho chế độ Invite-Only hoặc tặng sẵn gói Pro/Business khi khách đăng ký.',
      sec_create_invite: '+ Tạo mã mời',
      sec_logs_title: 'Nhật ký Bảo mật gần đây',

      // Profile
      prof_change_pw: 'Đổi mật khẩu',
      prof_change_pw_sub: 'Mật khẩu mới tối thiểu 8 ký tự gồm chữ và số. Mọi phiên đăng nhập cũ sẽ tự đăng xuất.',
      prof_cur_pw: 'Mật khẩu hiện tại',
      prof_new_pw: 'Mật khẩu mới',
      prof_confirm_pw: 'Xác nhận mật khẩu mới',
      prof_update_pw: 'Cập nhật mật khẩu',
      prof_copy_jwt: 'Sao chép JWT Token',

      // Hosted Form Page
      hf_loading: 'Đang tải biểu mẫu...',
      hf_not_found: 'Không tìm thấy biểu mẫu',
      hf_verify: 'Xác thực bảo mật',
      hf_submit: 'Gửi thông tin',
      hf_submitting: 'Đang gửi...',
      hf_success: 'Gửi thành công!',
      hf_send_another: 'Gửi phản hồi khác',
    },

    en: {
      // Common
      lang_code: 'EN',
      brand_sub: 'Enterprise API & Analytics Platform',
      home: 'Home',
      dashboard: 'Dashboard',
      api_docs: 'API Docs',
      login: 'Sign in',
      register: 'Sign up',
      logout: 'Sign out',
      get_started: 'Start',
      get_started_now: 'Get started',
      save: 'Save',
      save_changes: 'Save changes',
      cancel: 'Cancel',
      close: 'Close',
      confirm: 'Confirm',
      delete: 'Delete',
      edit: 'Edit',
      view: 'View',
      create: 'Create',
      copy: 'Copy',
      copied: 'Copied ✓',
      refresh: 'Refresh',
      search: 'Search',
      loading: 'Processing...',
      on: 'Active',
      off: 'Paused',
      all: 'All',
      none: 'None',
      free_label: 'Free',
      per_month: '/ month',
      popular: 'Most Popular',
      current_plan: 'Current Plan',

      // Landing Navbar & Hero
      nav_features: 'Features',
      nav_identity: 'FIDO2 & OIDC',
      nav_security: 'Security Shield',
      nav_sdk: 'SDK',
      nav_pricing: 'Pricing',
      nav_faq: 'FAQ',
      nav_quickstart: 'Quickstart',
      status_checking: 'Checking status...',
      status_online: 'All Systems Operational',
      status_maint: 'Under Maintenance',
      status_offline: 'Connection Error',
      hero_badge: 'FIDO2 Passkeys & OAuth/OIDC SSO • Pre-DB Anti-DDoS • Docker Ready',
      hero_h1_pre: 'Enterprise ',
      hero_h1_highlight: 'Dynamic API & Identity',
      hero_h1_post: ' Platform',
      hero_desc: 'Launch dynamic MongoDB REST APIs, passwordless FIDO2 Passkeys, OAuth 2.0/OIDC SSO, cryptographic CIBA transaction confirmations, 7-channel Webhooks, and a pre-DB Anti-DDoS shield with GeoIP Demographics.',
      hero_cta_dash: 'Open Admin Dashboard',
      hero_cta_docs: 'Interactive API Docs',
      trust_1_val: '<1ms',
      trust_1_lbl: 'Edge DDoS + GeoIP',
      trust_2_val: 'FIDO2 + OIDC',
      trust_2_lbl: 'Passkeys & SSO IdP',
      trust_3_val: '7 Channels',
      trust_3_lbl: 'Webhooks & Templates',

      // Landing Features (9 Cards)
      feat_eyebrow: 'Core Capabilities',
      feat_title: 'Everything you need for APIs, Identity & Security',
      feat_sub: 'From Dynamic CRUD, Headless CMS, and Passkeys/OIDC SSO to FIDO2 transaction confirmations and pre-DB Anti-DDoS — free on Cloud or 1-command Docker self-hosting.',
      f1_title: 'Dynamic CRUD, Strict Schema & Auto-TTL',
      f1_desc: 'Store and query JSON instantly via /data/{schema} with ?q= search, date/number ranges, strict JSON Schema validation, and automatic TTL expiration.',
      f2_title: 'Public Analytics, Headless CMS & Batch',
      f2_desc: 'Embed sendBeacon, 50-event Batch Ingest, 1x1 Pixel, or Public Read-Only APIs (read scope) with hidden field stripping and Domain Whitelist.',
      f3_title: 'WebAuthn / FIDO2 Passkeys & Android App Links',
      f3_desc: 'Passwordless login with Face ID, Touch ID, Windows Hello, YubiKey, and native Android Passkeys via /.well-known/assetlinks.json & apk-key-hash verification.',
      f4_title: 'OAuth 2.0 & OpenID Connect (OIDC) SSO IdP',
      f4_desc: 'Full RFC-compliant Identity Provider with /.well-known/openid-configuration, RS256 JWKS, PKCE S256, Refresh Token Rotation, Consent UI, and OAuth Apps CRUD.',
      f5_title: 'FIDO2 Transaction Approval & Decoupled CIBA',
      f5_desc: 'Inline Step-Up Signing (/approvals/execute) bound to SHA-256 payload_hash and out-of-band confirmations (/confirmations) with automatic signed PATCH callbacks.',
      f6_title: 'Hosted Forms & 7-Channel Webhooks / Templates',
      f6_desc: 'Auto-generate anti-spam public forms (/f/{slug}) and dispatch alerts to Telegram, Slack, Discord, MS Teams, Lark, Google Chat, or Custom HTTP with custom headers & templates.',
      f7_title: 'Pre-DB Anti-DDoS Shield & GeoIP Demographics',
      f7_desc: 'Sub-1ms local Sliding-Window Rate Limiter, Auto-Ban, Under Attack Mode, and real-time IP Geolocation & Attack Demographics (Countries, ASNs, vectors).',
      f8_title: '5-Layer Anti-Spam (GD PNG CAPTCHA) & Invites',
      f8_desc: 'Purpose-bound wave-warped GD PNG CAPTCHA, SHA-256 Proof-of-Work, Honeypot traps, 80+ disposable email blocks, and SMTP/DKIM Invite-Only registration.',
      f9_title: 'Multi-Project, SaaS Quotas & Docker Multi-Arch',
      f9_desc: 'Isolate data per Project, watch Live Event Monitor, switch/cancel plan requests seamlessly, or self-host via standalone Docker Compose & GHCR (amd64/arm64).',

      // Landing Identity & FIDO2 Spotlight
      id_eyebrow: 'Next-Gen Identity & Cryptographic Signing',
      id_title: 'Built-in Passkeys, OAuth 2.0 / OIDC SSO & FIDO2 Transaction Approval',
      id_sub: 'Turn the platform into your unified Identity Provider and biometric transaction signing engine for Web & Mobile (Android/iOS) without extra microservices.',
      id_c1_tag: 'WEBAUTHN / FIDO2',
      id_c1_title: 'Multi-Device Passkeys & Android Asset Links',
      id_c1_desc: 'Passwordless registration & sign-in with User Verification (UV), signCount clone detection, and native Android apk-key-hash origin validation via /.well-known/assetlinks.json.',
      id_c2_tag: 'OAUTH 2.0 & OIDC',
      id_c2_title: 'Standards-Compliant RS256 JWKS Identity Provider',
      id_c2_desc: 'Supports Authorization Code + PKCE S256, Client Credentials, Refresh Token Rotation with reuse detection, /oauth/userinfo, Revocation (RFC 7009) & Introspection (RFC 7662).',
      id_c3_tag: 'STEP-UP & CIBA',
      id_c3_title: '401→Biometric Sign→200 & Decoupled PATCH Callback',
      id_c3_desc: 'Cryptographically binds challenges to canonical payload_hash (Dynamic Linking) on /approvals/execute and supports out-of-band /confirmations with acr_values & authenticated callbacks.',

      // Landing Security
      sec_eyebrow: 'Defense-in-Depth Architecture',
      sec_title: 'Filtering attacks & enriching GeoIP before touching your database',
      sec_sub: 'Every incoming request passes through 5 ultra-fast checkpoints to neutralize bots, spam, and DDoS spikes while recording real-time GeoIP attack analytics.',
      s1_title: 'Apache & Header Guard',
      s1_desc: '512KB body limits, abnormal method blocking, and strict CSP, HSTS & X-Frame-Options across API and Dashboard.',
      s2_title: 'Rate Limit, GeoIP & Auto-Ban',
      s2_desc: 'Sub-1ms IP banlist & sliding-window checks, spoof-proof XFF parsing, auto-banning & GeoIP/ASN demographics.',
      s3_title: 'GD CAPTCHA + PoW',
      s3_desc: 'Purpose-bound wave-warped GD PNG CAPTCHA, SHA-256 Proof-of-Work, Honeypot & disposable email filter.',
      s4_title: 'FIDO2, OIDC & Quotas',
      s4_desc: 'Passkeys, RS256 OIDC, instant JWT revocation, SHA-256 API Keys, live owner checks & plan quotas.',
      s5_title: 'Sanitized MongoDB & SSRF Guard',
      s5_desc: 'Strips NoSQL $ operators, enforces JSON depth, DNS-pinned SSRF guards for Webhooks/SMTP & Project isolation.',

      // Landing SDK
      sdk_eyebrow: 'Official SDK Hub — TS/JS • PHP • Python • Java',
      sdk_title: 'Integrate into any stack in a few lines of code',
      sdk_sub: '4 official client & server-side SDKs covering Browser/Node.js, PHP 8.1+ (Laravel/WordPress), Python 3.9+ (FastAPI/Django), and Java 11+ (Spring Boot/Maven/Gradle).',
      sdk_b1: 'Ultra-lightweight (zero dependencies for JS, PHP & Python)',
      sdk_b2: 'Full support for Analytics, Batch, Headless CMS & JWT CRUD',
      sdk_b3: 'Built-in exponential-backoff retries, timeouts & Workspaces',
      sdk_b4: 'Automated CI testing & package publishing via GitHub Actions',
      sdk_btn_repo: 'View SDK on GitHub',
      sdk_btn_release: 'Download Release',

      // Landing Pricing
      price_eyebrow: 'Plans & Pricing',
      price_title: 'Simple, transparent quotas that grow with you',
      price_sub: 'Start free with full security protection. Scale documents, monthly public requests, and workspaces anytime.',
      price_cta_free: 'Start for Free',
      price_cta_paid: 'Choose Plan',
      quota_docs: 'Stored Documents',
      quota_pub_req: 'Public Requests / month',
      quota_keys: 'API Keys',
      quota_schemas: 'Schemas & Hosted Forms',
      quota_webhooks: 'Webhooks / Telegram',
      quota_projects: 'Workspaces / Projects',

      // Landing FAQ
      faq_eyebrow: 'Frequently Asked Questions',
      faq_title: 'Quick answers about Dynamic API Platform',
      faq_q1: 'What is Dynamic API Platform used for?',
      faq_a1: 'Dynamic API Platform lets developers launch instant MongoDB REST APIs, add FIDO2 Passkeys & OAuth 2.0/OIDC SSO, sign transactions with biometric Dynamic Linking, collect website analytics, serve Headless CMS content, publish Hosted Forms, and dispatch alerts across 7 Webhook channels.',
      faq_q2: 'How do Passkeys, OAuth 2.0/OIDC SSO, and FIDO2 Transaction Confirmations work?',
      faq_a2: 'The platform includes native WebAuthn/FIDO2 Passkeys (Web & Android via /.well-known/assetlinks.json), an RS256 OAuth 2.0/OIDC Identity Provider (PKCE S256, Refresh Token Rotation), inline Step-Up transaction signing (/approvals/execute), and decoupled CIBA confirmations (/confirmations) with signed PATCH callbacks.',
      faq_q3: 'How does the Anti-DDoS, GeoIP, and Anti-Spam protection work?',
      faq_a3: 'Every request passes through a sub-1ms local sliding-window rate limiter before touching MongoDB, with automatic IP banning, real-time GeoIP/ASN attack demographics, wave-warped GD PNG CAPTCHA, SHA-256 Proof-of-Work, honeypot traps, and disposable email blocking.',
      faq_q4: 'Can I use the free hosted Cloud or self-host with Docker?',
      faq_a4: 'Both! The Free Cloud plan includes Dynamic CRUD, Passkeys, OIDC Apps, Public API Keys, Hosted Forms, and 7-channel Webhooks. Or self-host the complete stack in one command using our multi-arch GHCR Docker image (amd64/arm64) and standalone docker-compose.yml.',

      // Landing Quickstart
      qs_title: 'Go live in 3 simple steps',
      qs_sub: 'Start free on Cloud or run a single Docker Compose command — integrate APIs, Passkeys/OIDC, and 7-channel Webhooks in minutes.',
      qs_s1: 'Step 1', qs_s1_t: 'Sign up & Add Passkey', qs_s1_d: 'Fast anti-spam verification with Face ID / Touch ID support.',
      qs_s2: 'Step 2', qs_s2_t: 'Create Keys, OAuth & Webhooks', qs_s2_d: 'Configure Domain Whitelist, OIDC SSO, or Telegram/Slack/Discord.',
      qs_s3: 'Step 3', qs_s3_t: 'Collect, Sign & Monitor', qs_s3_d: 'Live Event Stream, FIDO2 approvals & GeoIP security analytics.',
      qs_btn_reg: 'Create Free Account',
      qs_btn_login: 'Sign in to Dashboard',

      // Dashboard Auth
      auth_showcase_badge: 'Multi-Layer Anti-DDoS & Anti-Spam Shield',
      auth_showcase_title: 'Manage API Keys, Schemas, Hosted Forms & Data in one place',
      auth_showcase_desc: 'Built-in Pre-Database Rate Limiter, Public Read/Write scopes, Telegram alerts, Multi-Project Workspaces, and an Admin Security Center.',
      auth_b1: 'Anti-spam registration with SVG CAPTCHA + SHA-256 Proof-of-Work',
      auth_b2: 'Multi-language embed snippets, Batch Ingest & instant Key Rotation',
      auth_b3: 'Auto-column Data Explorer, Hosted Forms & real-time Telegram alerts',
      auth_back_home: '← Back to Home',
      auth_welcome: 'Welcome back',
      auth_create_acc: 'Create your account',
      auth_login_sub: 'Sign in to your API management dashboard',
      auth_reg_sub: 'Protected against spam bots by CAPTCHA & Proof-of-Work',
      auth_reg_closed: 'Public registration is currently closed by the administrator. Please sign in with an existing account.',
      auth_username: 'Username',
      auth_email: 'Email',
      auth_email_req: '(required)',
      auth_email_opt: '(optional, disposable domains blocked)',
      auth_invite: 'Invite Code',
      auth_invite_req: '(required)',
      auth_invite_opt: '(optional — enter to unlock Pro plan)',
      auth_password: 'Password',
      auth_antispam: 'Anti-Spam Verification',
      auth_refresh_code: 'Refresh',
      auth_captcha_ph: 'Enter 5 chars',
      auth_pow_solved: 'Browser verified (SHA-256 PoW)',
      auth_pow_solving: 'Verifying browser...',
      auth_btn_login: 'Sign in',
      auth_btn_reg: 'Create secure account',
      auth_footer: 'Protected by Rate Limiter • Brute-Force Lockout • JWT Revocation',

      // Dashboard Sidebar & Menus
      ws_label: 'Workspace / Project',
      ws_new: '+ New',
      ws_group_main: 'Workspace',
      ws_group_admin: 'Administration',
      menu_dashboard: 'Overview',
      menu_keys: 'API Keys',
      menu_schemas: 'Schemas & Forms',
      menu_data: 'Data Explorer',
      menu_live: 'Live Monitor',
      menu_webhooks: 'Webhooks & Alerts',
      menu_oauth: 'OAuth / SSO',
      menu_playground: 'API Playground',
      menu_users: 'Users',
      menu_invites: 'Invite Codes',
      menu_plans: 'Plans & Requests',
      menu_mail: 'Email & SMTP',
      menu_security: 'Security & DDoS',
      menu_profile: 'Account',

      inv_page_title: 'Invite Code Management',
      inv_page_sub: 'Generate invite codes with usage caps, Pro/Business plan grants, and send branded SMTP email invitations.',
      inv_create_title: 'Create Invite Code & Send Invitation',
      inv_code_lbl: 'Code (blank = auto)',
      inv_plan_lbl: 'Granted Plan',
      inv_uses_lbl: 'Max Uses',
      inv_exp_lbl: 'Expires (days)',
      inv_send_email_lbl: 'Email invite now (optional)',
      inv_note_ph: 'Campaign or recipient note...',
      plans_tab_requests: 'Upgrade Requests',
      plans_tab_config: 'Plans & Quotas Config',
      mail_page_title: 'SMTP Mail, Anti-Spam DNS & Templates',
      mail_page_sub: 'Configure TLS/SSL SMTP, RSA-SHA256 DKIM signing, audit SPF/DMARC/DKIM DNS records, and edit bilingual email templates.',

      // Overview
      ov_traffic_title: 'Data Ingestion Traffic',
      ov_total_records: 'Total',
      ov_records_unit: 'records',
      ov_top_schemas: 'Top Schemas',
      ov_top_schemas_sub: 'Most populated collections',
      ov_no_data: 'No data recorded yet.',
      ov_setup_alerts: 'Configure Telegram / Webhook alerts →',
      ov_endpoint_title: 'Your API Base Endpoint',
      ov_endpoint_sub: 'Use this Base URL for all client apps and tracking snippets',
      ov_quick_key: '+ New API Key',
      ov_quick_key_sub: 'Domain whitelist & scopes',
      ov_quick_schema: '+ New Schema / Form',
      ov_quick_schema_sub: 'Strict validation & TTL',
      ov_quick_ws: '+ New Workspace',
      ov_quick_ws_sub: 'Isolate data per project',
      ov_plan_title: 'Plan & Resource Quotas',
      ov_view_plans: 'View all plans →',
      ov_cur_ws: 'Active workspace',

      // API Keys
      keys_title: 'API Keys',
      keys_sub: 'For Public Analytics, Batch Ingest, and Headless CMS Public Read with Domain Whitelist.',
      keys_create: 'New API Key',
      keys_embed: '</> Embed Code',
      keys_empty: 'No API Keys yet',
      keys_empty_sub: 'Create your first API Key to embed tracking or enable public reads.',
      keys_last_used: 'Last used',

      // Schemas & Forms
      schemas_title: 'Schemas & Hosted Forms',
      schemas_sub: 'Define JSON Schema validation, Auto-TTL expiration, and public Hosted Forms (/f/...).',
      schemas_create: 'New Schema',
      schemas_open_data: 'Open data →',
      schemas_copy_form: 'Copy link',
      schemas_empty: 'No Schema definitions yet',
      schemas_empty_sub: 'Store data freely or define a Schema for strict validation, Auto-TTL, and Hosted Forms.',

      // Data Explorer
      data_title: 'Data Explorer',
      data_sub: 'Auto-Column Table or JSON view, keyword & date filters, bulk actions, JSON import & CSV/JSON export.',
      data_table: 'Table',
      data_import: 'Import JSON',
      data_export_json: 'Export JSON',
      data_export_csv: 'Export CSV',
      data_add: '+ Add',
      data_query_btn: 'Query',
      data_newest: 'Newest',
      data_oldest: 'Oldest',
      data_selected: 'Selected',
      data_unselect: 'Clear',
      data_bulk_del: 'Delete selected',
      data_prev: 'Prev',
      data_next: 'Next',

      // Live Monitor
      live_title: 'Live Event Monitor',
      live_sub: 'Watch incoming events in real time from Public API, Hosted Forms, Pixel, and Private API.',
      live_running: 'Listening (3s)',
      live_paused: 'Paused',
      live_pause: 'Pause',
      live_resume: 'Resume',
      live_fire_test: 'Send test event',

      // Webhooks
      wh_title: 'Webhooks & Telegram Alerts',
      wh_sub: 'Receive instant Telegram Bot alerts or HMAC-SHA256 signed HTTP POST webhooks on new documents (SSRF-safe).',
      wh_create: 'Add Alert Channel',
      wh_test: 'Test',
      wh_testing: 'Sending...',
      wh_empty: 'No Webhooks or Telegram Bots yet',
      wh_empty_sub: 'Get instant Telegram messages whenever a customer submits a form or order.',
      wh_logs: 'Recent Delivery Logs',

      // Admin Plans
      plans_admin_title: 'Plans & Quotas Configuration (Admin)',
      plans_admin_sub: 'Customize pricing, descriptions, and limits for Free / Pro / Business plans. Changes apply immediately to the Landing Page and Quota Engine.',
      plans_save_all: 'Save All Plans Configuration',
      plans_highlight: 'Highlight as Popular',
      plans_modal_title: 'Service Plans & Quotas',
      plans_modal_sub: 'Contact administrator or apply an invite code to upgrade your account plan.',

      // Admin Users & Security
      users_title: 'User Management',
      users_sub: 'Assign roles & plans (Free/Pro/Business), disable accounts (revokes JWT), or delete spam users.',
      sec_title: 'Security & Anti-DDoS Center',
      sec_sub: 'Monitor blocked traffic, manage IP bans, create Invite Codes, and configure registration shields.',
      sec_save: 'Save Security Settings',
      sec_invites_title: 'Registration Invite Codes',
      sec_invites_sub: 'Create invite codes for Invite-Only mode or grant Pro/Business plans automatically on signup.',
      sec_create_invite: '+ Create Invite',
      sec_logs_title: 'Recent Security Logs',

      // Profile
      prof_change_pw: 'Change Password',
      prof_change_pw_sub: 'Minimum 8 characters with letters and numbers. All other active sessions will be signed out.',
      prof_cur_pw: 'Current Password',
      prof_new_pw: 'New Password',
      prof_confirm_pw: 'Confirm New Password',
      prof_update_pw: 'Update Password',
      prof_copy_jwt: 'Copy JWT Token',

      // Hosted Form Page
      hf_loading: 'Loading form...',
      hf_not_found: 'Form not found',
      hf_verify: 'Security Verification',
      hf_submit: 'Submit',
      hf_submitting: 'Submitting...',
      hf_success: 'Submitted successfully!',
      hf_send_another: 'Submit another response',
    }
  };

  function getLang() {
    try {
      const q = (new URLSearchParams(global.location.search).get('lang') || '').toLowerCase();
      if (q === 'vi' || q === 'en') return q;
    } catch (e) {}
    const saved = localStorage.getItem('lang');
    if (saved === 'vi' || saved === 'en') return saved;
    const nav = (navigator.language || 'vi').toLowerCase();
    return nav.startsWith('vi') ? 'vi' : 'en';
  }

  function setLang(lang) {
    const next = lang === 'en' ? 'en' : 'vi';
    localStorage.setItem('lang', next);
    document.documentElement.lang = next;
    return next;
  }

  function t(key, lang) {
    const l = lang || getLang();
    return (dict[l] && dict[l][key]) || (dict.vi && dict.vi[key]) || key;
  }

  function applyDom(lang) {
    const l = setLang(lang || getLang());
    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const k = el.getAttribute('data-i18n');
      const val = t(k, l);
      if (val) el.textContent = val;
    });
    document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => {
      const k = el.getAttribute('data-i18n-placeholder');
      const val = t(k, l);
      if (val) el.placeholder = val;
    });
    return l;
  }

  function formatPrice(plan, lang) {
    const l = lang || getLang();
    if (l === 'vi') {
      const vnd = Number(plan.price_vnd || 0);
      return vnd <= 0 ? t('free_label', 'vi') : vnd.toLocaleString('vi-VN') + 'đ';
    }
    const usd = Number(plan.price_usd || 0);
    return usd <= 0 ? t('free_label', 'en') : '$' + usd;
  }

  global.I18N = { dict, getLang, setLang, t, applyDom, formatPrice };
})(window);
