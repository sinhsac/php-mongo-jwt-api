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
      nav_security: 'Khiên bảo mật',
      nav_sdk: 'SDK',
      nav_pricing: 'Bảng giá',
      nav_faq: 'FAQ',
      nav_quickstart: 'Tích hợp',
      status_checking: 'Đang kiểm tra...',
      status_online: 'Hệ thống hoạt động',
      status_maint: 'Đang bảo trì',
      status_offline: 'Không thể kết nối',
      hero_badge: 'Anti-DDoS Pre-DB • Anti-Spam CAPTCHA + PoW • SaaS Ready',
      hero_h1_pre: 'Nền tảng ',
      hero_h1_highlight: 'Dynamic API',
      hero_h1_post: ' & Thu thập dữ liệu chuẩn doanh nghiệp',
      hero_desc: 'Khởi tạo REST API động tức thì trên MongoDB, tích hợp Public Analytics, Headless CMS, Hosted Form, cảnh báo Telegram và lớp khiên chống DDoS & spam đăng ký đa tầng.',
      hero_cta_dash: 'Mở Dashboard quản trị',
      hero_cta_docs: 'Tài liệu API tương tác',
      trust_1_val: '<1ms',
      trust_1_lbl: 'Chặn DDoS tại biên',
      trust_2_val: '5 lớp',
      trust_2_lbl: 'Chống Spam Register',
      trust_3_val: 'SHA-256',
      trust_3_lbl: 'Mã hóa Key & PoW',

      // Landing Features
      feat_eyebrow: 'Tính năng cốt lõi',
      feat_title: 'Mọi thứ bạn cần để vận hành API an toàn & linh hoạt',
      feat_sub: 'Thiết kế tối ưu cho tốc độ phát triển nhanh nhưng không đánh đổi độ an toàn ở môi trường production.',
      f1_title: 'Dynamic CRUD, Strict Schema & Auto-TTL',
      f1_desc: 'Lưu trữ và truy vấn JSON tức thì qua /data/{schema} với lọc ?q=, khoảng giá/ngày, kiểm tra JSON Schema nghiêm ngặt và tự động dọn dữ liệu cũ theo ngày.',
      f2_title: 'Public Analytics, Headless CMS & Batch',
      f2_desc: 'Nhúng sendBeacon, Batch Ingest 50 sự kiện/lần, Pixel 1x1 hoặc đọc dữ liệu công khai (scope read) có ẩn trường nhạy cảm và Domain Whitelist.',
      f3_title: 'Khiên Chống DDoS Pre-DB',
      f3_desc: 'Sliding-Window Rate Limiter cục bộ chặn flood dưới 1ms trước khi chạm MongoDB, kèm tự động Ban IP và chế độ khẩn cấp Under Attack Mode.',
      f4_title: 'Chống Spam Register 5 Tầng & Invite-Only',
      f4_desc: 'Kết hợp SVG CAPTCHA 1 lần, SHA-256 Proof-of-Work, Honeypot, chặn 80+ email rác và chế độ đăng ký theo Mã mời (Invite Code).',
      f5_title: 'Hosted Forms & Cảnh báo Telegram / Webhook',
      f5_desc: 'Tự sinh trang Form công khai (/f/{slug}) có chống spam từ Schema và bắn thông báo tức thì qua Telegram Bot hoặc HTTP Webhook ký HMAC-SHA256.',
      f6_title: 'Multi-Project Workspace & SaaS Quotas',
      f6_desc: 'Tách biệt API Keys, Schemas, Webhooks theo từng Project, giám sát Live Event Monitor thời gian thực và phân gói Free / Pro / Business linh hoạt.',

      // Landing Security
      sec_eyebrow: 'Kiến trúc phòng thủ chuyên sâu',
      sec_title: 'Luồng lọc tấn công trước khi chạm cơ sở dữ liệu',
      sec_sub: 'Mọi request đều đi qua 5 trạm kiểm soát tốc độ cao để loại bỏ bot spam và lưu lượng DDoS ngay từ biên ứng dụng.',
      s1_title: 'Apache & Header Guard',
      s1_desc: 'Giới hạn kích thước body, chặn method lạ, áp dụng CSP, HSTS & X-Frame-Options.',
      s2_title: 'Rate Limit & Auto-Ban',
      s2_desc: 'Kiểm tra IP Banlist và Sliding Window cục bộ dưới 1ms. Tự động khóa IP tấn công.',
      s3_title: 'CAPTCHA + PoW',
      s3_desc: 'Xác thực SVG CAPTCHA 1 lần, SHA-256 Proof-of-Work, Honeypot & lọc email tạm.',
      s4_title: 'JWT, Scopes & Quotas',
      s4_desc: 'Xác minh JWT thu hồi tức thì, API Key SHA-256, Domain Whitelist & hạn mức gói.',
      s5_title: 'Sanitized MongoDB',
      s5_desc: 'Loại bỏ toàn bộ toán tử $ độc hại, kiểm tra JSON Schema và cô lập theo Project.',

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
      faq_a1: 'Dynamic API Platform giúp khởi tạo REST API động trên MongoDB tức thì, thu thập dữ liệu website (Analytics / Lead), làm Headless CMS, tạo biểu mẫu công khai Hosted Form chống spam và nhận thông báo Telegram / Webhook mà không cần tự viết backend.',
      faq_q2: 'Cơ chế chống DDoS và chống Spam hoạt động như thế nào?',
      faq_a2: 'Mọi request đi qua bộ lọc Sliding-Window Rate Limiter cục bộ trước khi chạm MongoDB (<1ms), tự động khóa IP tấn công, kết hợp 5 lớp chống spam đăng ký gồm SVG CAPTCHA, SHA-256 Proof-of-Work, Honeypot và chặn email tạm.',
      faq_q3: 'Tôi có thể dùng miễn phí trước rồi nâng cấp gói sau không?',
      faq_a3: 'Có. Gói Free hỗ trợ đầy đủ Dynamic CRUD, Public API Key, Hosted Forms và Webhooks. Khi nhu cầu tăng lên, bạn có thể gửi yêu cầu nâng cấp lên gói Pro hoặc Business ngay trong Dashboard.',

      // Landing Quickstart
      qs_title: 'Sẵn sàng triển khai trong 3 bước đơn giản',
      qs_sub: 'Tạo tài khoản, khởi tạo API Key hoặc Hosted Form và kết nối Telegram/Website ngay trong vài phút.',
      qs_s1: 'Bước 1', qs_s1_t: 'Đăng ký tài khoản', qs_s1_d: 'Xác thực chống spam nhanh gọn.',
      qs_s2: 'Bước 2', qs_s2_t: 'Tạo Project & Key', qs_s2_d: 'Phân quyền collect/read theo domain.',
      qs_s3: 'Bước 3', qs_s3_t: 'Thu thập & Giám sát', qs_s3_d: 'Xem Live Stream, biểu đồ & xuất file.',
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
      nav_security: 'Security Shield',
      nav_sdk: 'SDK',
      nav_pricing: 'Pricing',
      nav_faq: 'FAQ',
      nav_quickstart: 'Quickstart',
      status_checking: 'Checking status...',
      status_online: 'All Systems Operational',
      status_maint: 'Under Maintenance',
      status_offline: 'Connection Error',
      hero_badge: 'Pre-DB Anti-DDoS • CAPTCHA + PoW Anti-Spam • SaaS Ready',
      hero_h1_pre: 'Enterprise ',
      hero_h1_highlight: 'Dynamic API',
      hero_h1_post: ' & Real-Time Data Platform',
      hero_desc: 'Spin up dynamic REST APIs on MongoDB in seconds, embed CORS-safe Public Analytics, Headless CMS, Hosted Forms, Telegram alerts, and multi-layer Anti-DDoS & Anti-Spam protection.',
      hero_cta_dash: 'Open Admin Dashboard',
      hero_cta_docs: 'Interactive API Docs',
      trust_1_val: '<1ms',
      trust_1_lbl: 'Edge DDoS filtering',
      trust_2_val: '5 Layers',
      trust_2_lbl: 'Anti-Spam Register',
      trust_3_val: 'SHA-256',
      trust_3_lbl: 'Hashed Keys & PoW',

      // Landing Features
      feat_eyebrow: 'Core Capabilities',
      feat_title: 'Everything you need to run fast, secure APIs',
      feat_sub: 'Engineered for rapid shipping without compromising production security or scalability.',
      f1_title: 'Dynamic CRUD, Strict Schema & Auto-TTL',
      f1_desc: 'Store and query JSON instantly via /data/{schema} with ?q= search, date/number ranges, strict JSON Schema validation, and automatic TTL expiration.',
      f2_title: 'Public Analytics, Headless CMS & Batch',
      f2_desc: 'Embed sendBeacon, 50-event Batch Ingest, 1x1 Pixel, or Public Read-Only APIs (read scope) with hidden field stripping and Domain Whitelist.',
      f3_title: 'Pre-DB Anti-DDoS Shield',
      f3_desc: 'Local Sliding-Window Rate Limiter blocks floods in <1ms before touching MongoDB, paired with Auto-Ban and emergency Under Attack Mode.',
      f4_title: '5-Layer Anti-Spam & Invite-Only Mode',
      f4_desc: 'Combines single-use SVG CAPTCHA, browser SHA-256 Proof-of-Work, Honeypot traps, 80+ disposable email blocks, and Invite Code registration.',
      f5_title: 'Hosted Forms & Telegram / Webhook Alerts',
      f5_desc: 'Auto-generate anti-spam public forms (/f/{slug}) from any Schema and receive instant Telegram Bot alerts or HMAC-SHA256 signed HTTP Webhooks.',
      f6_title: 'Multi-Project Workspaces & SaaS Quotas',
      f6_desc: 'Isolate API Keys, Schemas, and Webhooks per Project, watch events arrive in Live Event Monitor, and manage Free / Pro / Business plans.',

      // Landing Security
      sec_eyebrow: 'Defense-in-Depth Architecture',
      sec_title: 'Filtering malicious traffic before it reaches your database',
      sec_sub: 'Every incoming request passes through 5 ultra-fast checkpoints to neutralize bots, spam registrations, and DDoS spikes.',
      s1_title: 'Apache & Header Guard',
      s1_desc: 'Enforces body size caps, blocks abnormal HTTP methods, and sets CSP, HSTS & X-Frame-Options.',
      s2_title: 'Rate Limit & Auto-Ban',
      s2_desc: 'Local <1ms IP banlist & sliding-window checks with automatic progressive strike banning.',
      s3_title: 'CAPTCHA + PoW',
      s3_desc: 'Single-use SVG CAPTCHA, SHA-256 Proof-of-Work, hidden Honeypot & disposable email filter.',
      s4_title: 'JWT, Scopes & Quotas',
      s4_desc: 'Instant JWT revocation, SHA-256 hashed API Keys, exact-origin CORS & plan quotas.',
      s5_title: 'Sanitized MongoDB',
      s5_desc: 'Strips dangerous $ NoSQL operators, validates JSON Schema, and isolates data per Project.',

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
      faq_a1: 'Dynamic API Platform lets developers launch instant MongoDB REST APIs, collect website analytics via sendBeacon or pixel, serve Headless CMS content, publish anti-spam Hosted Forms, and receive instant Telegram or Webhook alerts without building a backend from scratch.',
      faq_q2: 'How does the Anti-DDoS and Anti-Spam protection work?',
      faq_a2: 'Every request passes through a pre-database local sliding-window rate limiter (<1ms) with automatic IP banning, Apache request-size guards, and a 5-layer registration shield combining SVG CAPTCHA, SHA-256 Proof-of-Work, honeypot traps, and disposable email blocking.',
      faq_q3: 'Can I start for free and upgrade later?',
      faq_a3: 'Yes. The Free plan includes full Dynamic CRUD, Public API Keys, Hosted Forms, and Webhooks. You can submit an upgrade request to Pro or Business directly from the Dashboard at any time.',

      // Landing Quickstart
      qs_title: 'Go live in 3 simple steps',
      qs_sub: 'Create an account, generate an API Key or Hosted Form, and connect your website or Telegram bot in minutes.',
      qs_s1: 'Step 1', qs_s1_t: 'Create an account', qs_s1_d: 'Fast anti-spam verification.',
      qs_s2: 'Step 2', qs_s2_t: 'Create Project & Key', qs_s2_d: 'Configure domains & collect/read scopes.',
      qs_s3: 'Step 3', qs_s3_t: 'Collect & Monitor', qs_s3_d: 'Live Event Stream, charts & exports.',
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
