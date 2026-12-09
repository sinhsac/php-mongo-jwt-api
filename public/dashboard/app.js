/**
 * Compact pure-JS SHA-256 fallback (used when SubtleCrypto is unavailable over non-HTTPS HTTP).
 */
function sha256FallbackBytes(ascii) {
  const rightRotate = (v, a) => (v >>> a) | (v << (32 - a));
  const maxWord = Math.pow(2, 32);
  let i, j, result = [];
  const words = [];
  const asciiBitLength = ascii.length * 8;
  let hash = sha256FallbackBytes.h || [];
  const k = sha256FallbackBytes.k || [];
  let primeCounter = k.length;

  const isComposite = {};
  for (let candidate = 2; primeCounter < 64; candidate++) {
    if (!isComposite[candidate]) {
      for (i = 0; i < 313; i += candidate) isComposite[i] = candidate;
      hash[primeCounter] = (Math.pow(candidate, 0.5) * maxWord) | 0;
      k[primeCounter++] = (Math.pow(candidate, 1 / 3) * maxWord) | 0;
    }
  }
  sha256FallbackBytes.h = hash.slice(0, 8);
  sha256FallbackBytes.k = k;
  hash = sha256FallbackBytes.h.slice(0);

  ascii += '\x80';
  while ((ascii.length % 64) - 56) ascii += '\x00';
  for (i = 0; i < ascii.length; i++) {
    j = ascii.charCodeAt(i);
    words[i >> 2] |= j << (((3 - i) % 4) * 8);
  }
  words[words.length] = (asciiBitLength / maxWord) | 0;
  words[words.length] = asciiBitLength;

  for (j = 0; j < words.length;) {
    const w = words.slice(j, (j += 16));
    const oldHash = hash.slice(0);
    for (i = 0; i < 64; i++) {
      const w15 = w[i - 15], w2 = w[i - 2];
      const a = hash[0], e = hash[4];
      const temp1 =
        hash[7] +
        (rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25)) +
        ((e & hash[5]) ^ (~e & hash[6])) +
        k[i] +
        (w[i] =
          i < 16
            ? w[i]
            : (w[i - 16] +
                (rightRotate(w15, 7) ^ rightRotate(w15, 18) ^ (w15 >>> 3)) +
                w[i - 7] +
                (rightRotate(w2, 17) ^ rightRotate(w2, 19) ^ (w2 >>> 10))) | 0);
      const temp2 =
        (rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22)) +
        ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
      hash = [(temp1 + temp2) | 0].concat(hash);
      hash[4] = (hash[4] + temp1) | 0;
      hash.pop();
    }
    for (i = 0; i < 8; i++) hash[i] = (hash[i] + oldHash[i]) | 0;
  }

  for (i = 0; i < 8; i++) {
    result.push((hash[i] >>> 24) & 0xff, (hash[i] >>> 16) & 0xff, (hash[i] >>> 8) & 0xff, hash[i] & 0xff);
  }
  return new Uint8Array(result);
}

function hasLeadingZeroBits(bytes, bits) {
  const fullBytes = Math.floor(bits / 8);
  const remBits = bits % 8;
  for (let i = 0; i < fullBytes; i++) {
    if (bytes[i] !== 0) return false;
  }
  if (remBits > 0) {
    const mask = (~((1 << (8 - remBits)) - 1)) & 0xff;
    if ((bytes[fullBytes] & mask) !== 0) return false;
  }
  return true;
}

async function solvePowChallenge(salt, difficulty, shouldAbort) {
  if (!difficulty || difficulty <= 0) return '0';
  const useSubtle = !!(window.crypto && window.crypto.subtle);
  const enc = new TextEncoder();
  let nonce = 0;

  while (true) {
    if (shouldAbort && shouldAbort()) return '';
    for (let step = 0; step < 400; step++) {
      const candidate = nonce.toString(36);
      const input = salt + ':' + candidate;
      let bytes;
      if (useSubtle) {
        const buf = await window.crypto.subtle.digest('SHA-256', enc.encode(input));
        bytes = new Uint8Array(buf);
      } else {
        bytes = sha256FallbackBytes(input);
      }
      if (hasLeadingZeroBits(bytes, difficulty)) {
        return candidate;
      }
      nonce++;
    }
    await new Promise((r) => setTimeout(r, 0));
  }
}

function app() {
  const base = (() => {
    const path = location.pathname.replace(/\/dashboard\/?$/, '').replace(/\/$/, '');
    return path || '';
  })();
  const originBase = location.origin + base;

  const urlParams = new URLSearchParams(location.search);
  const initialInvite = (urlParams.get('invite') || '').trim().toUpperCase();
  const initialPlanParam = (urlParams.get('plan') || '').trim().toLowerCase();

  return {
    base,
    originBase,
    dark: document.documentElement.classList.contains('dark'),
    lang: window.I18N ? window.I18N.getLang() : 'vi',

    // Plans, Pricing & Upgrade Requests
    plans: {},
    plansForm: {},
    plansModal: false,
    plansLoading: false,
    plansAdminTab: 'requests', // requests | config
    myPlanRequests: [],
    upgradeTargetPlan: initialPlanParam && ['pro', 'business'].includes(initialPlanParam) ? initialPlanParam : '',
    upgradeForm: { billing_cycle: 'monthly', contact_email: '', contact_phone: '', note: '' },
    upgradeFormHighlight: false,
    adminPlanRequests: [],
    planReqFilter: '',
    pendingPlanReqCount: 0,
    adminPlanNote: {},

    // Admin SMTP, DNS Check, Templates & Mail Logs
    mailTab: 'smtp', // smtp | templates | logs
    mailConfig: {
      enabled: false,
      host: '',
      port: 587,
      encryption: 'tls',
      username: '',
      password: '',
      has_password: false,
      from_email: '',
      from_name: 'Dynamic API Platform',
      reply_to: '',
      unsubscribe_url: '',
      brand_name: 'Dynamic API Platform',
      dkim_domain: '',
      dkim_selector: 'default',
      dkim_private_key: '',
      has_dkim_key: false,
      send_welcome: false,
    },
    mailLoading: false,
    mailTestForm: { to: '', template: 'welcome', lang: 'vi' },
    mailDns: null,
    mailDnsLoading: false,
    mailTemplates: {},
    activeTemplateKey: 'invite',
    templateEditorLang: 'vi',
    mailLogs: [],

    // Invite Email Modal
    sendInviteModal: false,
    sendInviteTarget: null,
    sendInviteForm: { to: '', note: '', lang: 'vi' },

    // Auth state
    token: localStorage.getItem('api_token') || '',
    user: JSON.parse(localStorage.getItem('api_user') || 'null'),
    authMode: (location.hash === '#register' || initialInvite !== '') ? 'register' : 'login',
    showPassword: false,
    form: { username: '', password: '', email: '', captcha_answer: '', website_url: '', invite_code: initialInvite },
    authError: '',
    loading: false,

    // Anti-spam challenge state
    challenge: null,
    challengeLoading: false,
    powStatus: 'idle',
    powNonce: '',
    powGeneration: 0,

    // Navigation
    page: 'dashboard',
    sidebarOpen: false,

    // Summaries & Analytics Charts
    summary: {},
    stats: {},
    analyticsDays: 7,
    analytics: { series: [], top_schemas: [], period_total: 0, period_public: 0 },
    hoveredBar: null,

    // Keys, Schemas, Webhooks
    keys: [],
    schemas: [],
    webhooks: [],
    webhookDeliveries: [],

    // Projects / Multi-Workspace
    projects: [{ slug: 'default', name: 'Default Workspace', is_default: true }],
    activeProject: localStorage.getItem('api_project') || 'default',
    projectModal: false,
    projectForm: { name: '', slug: '', description: '' },
    projectError: '',

    // Live Event Monitor
    liveEvents: [],
    liveRunning: false,
    liveTimer: null,
    liveSchemaFilter: '',
    liveLastTime: '',

    // Admin Invites
    invites: [],
    inviteForm: { code: '', plan_grant: 'free', max_uses: 5, expires_days: 30, note: '', send_to_email: '' },

    // Data Explorer
    dataSchemas: [],
    dataSchema: 'pageviews',
    dataFilter: '',
    dataQuery: '',
    dataFrom: '',
    dataTo: '',
    dataFields: '',
    dataOrder: 'desc',
    dataViewMode: 'table', // table | json
    dataRows: [],
    dataTotal: 0,
    dataLimit: 25,
    dataSkip: 0,
    dataLoading: false,
    selectedDocIds: [],
    importModal: false,
    importJsonText: '[\n  { "title": "Mục 1", "status": "active" },\n  { "title": "Mục 2", "status": "draft" }\n]',
    importError: '',

    // Admin Users
    users: [],
    usersTotal: 0,
    userSearch: '',
    usersLoading: false,

    // Admin Security Center
    security: {
      summary_24h: {},
      bans: [],
      events: [],
      settings: {},
      your_ip: '',
    },
    secEventFilter: '',
    secDemo: {
      window: '7d',
      kpi: {},
      countries: [],
      cities: [],
      continents: [],
      network_types: [],
      isps: [],
      devices: [],
      clients: [],
      event_types: [],
      top_ips: [],
      map_points: [],
      timeline: [],
    },
    secDemoWindow: '7d',
    secDemoLoading: false,
    secDemoTab: 'cities',
    secCountryFilter: '',
    hoveredMapPoint: null,
    hoveredSecBar: null,
    secSettingsForm: {
      registration_enabled: true,
      registration_mode: 'open',
      require_email_on_register: false,
      under_attack_mode: false,
      captcha_enabled: true,
      auto_ban_enabled: true,
      auto_ban_minutes: 30,
      pow_difficulty: 14,
    },
    banForm: { ip: '', minutes: 60, reason: 'manual_admin_ban' },
    secLoading: false,

    // Modals: API Key
    keyModal: false,
    editingKeyId: null,
    keyForm: {
      name: '',
      domainsText: '',
      schemasText: '',
      scopeCollect: true,
      scopeRead: false,
      hiddenFieldsText: '',
    },
    keyError: '',
    createdKeyFull: '',
    embedModal: false,
    embedKey: null,
    embedTab: 'beacon',

    // Modals: Schema (Visual Field Builder + JSON + TTL + Hosted Form)
    schemaModal: false,
    editingSchemaName: null,
    schemaForm: {
      name: '',
      description: '',
      schemaJson: '',
      enforce_validation: false,
      ttl_days: 0,
      form_enabled: false,
      form_slug: '',
      form_title: '',
      form_description: '',
      form_success_message: '',
    },
    schemaFields: [],
    schemaEditorTab: 'visual', // visual | json
    schemaError: '',

    // Modals: Webhook
    webhookModal: false,
    editingWebhookId: null,
    webhookForm: {
      name: '',
      type: 'slack',
      url: '',
      http_method: 'POST',
      custom_headers: [],
      payload_template: '',
      lark_secret: '',
      telegram_bot_token: '',
      telegram_chat_id: '',
      events: ['document.created'],
      schemasText: '',
    },
    webhookError: '',
    createdWebhookSecret: '',
    testingWebhookId: null,

    // Modals: Data Document
    docModal: false,
    editingDocId: null,
    docFormJson: '{\n  "title": "Ví dụ",\n  "status": "active"\n}',
    docError: '',
    inspectDoc: null,

    // Playground
    pgMethod: 'GET',
    pgPath: '/me',
    pgBody: '',
    pgResponse: '',
    pgStatus: '',
    pgTime: '',
    pgLoading: false,

    // Profile: Change password, Passkeys & Connected SSO Apps
    pwForm: { current_password: '', new_password: '', confirm_password: '' },
    pwLoading: false,
    showToken: false,
    supportsPasskey: typeof window.PublicKeyCredential !== 'undefined',
    passkeys: [],
    passkeyLoading: false,
    passkeyName: '',
    passkeyRpId: '',
    oauthConsents: [],

    // OAuth 2.0 / OIDC SSO Apps
    oauthClients: [],
    oauthEndpoints: {},
    oauthLoading: false,
    oauthModal: false,
    editingOAuthId: null,
    createdOAuthSecret: '',
    oauthError: '',
    oauthForm: {
      name: '',
      description: '',
      homepage_url: '',
      logo_url: '',
      client_type: 'confidential',
      redirectUrisText: '',
      allowed_scopes: ['openid', 'profile', 'email', 'plan', 'offline_access'],
      trusted: false,
    },
    oauthGuideClient: null,
    oauthGuideTab: 'nextauth',

    // Toast & Confirm
    toasts: [],
    confirmModal: { open: false, title: '', message: '', danger: false, onConfirm: null },

    menu: [
      { id: 'dashboard', labelKey: 'menu_dashboard', short: 'Home', adminOnly: false },
      { id: 'keys', labelKey: 'menu_keys', short: 'Keys', adminOnly: false },
      { id: 'schemas', labelKey: 'menu_schemas', short: 'Schema', adminOnly: false },
      { id: 'data', labelKey: 'menu_data', short: 'Data', adminOnly: false },
      { id: 'live', labelKey: 'menu_live', short: 'Live', adminOnly: false },
      { id: 'webhooks', labelKey: 'menu_webhooks', short: 'Hooks', adminOnly: false },
      { id: 'oauth', labelKey: 'menu_oauth', short: 'SSO', adminOnly: false },
      { id: 'playground', labelKey: 'menu_playground', short: 'API', adminOnly: false },
      { id: 'users', labelKey: 'menu_users', short: 'Users', adminOnly: true },
      { id: 'invites', labelKey: 'menu_invites', short: 'Invites', adminOnly: true },
      { id: 'plans', labelKey: 'menu_plans', short: 'Plans', adminOnly: true },
      { id: 'mail', labelKey: 'menu_mail', short: 'Email', adminOnly: true },
      { id: 'security', labelKey: 'menu_security', short: 'Shield', adminOnly: true },
      { id: 'profile', labelKey: 'menu_profile', short: 'Me', adminOnly: false },
    ],

    t(key) {
      return window.I18N ? window.I18N.t(key, this.lang) : key;
    },

    formatPlanPrice(plan) {
      return window.I18N ? window.I18N.formatPrice(plan, this.lang) : ('$' + (plan?.price_usd || 0));
    },

    toggleLang() {
      this.lang = window.I18N
        ? window.I18N.setLang(this.lang === 'vi' ? 'en' : 'vi')
        : (this.lang === 'vi' ? 'en' : 'vi');
    },

    get passwordStrength() {
      const p = this.form.password || '';
      if (!p) return { score: 0, label: '', color: 'bg-slate-200' };
      let score = 0;
      if (p.length >= 8) score++;
      if (/[a-z]/.test(p) && /[A-Z]/.test(p)) score++;
      if (/[0-9]/.test(p)) score++;
      if (/[^A-Za-z0-9]/.test(p) || p.length >= 12) score++;
      const map = [
        { label: 'Quá yếu (tối thiểu 8 ký tự, chữ & số)', color: 'bg-rose-500' },
        { label: 'Yếu', color: 'bg-rose-500' },
        { label: 'Trung bình', color: 'bg-amber-500' },
        { label: 'Mạnh', color: 'bg-emerald-500' },
        { label: 'Rất mạnh', color: 'bg-emerald-600' },
      ];
      return { score, ...map[score] };
    },

    get summaryCards() {
      const vi = this.lang !== 'en';
      if (this.user?.role === 'admin' && this.stats.users !== undefined) {
        return [
          { label: vi ? 'Tổng Users' : 'Total Users', value: this.stats.users ?? 0, sub: vi ? 'Tài khoản hệ thống' : 'Registered accounts', tone: 'indigo' },
          { label: 'API Keys', value: this.stats.api_keys ?? 0, sub: `${this.stats.schemas ?? 0} schemas`, tone: 'sky' },
          { label: 'Documents', value: this.stats.documents ?? 0, sub: `${this.stats.public_hits ?? 0} public hits`, tone: 'emerald' },
          { label: vi ? 'Chặn 24h (Shield)' : 'Blocked 24h (Shield)', value: this.stats.blocked_24h ?? 0, sub: vi ? `${this.stats.active_bans ?? 0} IP đang khóa` : `${this.stats.active_bans ?? 0} active IP bans`, tone: 'rose' },
        ];
      }
      return [
        { label: 'API Keys', value: this.summary.api_keys ?? this.keys.length, sub: vi ? `${this.summary.active_api_keys ?? 0} đang bật` : `${this.summary.active_api_keys ?? 0} active`, tone: 'indigo' },
        { label: 'Schemas', value: this.summary.schemas ?? this.schemas.length, sub: `${this.summary.webhooks ?? this.webhooks.length} webhooks`, tone: 'sky' },
        { label: 'Documents', value: this.summary.documents ?? 0, sub: vi ? 'Bản ghi lưu trữ' : 'Stored records', tone: 'emerald' },
        { label: 'Public Hits', value: this.summary.public_hits ?? 0, sub: vi ? 'Thu thập qua API Key' : 'Via Public API & Forms', tone: 'amber' },
      ];
    },

    /**
     * Auto-extract up to 5 most frequent top-level fields from current page's dataRows
     * for clean Auto-Column Table View.
     */
    get dataColumns() {
      const freq = {};
      for (const r of this.dataRows) {
        if (!r.data || typeof r.data !== 'object') continue;
        for (const k of Object.keys(r.data)) {
          if (k === '_meta') continue;
          freq[k] = (freq[k] || 0) + 1;
        }
      }
      return Object.entries(freq)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 5)
        .map(([k]) => k);
    },

    get analyticsMaxVal() {
      const series = this.analytics.series || [];
      let m = 1;
      for (const p of series) {
        if (p.total > m) m = p.total;
      }
      return m;
    },

    get topSchemaMaxVal() {
      const list = this.analytics.top_schemas || [];
      return list.length ? Math.max(1, list[0].count) : 1;
    },

    async init() {
      document.documentElement.lang = this.lang;
      this.loadPlans();
      if (this.token) {
        await this.refreshMe();
        if (this.token) {
          this.loadAllInitial();
          if (this.upgradeTargetPlan) {
            this.openPlansModal(this.upgradeTargetPlan);
          }
        }
      } else if (this.authMode === 'register') {
        this.loadChallenge();
      }
    },

    async loadPlans() {
      try {
        const res = await fetch(base + '/plans');
        const data = await res.json();
        if (res.ok && data.plans) {
          this.plans = data.plans;
          this.plansForm = JSON.parse(JSON.stringify(data.plans));
        }
      } catch {}
    },

    async savePlansConfig() {
      this.plansLoading = true;
      try {
        const res = await this.api('/admin/plans', {
          method: 'PUT',
          body: JSON.stringify({ plans: this.plansForm }),
        });
        if (res.plans) {
          this.plans = res.plans;
          this.plansForm = JSON.parse(JSON.stringify(res.plans));
        }
        this.toast(this.lang === 'en' ? 'Plans configuration saved!' : 'Đã lưu cấu hình các gói dịch vụ!');
        this.loadSummary();
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.plansLoading = false;
      }
    },

    get pendingPlanRequest() {
      return (this.myPlanRequests || []).find((r) => r.status === 'pending') || null;
    },

    async openPlansModal(preselectPlan = '') {
      this.plansModal = true;
      this.upgradeTargetPlan = '';
      this.upgradeForm = {
        billing_cycle: 'monthly',
        contact_email: this.user?.email || '',
        contact_phone: '',
        note: '',
      };
      this.loadPlans();
      await this.loadMyPlanRequests();
      if (preselectPlan && ['pro', 'business'].includes(preselectPlan) && this.summary.quota?.plan !== preselectPlan) {
        this.selectPlanForUpgrade(preselectPlan, true);
      }
    },

    selectPlanForUpgrade(pid, silentToast = false) {
      if (!pid || pid === 'free' || this.summary.quota?.plan === pid) return;
      const pending = this.pendingPlanRequest;
      this.upgradeTargetPlan = pid;

      if (pending) {
        this.upgradeForm = {
          billing_cycle: pending.billing_cycle || 'monthly',
          contact_email: pending.contact_email || this.user?.email || '',
          contact_phone: pending.contact_phone || '',
          note: pending.note || '',
        };
      } else {
        if (!this.upgradeForm.contact_email && this.user?.email) {
          this.upgradeForm.contact_email = this.user.email;
        }
      }

      // Trigger visual ring pulse on form card
      this.upgradeFormHighlight = false;
      this.$nextTick(() => {
        this.upgradeFormHighlight = true;
        setTimeout(() => { this.upgradeFormHighlight = false; }, 1600);
      });

      // Immediate feedback toast (especially important on mobile screens)
      if (!silentToast) {
        const planLabel = (this.plans[pid]?.label || pid.toUpperCase());
        if (pending && pending.requested_plan !== pid) {
          const fromLabel = (this.plans[pending.requested_plan]?.label || pending.requested_plan.toUpperCase());
          this.toast(
            this.lang === 'en'
              ? `Switching pending request from ${fromLabel} to ${planLabel} — review and tap "Save Changes" below.`
              : `Đang đổi yêu cầu chờ duyệt từ ${fromLabel} sang ${planLabel} — bấm "Lưu thay đổi" bên dưới.`
          );
        } else if (pending && pending.requested_plan === pid) {
          this.toast(
            this.lang === 'en'
              ? `Editing your pending ${planLabel} request below.`
              : `Đang chỉnh sửa yêu cầu gói ${planLabel} đang chờ duyệt bên dưới.`
          );
        } else {
          this.toast(
            this.lang === 'en'
              ? `Selected ${planLabel} plan — fill in your details and submit below.`
              : `Đã chọn gói ${planLabel} — vui lòng kiểm tra thông tin và bấm "Gửi yêu cầu" bên dưới.`
          );
        }
      }

      // Smoothly scroll the Plans modal container directly to the upgrade form (mobile-safe)
      this.$nextTick(() => {
        setTimeout(() => {
          const formEl = document.getElementById('upgrade-request-form');
          const modalBody = document.getElementById('plans-modal-scroll');
          if (formEl && modalBody) {
            const top = Math.max(0, formEl.offsetTop - 16);
            modalBody.scrollTo({ top, behavior: 'smooth' });
          } else if (formEl) {
            formEl.scrollIntoView({ behavior: 'smooth', block: 'start' });
          }
        }, 60);
      });
    },

    async loadMyPlanRequests() {
      try {
        const res = await this.api('/plan-requests/mine');
        this.myPlanRequests = res.data || [];
      } catch {}
    },

    async submitPlanRequest() {
      if (!this.upgradeTargetPlan) return;
      this.plansLoading = true;
      const pending = this.pendingPlanRequest;
      try {
        const payload = {
          requested_plan: this.upgradeTargetPlan,
          billing_cycle: this.upgradeForm.billing_cycle,
          contact_email: this.upgradeForm.contact_email,
          contact_phone: this.upgradeForm.contact_phone,
          note: this.upgradeForm.note,
          lang: this.lang,
        };

        if (pending) {
          await this.api('/plan-requests/' + pending.id, {
            method: 'PUT',
            body: JSON.stringify(payload),
          });
          const planLabel = (this.plans[this.upgradeTargetPlan]?.label || this.upgradeTargetPlan.toUpperCase());
          this.toast(
            this.lang === 'en'
              ? `Updated your pending upgrade request to ${planLabel}!`
              : `Đã cập nhật yêu cầu chờ duyệt sang gói ${planLabel}!`
          );
        } else {
          const res = await this.api('/plan-requests', {
            method: 'POST',
            body: JSON.stringify(payload),
          });
          this.toast(
            this.lang === 'en'
              ? ('Upgrade request submitted!' + (res.mail_sent ? ' Confirmation email sent.' : ''))
              : ('Đã gửi yêu cầu đăng ký gói!' + (res.mail_sent ? ' Email xác nhận đã được gửi.' : ''))
          );
        }

        this.upgradeTargetPlan = '';
        await this.loadMyPlanRequests();
        if (this.user?.role === 'admin') this.loadAdminPlanRequests();
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.plansLoading = false;
      }
    },

    cancelPendingPlanRequest(reqItem) {
      if (!reqItem || reqItem.status !== 'pending') return;
      const planLabel = (this.plans[reqItem.requested_plan]?.label || reqItem.requested_plan.toUpperCase());
      this.askConfirm(
        this.lang === 'en' ? 'Cancel Upgrade Request' : 'Hủy yêu cầu nâng cấp gói',
        this.lang === 'en'
          ? `Are you sure you want to cancel your pending upgrade request for ${planLabel}?`
          : `Bạn có chắc muốn hủy yêu cầu nâng cấp gói ${planLabel} đang chờ duyệt không?`,
        async () => {
          this.plansLoading = true;
          try {
            await this.api('/plan-requests/' + reqItem.id, { method: 'DELETE' });
            if (this.upgradeTargetPlan) this.upgradeTargetPlan = '';
            this.toast(this.lang === 'en' ? 'Upgrade request cancelled.' : 'Đã hủy yêu cầu nâng cấp gói.');
            await this.loadMyPlanRequests();
            if (this.user?.role === 'admin') this.loadAdminPlanRequests();
          } catch (e) {
            this.toast(e.message, 'error');
          } finally {
            this.plansLoading = false;
          }
        },
        true
      );
    },

    async loadAdminPlanRequests() {
      try {
        const qs = this.planReqFilter ? '?status=' + encodeURIComponent(this.planReqFilter) : '';
        const res = await this.api('/admin/plan-requests' + qs);
        this.adminPlanRequests = res.data || [];
        this.pendingPlanReqCount = res.pending_count ?? 0;
      } catch {}
    },

    async processPlanRequest(reqItem, status) {
      try {
        const note = this.adminPlanNote[reqItem.id] || '';
        const res = await this.api('/admin/plan-requests/' + reqItem.id, {
          method: 'PATCH',
          body: JSON.stringify({ status, admin_note: note, send_email: true }),
        });
        this.toast(
          status === 'approved'
            ? (`Đã duyệt gói ${reqItem.requested_plan.toUpperCase()} cho ${reqItem.username}` + (res.mail_sent ? ' (đã gửi email)' : ''))
            : 'Đã từ chối yêu cầu gói'
        );
        this.loadAdminPlanRequests();
        this.loadUsers();
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    // ---------- Admin SMTP, Templates & Mail Logs ----------
    async loadMailAll() {
      this.loadMailConfig();
      this.loadMailTemplates();
      this.loadMailLogs();
    },

    async loadMailConfig() {
      try {
        const res = await this.api('/admin/mail/config');
        if (res.config) {
          this.mailConfig = { ...this.mailConfig, ...res.config, password: '', dkim_private_key: '' };
        }
      } catch {}
    },

    async saveMailConfig() {
      this.mailLoading = true;
      try {
        const payload = { ...this.mailConfig };
        if (!payload.password) delete payload.password;
        if (!payload.dkim_private_key) delete payload.dkim_private_key;
        const res = await this.api('/admin/mail/config', {
          method: 'PUT',
          body: JSON.stringify(payload),
        });
        if (res.config) {
          this.mailConfig = { ...this.mailConfig, ...res.config, password: '', dkim_private_key: '' };
        }
        this.toast(this.lang === 'en' ? 'SMTP configuration saved!' : 'Đã lưu cấu hình SMTP!');
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.mailLoading = false;
      }
    },

    async clearDkimKey() {
      try {
        const res = await this.api('/admin/mail/config', {
          method: 'PUT',
          body: JSON.stringify({ dkim_private_key: '__CLEAR__' }),
        });
        if (res.config) this.mailConfig = { ...this.mailConfig, ...res.config, password: '', dkim_private_key: '' };
        this.toast('Đã xóa khóa DKIM');
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    async runDnsCheck() {
      this.mailDnsLoading = true;
      try {
        this.mailDns = await this.api('/admin/mail/dns-check');
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.mailDnsLoading = false;
      }
    },

    async sendTestEmail() {
      if (!this.mailTestForm.to.trim()) {
        this.toast('Vui lòng nhập email nhận thử', 'error');
        return;
      }
      this.mailLoading = true;
      try {
        const res = await this.api('/admin/mail/test', {
          method: 'POST',
          body: JSON.stringify(this.mailTestForm),
        });
        this.toast(res.message || 'Đã gửi email thử!');
        this.loadMailLogs();
      } catch (e) {
        this.toast(e.message, 'error');
        this.loadMailLogs();
      } finally {
        this.mailLoading = false;
      }
    },

    async loadMailTemplates() {
      try {
        const res = await this.api('/admin/mail/templates');
        this.mailTemplates = res.templates || {};
      } catch {}
    },

    async saveActiveTemplate() {
      const tpl = this.mailTemplates[this.activeTemplateKey];
      if (!tpl) return;
      this.mailLoading = true;
      try {
        await this.api('/admin/mail/templates/' + encodeURIComponent(this.activeTemplateKey), {
          method: 'PUT',
          body: JSON.stringify({
            subject_vi: tpl.subject_vi,
            subject_en: tpl.subject_en,
            body_vi: tpl.body_vi,
            body_en: tpl.body_en,
          }),
        });
        this.toast('Đã lưu template email!');
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.mailLoading = false;
      }
    },

    async resetActiveTemplate() {
      try {
        const res = await this.api('/admin/mail/templates/' + encodeURIComponent(this.activeTemplateKey) + '/reset', { method: 'POST' });
        if (res.template) this.mailTemplates[this.activeTemplateKey] = res.template;
        this.toast('Đã khôi phục template mặc định');
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    insertTemplateVar(v) {
      const tpl = this.mailTemplates[this.activeTemplateKey];
      if (!tpl) return;
      const field = this.templateEditorLang === 'en' ? 'body_en' : 'body_vi';
      tpl[field] = (tpl[field] || '') + ` {{${v}}}`;
    },

    renderTemplatePreview() {
      const tpl = this.mailTemplates[this.activeTemplateKey];
      if (!tpl) return '';
      const raw = this.templateEditorLang === 'en' ? (tpl.body_en || '') : (tpl.body_vi || '');
      const sample = {
        brand_name: this.mailConfig.brand_name || 'Dynamic API Platform',
        username: this.user?.username || 'nguyenvana',
        invite_code: 'INV-DEMO2026',
        plan_name: 'Pro',
        billing_cycle: this.templateEditorLang === 'en' ? 'Monthly' : 'Theo tháng',
        price: this.templateEditorLang === 'en' ? '$9/mo' : '199.000đ/tháng',
        request_id: 'REQ-8F3A12',
        documents_limit: '100,000',
        public_req_limit: '500,000',
        register_url: this.originBase + '/dashboard/?invite=INV-DEMO2026#register',
        dashboard_url: this.originBase + '/dashboard/',
        expires_at: '2026-12-31',
        note: this.templateEditorLang === 'en' ? 'Welcome aboard!' : 'Chào mừng bạn tham gia hệ thống!',
        admin_note: this.templateEditorLang === 'en' ? 'Activated successfully.' : 'Đã kích hoạt gói thành công.',
      };
      return raw.replace(/\{\{\s*([a-zA-Z0-9_]+)\s*\}\}/g, (_, k) => sample[k] ?? '');
    },

    renderTemplatePreviewDocument() {
      const inner = this.renderTemplatePreview();
      return `<!DOCTYPE html><html><head><meta charset="utf-8"><style>body{margin:0;padding:16px;font-family:Inter,system-ui,sans-serif;font-size:13px;line-height:1.6;color:#334155;background:#fff}a{color:#4f46e5}</style></head><body>${inner}</body></html>`;
    },

    async loadMailLogs() {
      try {
        const res = await this.api('/admin/mail/logs?limit=40');
        this.mailLogs = res.data || [];
      } catch {}
    },

    openSendInviteModal(inv) {
      this.sendInviteTarget = inv;
      this.sendInviteForm = { to: '', note: inv.note || '', lang: this.lang };
      this.sendInviteModal = true;
    },

    async submitSendInviteEmail() {
      if (!this.sendInviteTarget || !this.sendInviteForm.to.trim()) return;
      this.mailLoading = true;
      try {
        const res = await this.api('/admin/invites/' + this.sendInviteTarget.id + '/send', {
          method: 'POST',
          body: JSON.stringify(this.sendInviteForm),
        });
        this.toast(res.message || 'Đã gửi email lời mời!');
        this.sendInviteModal = false;
        this.loadInvites();
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.mailLoading = false;
      }
    },

    openProjectModal() {
      this.sidebarOpen = false;
      this.projectError = '';
      this.projectForm = { name: '', slug: '', description: '' };
      this.projectModal = true;
    },

    toggleTheme() {
      this.dark = !this.dark;
      document.documentElement.classList.toggle('dark', this.dark);
      localStorage.setItem('theme', this.dark ? 'dark' : 'light');
    },

    toast(message, type = 'success') {
      const id = Date.now() + Math.random();
      this.toasts.push({ id, message, type });
      setTimeout(() => {
        this.toasts = this.toasts.filter((t) => t.id !== id);
      }, 4200);
    },

    askConfirm(title, message, onConfirm, danger = true) {
      this.confirmModal = { open: true, title, message, danger, onConfirm };
    },

    async runConfirmed() {
      const fn = this.confirmModal.onConfirm;
      this.confirmModal.open = false;
      if (typeof fn === 'function') await fn();
    },

    async copyText(text, label = 'Đã sao chép vào clipboard') {
      try {
        await navigator.clipboard.writeText(text);
        this.toast(label, 'success');
      } catch {
        this.toast('Không thể tự động sao chép, vui lòng chọn thủ công', 'error');
      }
    },

    switchAuthMode(mode) {
      this.authMode = mode;
      this.authError = '';
      if (mode === 'register' && !this.challenge) {
        this.loadChallenge();
      }
    },

    async loadChallenge() {
      this.challengeLoading = true;
      this.powStatus = 'idle';
      this.powNonce = '';
      this.form.captcha_answer = '';
      const gen = ++this.powGeneration;
      try {
        const res = await fetch(base + '/auth/challenge');
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Không tải được mã xác thực');
        this.challenge = data;

        if (data.registration_enabled && data.pow_difficulty > 0) {
          this.powStatus = 'solving';
          const nonce = await solvePowChallenge(data.pow_salt, data.pow_difficulty, () => this.powGeneration !== gen);
          if (this.powGeneration === gen && nonce) {
            this.powNonce = nonce;
            this.powStatus = 'solved';
          }
        } else {
          this.powStatus = 'solved';
        }
      } catch (e) {
        this.authError = e.message;
      } finally {
        this.challengeLoading = false;
      }
    },

    async api(path, options = {}) {
      const headers = {
        'Content-Type': 'application/json',
        'X-Project-Id': this.activeProject || 'default',
        ...(options.headers || {}),
      };
      if (this.token) headers['Authorization'] = 'Bearer ' + this.token;
      const res = await fetch(base + path, { ...options, headers });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        if (res.status === 401 && this.token && !path.startsWith('/login') && !path.startsWith('/me/password')) {
          this.clearSession();
        }
        const detail = Array.isArray(data.validation_errors) && data.validation_errors.length
          ? `${data.error}: ${data.validation_errors.join(' ')}`
          : (data.error || res.statusText || 'Lỗi kết nối');
        const err = new Error(detail);
        err.code = data.code || null;
        err.status = res.status;
        throw err;
      }
      return data;
    },

    async doLogin() {
      this.loading = true;
      this.authError = '';
      try {
        const data = await this.api('/login', {
          method: 'POST',
          body: JSON.stringify({ username: this.form.username, password: this.form.password }),
        });
        this.token = data.token;
        this.user = data.user;
        localStorage.setItem('api_token', this.token);
        localStorage.setItem('api_user', JSON.stringify(this.user));
        this.form.password = '';
        this.toast('Đăng nhập thành công!');
        this.loadAllInitial();
      } catch (e) {
        this.authError = e.message;
      } finally {
        this.loading = false;
      }
    },

    b64urlToBytes(b64url) {
      const pad = '='.repeat((4 - (b64url.length % 4)) % 4);
      const b64 = (b64url + pad).replace(/-/g, '+').replace(/_/g, '/');
      const raw = atob(b64);
      const out = new Uint8Array(raw.length);
      for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
      return out;
    },

    bytesToB64url(buf) {
      const bytes = new Uint8Array(buf);
      let bin = '';
      for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
      return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    },

    async doPasskeyLogin() {
      if (!this.supportsPasskey) {
        this.authError = 'Trình duyệt của bạn chưa hỗ trợ Passkey (WebAuthn).';
        return;
      }
      this.loading = true;
      this.authError = '';
      try {
        const opts = await this.api('/auth/passkeys/login/options', {
          method: 'POST',
          body: JSON.stringify({ username: (this.form.username || '').trim() }),
        });
        const pk = opts.publicKey;
        const credential = await navigator.credentials.get({
          publicKey: {
            challenge: this.b64urlToBytes(pk.challenge),
            rpId: pk.rpId,
            timeout: pk.timeout || 60000,
            userVerification: pk.userVerification || 'preferred',
            allowCredentials: (pk.allowCredentials || []).map((c) => ({
              type: 'public-key',
              id: this.b64urlToBytes(c.id),
              transports: c.transports,
            })),
          },
        });
        if (!credential) throw new Error('Đã hủy xác thực Passkey.');

        const data = await this.api('/auth/passkeys/login/verify', {
          method: 'POST',
          body: JSON.stringify({
            challenge_id: opts.challenge_id,
            id: credential.id,
            rawId: this.bytesToB64url(credential.rawId),
            response: {
              clientDataJSON: this.bytesToB64url(credential.response.clientDataJSON),
              authenticatorData: this.bytesToB64url(credential.response.authenticatorData),
              signature: this.bytesToB64url(credential.response.signature),
            },
          }),
        });
        this.token = data.token;
        this.user = data.user;
        localStorage.setItem('api_token', this.token);
        localStorage.setItem('api_user', JSON.stringify(this.user));
        this.toast(`Đăng nhập thành công bằng Passkey (${data.passkey || 'WebAuthn'})!`);
        this.loadAllInitial();
      } catch (e) {
        this.authError = e.name === 'NotAllowedError'
          ? 'Đã hủy hoặc hết thời gian xác thực Passkey.'
          : e.message;
      } finally {
        this.loading = false;
      }
    },

    async doRegister() {
      if (!this.challenge || !this.challenge.registration_enabled) {
        this.authError = 'Đăng ký công khai hiện đang tạm đóng.';
        return;
      }
      if (this.powStatus === 'solving') {
        this.authError = 'Đang hoàn tất xác thực trình duyệt, vui lòng đợi 1 giây...';
        return;
      }
      this.loading = true;
      this.authError = '';
      try {
        const payload = {
          username: this.form.username,
          password: this.form.password,
          email: this.form.email || undefined,
          invite_code: this.form.invite_code || undefined,
          challenge_id: this.challenge.challenge_id,
          challenge_token: this.challenge.challenge_token,
          captcha_answer: this.form.captcha_answer,
          pow_nonce: this.powNonce,
          website_url: this.form.website_url,
        };
        const data = await this.api('/register', {
          method: 'POST',
          body: JSON.stringify(payload),
        });
        this.token = data.token;
        this.user = data.user;
        localStorage.setItem('api_token', this.token);
        localStorage.setItem('api_user', JSON.stringify(this.user));
        this.form.password = '';
        this.challenge = null;
        this.toast('Tạo tài khoản thành công!');
        this.loadAllInitial();
      } catch (e) {
        this.authError = e.message;
        this.loadChallenge();
      } finally {
        this.loading = false;
      }
    },

    clearSession() {
      this.token = '';
      this.user = null;
      localStorage.removeItem('api_token');
      localStorage.removeItem('api_user');
      this.page = 'dashboard';
    },

    async logout() {
      try {
        if (this.token) await this.api('/logout', { method: 'POST' });
      } catch {}
      this.clearSession();
      this.toast('Đã đăng xuất và thu hồi phiên an toàn');
    },

    async refreshMe() {
      try {
        this.user = await this.api('/me');
        localStorage.setItem('api_user', JSON.stringify(this.user));
      } catch {
        this.clearSession();
      }
    },

    loadAllInitial() {
      this.loadProjects();
      this.loadSummary();
      this.loadAnalytics();
      this.loadKeys();
      this.loadSchemas();
      this.loadDataSchemas();
      this.loadWebhooks();
      if (this.user?.role === 'admin') {
        this.loadStats();
        this.loadUsers();
        this.loadSecurity();
        this.loadInvites();
        this.loadAdminPlanRequests();
      }
    },

    navigate(id) {
      if (this.page === 'live' && id !== 'live') {
        this.stopLiveMonitor();
      }
      this.page = id;
      this.sidebarOpen = false;
      if (id === 'keys') this.loadKeys();
      if (id === 'schemas') this.loadSchemas();
      if (id === 'webhooks') {
        this.loadWebhooks();
        this.loadWebhookDeliveries();
      }
      if (id === 'oauth') {
        this.loadOAuthClients();
      }
      if (id === 'profile') {
        this.loadPasskeys();
        this.loadOAuthConsents();
      }
      if (id === 'live') {
        this.startLiveMonitor();
      }
      if (id === 'data') {
        this.loadDataSchemas();
        if (this.dataSchema) this.loadData();
      }
      if (id === 'users' && this.user?.role === 'admin') this.loadUsers();
      if (id === 'invites' && this.user?.role === 'admin') this.loadInvites();
      if (id === 'plans' && this.user?.role === 'admin') {
        this.loadPlans();
        this.loadAdminPlanRequests();
      }
      if (id === 'mail' && this.user?.role === 'admin') this.loadMailAll();
      if (id === 'security' && this.user?.role === 'admin') {
        this.loadSecurity();
        this.loadInvites();
      }
      if (id === 'dashboard') {
        this.loadSummary();
        this.loadAnalytics();
        if (this.user?.role === 'admin') this.loadStats();
      }
    },

    // ---------- Projects / Workspaces ----------
    async loadProjects() {
      try {
        const res = await this.api('/projects');
        this.projects = res.data || [{ slug: 'default', name: 'Default Workspace', is_default: true }];
        if (!this.projects.some((p) => p.slug === this.activeProject)) {
          this.activeProject = 'default';
          localStorage.setItem('api_project', 'default');
        }
      } catch {}
    },

    switchProject(slug) {
      this.activeProject = slug || 'default';
      localStorage.setItem('api_project', this.activeProject);
      this.dataRows = [];
      this.liveEvents = [];
      this.toast(`Đã chuyển sang workspace: ${this.activeProject}`);
      this.loadSummary();
      this.loadAnalytics();
      this.loadKeys();
      this.loadSchemas();
      this.loadDataSchemas();
      this.loadWebhooks();
      if (this.page === 'data' && this.dataSchema) this.loadData(true);
      if (this.page === 'live') this.fetchLiveEvents(true);
    },

    async createProject() {
      this.loading = true;
      this.projectError = '';
      try {
        const res = await this.api('/projects', {
          method: 'POST',
          body: JSON.stringify(this.projectForm),
        });
        this.projectModal = false;
        this.projectForm = { name: '', slug: '', description: '' };
        await this.loadProjects();
        if (res.data?.slug) this.switchProject(res.data.slug);
        this.toast('Đã tạo Project mới!');
      } catch (e) {
        this.projectError = e.message;
      } finally {
        this.loading = false;
      }
    },

    deleteActiveProject() {
      if (this.activeProject === 'default') return;
      const slug = this.activeProject;
      this.askConfirm(
        `Xóa Project "${slug}"?`,
        `Toàn bộ API Keys, Schemas, Webhooks và Documents thuộc project "${slug}" sẽ bị xóa vĩnh viễn.`,
        async () => {
          try {
            await this.api('/projects/' + encodeURIComponent(slug), { method: 'DELETE' });
            this.toast(`Đã xóa project ${slug}`);
            await this.loadProjects();
            this.switchProject('default');
          } catch (e) {
            this.toast(e.message, 'error');
          }
        }
      );
    },

    // ---------- Live Event Monitor ----------
    startLiveMonitor() {
      this.stopLiveMonitor();
      this.liveRunning = true;
      this.fetchLiveEvents(true);
      this.liveTimer = setInterval(() => {
        if (this.liveRunning && this.page === 'live' && this.token) {
          this.fetchLiveEvents(false);
        }
      }, 3000);
    },

    stopLiveMonitor() {
      this.liveRunning = false;
      if (this.liveTimer) {
        clearInterval(this.liveTimer);
        this.liveTimer = null;
      }
    },

    async fetchLiveEvents(reset = false) {
      try {
        const qs = new URLSearchParams({ limit: '30' });
        if (this.liveSchemaFilter.trim()) qs.set('schema', this.liveSchemaFilter.trim());
        const res = await this.api('/events/recent?' + qs.toString());
        this.liveEvents = res.data || [];
        this.liveLastTime = res.server_time || new Date().toISOString();
      } catch {}
    },

    async fireTestEvent() {
      const schema = this.liveSchemaFilter.trim() || 'events';
      try {
        await this.api('/data/' + encodeURIComponent(schema), {
          method: 'POST',
          body: JSON.stringify({
            event: 'live_test_ping',
            message: 'Sự kiện kiểm thử từ Live Event Monitor',
            project: this.activeProject,
            ts: new Date().toISOString(),
          }),
        });
        this.toast(`Đã gửi 1 sự kiện thử vào "${schema}"`);
        this.fetchLiveEvents(true);
        this.loadSummary();
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    // ---------- Admin Invite Codes ----------
    async loadInvites() {
      try {
        const res = await this.api('/admin/invites');
        this.invites = res.data || [];
      } catch {}
    },

    async createInvite() {
      try {
        const res = await this.api('/admin/invites', {
          method: 'POST',
          body: JSON.stringify({ ...this.inviteForm, lang: this.lang }),
        });
        const mailMsg = res.mail_result
          ? (res.mail_result.success ? ' • Đã gửi email mời!' : (' • Lỗi gửi mail: ' + res.mail_result.error))
          : '';
        this.inviteForm = { code: '', plan_grant: 'free', max_uses: 5, expires_days: 30, note: '', send_to_email: '' };
        this.toast(`Đã tạo mã mời: ${res.data?.code}${mailMsg}`);
        this.loadInvites();
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    async deleteInvite(id) {
      try {
        await this.api('/admin/invites/' + id, { method: 'DELETE' });
        this.toast('Đã xóa mã mời');
        this.loadInvites();
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    async updateUserPlan(id, plan) {
      try {
        await this.api('/admin/users/' + id, { method: 'PATCH', body: JSON.stringify({ plan }) });
        this.toast(`Đã chuyển gói người dùng sang ${plan.toUpperCase()}`);
        this.loadUsers();
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    quotaPercent(used, max) {
      if (!max || max <= 0) return 0;
      return Math.min(100, Math.round((Number(used || 0) / Number(max)) * 100));
    },

    // ---------- Summaries & Analytics ----------
    async loadSummary() {
      try {
        this.summary = await this.api('/dashboard/summary');
      } catch {}
    },
    async loadStats() {
      try {
        this.stats = await this.api('/admin/stats');
      } catch {}
    },
    async loadAnalytics(days = null) {
      if (days) this.analyticsDays = days;
      try {
        const scope = this.user?.role === 'admin' ? '&scope=all' : '';
        this.analytics = await this.api('/analytics/overview?days=' + this.analyticsDays + scope);
      } catch {}
    },

    // ---------- API Keys ----------
    async loadKeys() {
      try {
        const res = await this.api('/api-keys');
        this.keys = res.data || [];
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    openKeyModal(existing = null) {
      this.keyError = '';
      this.createdKeyFull = '';
      if (existing) {
        const scopes = existing.scopes || ['collect'];
        this.editingKeyId = existing.id;
        this.keyForm = {
          name: existing.name,
          domainsText: (existing.allowed_domains || []).join('\n'),
          schemasText: Array.isArray(existing.allowed_schemas) ? existing.allowed_schemas.join(', ') : '',
          scopeCollect: scopes.includes('collect'),
          scopeRead: scopes.includes('read'),
          hiddenFieldsText: Array.isArray(existing.hidden_fields) ? existing.hidden_fields.join(', ') : '',
        };
      } else {
        this.editingKeyId = null;
        this.keyForm = {
          name: '',
          domainsText: location.hostname || 'example.com',
          schemasText: '',
          scopeCollect: true,
          scopeRead: false,
          hiddenFieldsText: '',
        };
      }
      this.keyModal = true;
    },

    async saveKey() {
      this.loading = true;
      this.keyError = '';
      const domains = this.keyForm.domainsText.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
      const schemasList = this.keyForm.schemasText.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
      const hiddenList = this.keyForm.hiddenFieldsText.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
      const scopes = [];
      if (this.keyForm.scopeCollect) scopes.push('collect');
      if (this.keyForm.scopeRead) scopes.push('read');

      if (!scopes.length) {
        this.keyError = 'Vui lòng chọn ít nhất 1 quyền (collect hoặc read).';
        this.loading = false;
        return;
      }

      const body = {
        name: this.keyForm.name,
        allowed_domains: domains,
        allowed_schemas: schemasList.length ? schemasList : null,
        scopes,
        hidden_fields: hiddenList,
      };
      try {
        if (this.editingKeyId) {
          await this.api('/api-keys/' + this.editingKeyId, { method: 'PATCH', body: JSON.stringify(body) });
          this.toast('Đã cập nhật API Key');
          this.keyModal = false;
        } else {
          const res = await this.api('/api-keys', { method: 'POST', body: JSON.stringify(body) });
          this.createdKeyFull = res.data?.key || '';
          this.toast('Đã tạo API Key mới — hãy lưu lại ngay!');
        }
        await this.loadKeys();
        this.loadSummary();
      } catch (e) {
        this.keyError = e.message;
      } finally {
        this.loading = false;
      }
    },

    async toggleKeyEnabled(k) {
      try {
        await this.api('/api-keys/' + k.id, {
          method: 'PATCH',
          body: JSON.stringify({ enabled: !k.enabled }),
        });
        k.enabled = !k.enabled;
        this.toast(k.enabled ? 'Đã bật API Key' : 'Đã tạm tắt API Key');
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    rotateKey(k) {
      this.askConfirm(
        'Xoay (Rotate) API Key?',
        `Key cũ của "${k.name}" sẽ ngừng hoạt động ngay lập tức và được thay bằng khóa mới.`,
        async () => {
          try {
            const res = await this.api('/api-keys/' + k.id + '/rotate', { method: 'POST' });
            this.editingKeyId = null;
            this.createdKeyFull = res.data?.key || '';
            this.keyModal = true;
            this.toast('Đã xoay API Key mới!');
            this.loadKeys();
          } catch (e) {
            this.toast(e.message, 'error');
          }
        },
        true
      );
    },

    deleteKey(k) {
      this.askConfirm('Xóa API Key?', `Bạn chắc chắn muốn xóa "${k.name}"? Các website dùng key này sẽ bị từ chối.`, async () => {
        try {
          await this.api('/api-keys/' + k.id, { method: 'DELETE' });
          this.toast('Đã xóa API Key');
          this.loadKeys();
          this.loadSummary();
        } catch (e) {
          this.toast(e.message, 'error');
        }
      });
    },

    openEmbedModal(k) {
      this.embedKey = k;
      this.embedTab = 'sdk';
      this.embedModal = true;
    },

    getEmbedCode() {
      const keyPlaceholder = this.embedKey ? this.embedKey.key : 'ak_your_full_key';
      const schemaName = (this.embedKey?.allowed_schemas && this.embedKey.allowed_schemas[0]) || 'pageviews';
      const domainSample = (this.embedKey?.allowed_domains && this.embedKey.allowed_domains[0]) || 'example.com';

      if (this.embedTab === 'sdk') {
        const scopes = this.embedKey?.scopes || ['collect'];
        const lines = [
          `// 1. Cài đặt SDK chính thức (0 dependency):`,
          `// npm install github:sinhsac/dynamic-api-sdk`,
          `import { createDynamicApiClient } from '@sinhsac/dynamic-api-sdk';`,
          ``,
          `const api = createDynamicApiClient({`,
          `  baseUrl: '${this.originBase}',`,
          `  apiKey: '${keyPlaceholder}', // Thay bằng full API Key của bạn`,
          `  projectId: '${this.activeProject || 'default'}',`,
          `});`,
          ``,
        ];
        if (scopes.includes('collect')) {
          lines.push(
            `// Tự động đo pageview SPA hoặc gửi sự kiện bằng sendBeacon:`,
            `api.public.autoPageviews({ schema: '${schemaName}' });`,
            `await api.track('${schemaName}', { path: location.pathname, title: document.title }, { beacon: true });`
          );
        }
        if (scopes.includes('read')) {
          lines.push(
            ``,
            `// Đọc dữ liệu công khai (Headless CMS):`,
            `const { data, total } = await api.cms.list('${schemaName}', { limit: 20, order: 'desc' });`,
            `console.log('Loaded', total, data);`
          );
        }
        return lines.join('\n');
      }

      if (this.embedTab === 'python') {
        const scopes = this.embedKey?.scopes || ['collect'];
        const lines = [
          `# Cài đặt Python SDK (0 dependency):`,
          `# pip install git+https://github.com/sinhsac/dynamic-api-python.git`,
          `from dynamic_api import DynamicApiClient`,
          ``,
          `api = DynamicApiClient(`,
          `    base_url="${this.originBase}",`,
          `    api_key="${keyPlaceholder}",`,
          `    project_id="${this.activeProject || 'default'}",`,
          `)`,
        ];
        if (scopes.includes('collect')) {
          lines.push(``, `api.track("${schemaName}", {"source": "python_backend", "status": "ok"})`);
        }
        if (scopes.includes('read')) {
          lines.push(``, `res = api.cms_list("${schemaName}", limit=20, order="desc")`, `print(res["data"])`);
        }
        return lines.join('\n');
      }

      if (this.embedTab === 'java') {
        const scopes = this.embedKey?.scopes || ['collect'];
        const lines = [
          `// JitPack / Maven: com.github.sinhsac:dynamic-api-java:v1.0.0`,
          `import io.github.sinhsac.dynamicapi.*;`,
          `import java.util.Map;`,
          ``,
          `DynamicApiClient api = DynamicApiClient.builder("${this.originBase}")`,
          `        .apiKey("${keyPlaceholder}")`,
          `        .projectId("${this.activeProject || 'default'}")`,
          `        .build();`,
        ];
        if (scopes.includes('collect')) {
          lines.push(``, `api.track("${schemaName}", Map.of("source", "java_service", "status", "ok"));`);
        }
        if (scopes.includes('read')) {
          lines.push(``, `var res = api.cmsList("${schemaName}", QueryOptions.create().limit(20).order("desc"));`);
        }
        return lines.join('\n');
      }

      if (this.embedTab === 'beacon') {
        return `<script>
(function() {
  const API_BASE = '${this.originBase}';
  const API_KEY  = '${keyPlaceholder}'; // Thay bằng full key của bạn

  window.trackEvent = function(schema, data) {
    const url = API_BASE + '/public/collect?api_key=' + encodeURIComponent(API_KEY);
    const payload = JSON.stringify({ schema: schema || '${schemaName}', data: data || {}, beacon: true });
    if (navigator.sendBeacon) {
      navigator.sendBeacon(url, new Blob([payload], { type: 'application/json' }));
    } else {
      fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: payload, keepalive: true }).catch(() => {});
    }
  };

  trackEvent('${schemaName}', { path: location.pathname, title: document.title });
})();
</script>`;
      }
      if (this.embedTab === 'batch') {
        return `// Gửi gộp nhiều sự kiện trong 1 HTTP request (tối đa 50 events/lần)
await fetch('${this.originBase}/public/batch', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'X-API-Key': '${keyPlaceholder}' },
  body: JSON.stringify({
    events: [
      { schema: '${schemaName}', data: { path: '/home', action: 'view' } },
      { schema: '${schemaName}', data: { path: '/pricing', action: 'click_cta' } }
    ]
  })
});`;
      }
      if (this.embedTab === 'read') {
        return `// Đọc dữ liệu Public Headless CMS (yêu cầu API Key có quyền 'read')
const res = await fetch('${this.originBase}/public/data/${schemaName}?limit=20&order=desc', {
  headers: { 'X-API-Key': '${keyPlaceholder}' }
});
const { data, total } = await res.json();
console.log('Loaded', total, 'items:', data);`;
      }
      if (this.embedTab === 'form') {
        return `<!-- Form liên hệ không cần backend — gửi thẳng vào schema '${schemaName}' -->
<form id="contact-form">
  <input name="full_name" required placeholder="Họ và tên" />
  <input name="email" type="email" required placeholder="Email" />
  <textarea name="message" required placeholder="Nội dung"></textarea>
  <button type="submit">Gửi liên hệ</button>
</form>
<script>
document.getElementById('contact-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const data = Object.fromEntries(new FormData(e.target));
  const res = await fetch('${this.originBase}/public/data/${schemaName}', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': '${keyPlaceholder}' },
    body: JSON.stringify(data)
  });
  alert(res.ok ? 'Đã gửi thành công!' : 'Gửi thất bại, vui lòng thử lại.');
});
</script>`;
      }
      if (this.embedTab === 'pixel') {
        return `<img src="${this.originBase}/public/pixel.gif?api_key=${keyPlaceholder}&schema=${schemaName}&t=Home" width="1" height="1" alt="" style="display:none" />`;
      }
      if (this.embedTab === 'php') {
        const scopes = this.embedKey?.scopes || ['collect'];
        const lines = [
          `<?php`,
          `// Official PHP 8.1+ SDK (0 dependency): https://github.com/sinhsac/dynamic-api-php`,
          `use DynamicApi\\DynamicApiClient;`,
          ``,
          `$api = new DynamicApiClient([`,
          `    'base_url'   => '${this.originBase}',`,
          `    'api_key'    => '${keyPlaceholder}',`,
          `    'project_id' => '${this.activeProject || 'default'}',`,
          `]);`,
        ];
        if (scopes.includes('collect')) {
          lines.push(``, `$api->track('${schemaName}', ['source' => 'php_backend', 'status' => 'ok']);`);
        }
        if (scopes.includes('read')) {
          lines.push(``, `$res = $api->cmsList('${schemaName}', ['limit' => 20, 'order' => 'desc']);`);
        }
        return lines.join('\n');
      }
      return `curl -X POST "${this.originBase}/public/data/${schemaName}" \\
  -H "X-API-Key: ${keyPlaceholder}" \\
  -H "Origin: https://${domainSample}" \\
  -H "Content-Type: application/json" \\
  -d '{"path":"/pricing","event":"view"}'`;
    },

    // ---------- Schemas & Visual Field Builder ----------
    async loadSchemas() {
      try {
        const res = await this.api('/schemas');
        this.schemas = res.data || [];
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    openSchemaModal(existing = null) {
      this.schemaError = '';
      this.schemaEditorTab = 'visual';
      if (existing) {
        this.editingSchemaName = existing.name;
        this.schemaForm = {
          name: existing.name,
          description: existing.description || '',
          schemaJson: existing.schema ? JSON.stringify(existing.schema, null, 2) : '',
          enforce_validation: !!existing.enforce_validation,
          ttl_days: Number(existing.ttl_days || 0),
          form_enabled: !!existing.form_enabled,
          form_slug: existing.form_slug || '',
          form_title: existing.form_title || '',
          form_description: existing.form_description || '',
          form_success_message: existing.form_success_message || '',
        };
        this.parseSchemaToFields(existing.schema);
      } else {
        this.editingSchemaName = null;
        this.schemaForm = {
          name: '',
          description: '',
          schemaJson: '',
          enforce_validation: true,
          ttl_days: 0,
          form_enabled: false,
          form_slug: '',
          form_title: '',
          form_description: '',
          form_success_message: '',
        };
        this.schemaFields = [{ name: 'title', type: 'string', format: '', required: true }];
        this.syncFieldsToJson();
      }
      this.schemaModal = true;
    },

    parseSchemaToFields(schemaObj) {
      const fields = [];
      if (schemaObj && typeof schemaObj === 'object' && schemaObj.properties) {
        const req = Array.isArray(schemaObj.required) ? schemaObj.required : [];
        for (const [name, def] of Object.entries(schemaObj.properties)) {
          fields.push({
            name,
            type: def.type || 'string',
            format: def.format || '',
            required: req.includes(name),
          });
        }
      }
      this.schemaFields = fields;
    },

    addSchemaField() {
      this.schemaFields.push({ name: '', type: 'string', format: '', required: false });
    },

    removeSchemaField(idx) {
      this.schemaFields.splice(idx, 1);
      this.syncFieldsToJson();
    },

    syncFieldsToJson() {
      const properties = {};
      const required = [];
      for (const f of this.schemaFields) {
        const name = (f.name || '').trim();
        if (!name) continue;
        const prop = { type: f.type || 'string' };
        if (f.type === 'string' && f.format) prop.format = f.format;
        properties[name] = prop;
        if (f.required) required.push(name);
      }
      if (Object.keys(properties).length === 0) {
        this.schemaForm.schemaJson = '';
        return;
      }
      const obj = { type: 'object', properties };
      if (required.length) obj.required = required;
      this.schemaForm.schemaJson = JSON.stringify(obj, null, 2);
    },

    applySchemaPreset(preset) {
      const presets = {
        pageviews: {
          name: 'pageviews',
          description: 'Lưu lượt xem trang từ website public',
          enforce_validation: false,
          schema: { type: 'object', properties: { path: { type: 'string' }, title: { type: 'string' }, referrer: { type: 'string' } }, required: ['path'] },
        },
        contacts: {
          name: 'contacts',
          description: 'Thu thập form liên hệ khách hàng (kiểm tra email chặt)',
          enforce_validation: true,
          schema: { type: 'object', properties: { full_name: { type: 'string' }, email: { type: 'string', format: 'email' }, message: { type: 'string' } }, required: ['full_name', 'email'] },
        },
        products: {
          name: 'products',
          description: 'Danh mục sản phẩm Headless CMS',
          enforce_validation: true,
          schema: { type: 'object', properties: { sku: { type: 'string' }, title: { type: 'string' }, price: { type: 'number' }, in_stock: { type: 'boolean' } }, required: ['title', 'price'] },
        },
      };
      const p = presets[preset];
      if (!p) return;
      if (!this.editingSchemaName) this.schemaForm.name = p.name;
      this.schemaForm.description = p.description;
      this.schemaForm.enforce_validation = p.enforce_validation;
      this.schemaForm.schemaJson = JSON.stringify(p.schema, null, 2);
      this.parseSchemaToFields(p.schema);
    },

    async saveSchema() {
      if (this.schemaEditorTab === 'visual') {
        this.syncFieldsToJson();
      }
      this.loading = true;
      this.schemaError = '';
      let parsedSchema = null;
      if (this.schemaForm.schemaJson.trim() !== '') {
        try {
          parsedSchema = JSON.parse(this.schemaForm.schemaJson);
        } catch {
          this.schemaError = 'JSON Schema không đúng cú pháp.';
          this.loading = false;
          return;
        }
      }
      try {
        const payload = {
          description: this.schemaForm.description,
          schema: parsedSchema,
          enforce_validation: this.schemaForm.enforce_validation,
          ttl_days: Number(this.schemaForm.ttl_days || 0),
          form_enabled: !!this.schemaForm.form_enabled,
          form_slug: this.schemaForm.form_slug || undefined,
          form_title: this.schemaForm.form_title || undefined,
          form_description: this.schemaForm.form_description || undefined,
          form_success_message: this.schemaForm.form_success_message || undefined,
        };
        if (this.editingSchemaName) {
          await this.api('/schemas/' + encodeURIComponent(this.editingSchemaName), {
            method: 'PUT',
            body: JSON.stringify(payload),
          });
          this.toast('Đã cập nhật schema');
        } else {
          await this.api('/schemas', {
            method: 'POST',
            body: JSON.stringify({ name: this.schemaForm.name, ...payload }),
          });
          this.toast('Đã tạo schema mới');
        }
        this.schemaModal = false;
        this.loadSchemas();
        this.loadSummary();
      } catch (e) {
        this.schemaError = e.message;
      } finally {
        this.loading = false;
      }
    },

    deleteSchema(name) {
      this.askConfirm('Xóa định nghĩa Schema?', `Xóa định nghĩa schema "${name}"? (Các documents hiện có vẫn được giữ nguyên).`, async () => {
        try {
          await this.api('/schemas/' + encodeURIComponent(name), { method: 'DELETE' });
          this.toast('Đã xóa schema');
          this.loadSchemas();
          this.loadSummary();
        } catch (e) {
          this.toast(e.message, 'error');
        }
      });
    },

    jumpToData(schemaName) {
      this.dataSchema = schemaName;
      this.dataSkip = 0;
      this.navigate('data');
    },

    // ---------- Data Explorer (Auto-Column Table + Bulk Delete + Bulk Import) ----------
    async loadDataSchemas() {
      try {
        const res = await this.api('/data-schemas');
        this.dataSchemas = res.data || [];
        if (this.dataSchemas.length > 0 && !this.dataRows.length) {
          const exists = this.dataSchemas.some((s) => s.name === this.dataSchema);
          if (!exists) this.dataSchema = this.dataSchemas[0].name;
        }
      } catch {}
    },

    async loadData(resetPage = false) {
      if (!this.dataSchema) return;
      if (resetPage) this.dataSkip = 0;
      this.selectedDocIds = [];
      this.dataLoading = true;
      try {
        const qs = new URLSearchParams({
          limit: String(this.dataLimit),
          skip: String(this.dataSkip),
          order: this.dataOrder,
        });
        if (this.dataFilter.trim()) {
          qs.set('filter', this.dataFilter.trim());
        }
        if (this.dataQuery.trim()) {
          qs.set('q', this.dataQuery.trim());
        }
        if (this.dataFrom) {
          qs.set('from', this.dataFrom);
        }
        if (this.dataTo) {
          qs.set('to', this.dataTo);
        }
        if (this.dataFields.trim()) {
          qs.set('fields', this.dataFields.trim());
        }
        const res = await this.api('/data/' + encodeURIComponent(this.dataSchema) + '?' + qs.toString());
        this.dataRows = res.data || [];
        this.dataTotal = res.total ?? this.dataRows.length;
      } catch (e) {
        this.dataRows = [];
        this.dataTotal = 0;
        this.toast(e.message, 'error');
      } finally {
        this.dataLoading = false;
      }
    },

    toggleSelectAllDocs() {
      if (this.selectedDocIds.length === this.dataRows.length && this.dataRows.length > 0) {
        this.selectedDocIds = [];
      } else {
        this.selectedDocIds = this.dataRows.map((r) => r.id);
      }
    },

    toggleSelectDoc(id) {
      if (this.selectedDocIds.includes(id)) {
        this.selectedDocIds = this.selectedDocIds.filter((x) => x !== id);
      } else {
        this.selectedDocIds.push(id);
      }
    },

    bulkDeleteSelected() {
      const count = this.selectedDocIds.length;
      if (!count) return;
      this.askConfirm(
        `Xóa ${count} bản ghi đã chọn?`,
        `Hành động này sẽ xóa vĩnh viễn ${count} documents khỏi schema "${this.dataSchema}".`,
        async () => {
          try {
            const res = await this.api('/data/' + encodeURIComponent(this.dataSchema) + '/bulk-delete', {
              method: 'POST',
              body: JSON.stringify({ ids: this.selectedDocIds }),
            });
            this.toast(`Đã xóa ${res.deleted} bản ghi`);
            this.selectedDocIds = [];
            this.loadData();
            this.loadDataSchemas();
            this.loadSummary();
          } catch (e) {
            this.toast(e.message, 'error');
          }
        }
      );
    },

    async submitBulkImport() {
      this.importError = '';
      let parsed;
      try {
        parsed = JSON.parse(this.importJsonText);
        if (!Array.isArray(parsed) || parsed.length === 0) {
          throw new Error('Cần một mảng JSON khác rỗng: [ {...}, {...} ]');
        }
      } catch (e) {
        this.importError = 'JSON không hợp lệ: ' + e.message;
        return;
      }
      this.loading = true;
      try {
        const res = await this.api('/data/' + encodeURIComponent(this.dataSchema) + '/bulk-import', {
          method: 'POST',
          body: JSON.stringify({ items: parsed }),
        });
        this.toast(`Đã import thành công ${res.inserted} bản ghi!`);
        this.importModal = false;
        this.loadData(true);
        this.loadDataSchemas();
        this.loadSummary();
        this.loadAnalytics();
      } catch (e) {
        this.importError = e.message;
      } finally {
        this.loading = false;
      }
    },

    formatCellValue(val) {
      if (val === undefined || val === null) return '—';
      if (typeof val === 'boolean') return val ? 'true' : 'false';
      if (typeof val === 'object') return JSON.stringify(val);
      const s = String(val);
      return s.length > 52 ? s.slice(0, 52) + '…' : s;
    },

    openDocModal(row = null) {
      this.docError = '';
      if (row) {
        this.editingDocId = row.id;
        this.docFormJson = JSON.stringify(row.data, null, 2);
      } else {
        this.editingDocId = null;
        this.docFormJson = '{\n  "title": "Bản ghi mới",\n  "status": "active"\n}';
      }
      this.docModal = true;
    },

    async saveDoc() {
      if (!this.dataSchema) {
        this.docError = 'Vui lòng nhập tên schema trước.';
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(this.docFormJson);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new Error('JSON phải là một object {...}');
        }
      } catch (e) {
        this.docError = 'JSON không hợp lệ: ' + e.message;
        return;
      }
      this.loading = true;
      this.docError = '';
      try {
        if (this.editingDocId) {
          await this.api('/data/' + encodeURIComponent(this.dataSchema) + '/' + this.editingDocId, {
            method: 'PUT',
            body: JSON.stringify(parsed),
          });
          this.toast('Đã cập nhật document');
        } else {
          await this.api('/data/' + encodeURIComponent(this.dataSchema), {
            method: 'POST',
            body: JSON.stringify(parsed),
          });
          this.toast('Đã tạo document mới');
        }
        this.docModal = false;
        this.loadData();
        this.loadDataSchemas();
        this.loadSummary();
        this.loadAnalytics();
      } catch (e) {
        this.docError = e.message;
      } finally {
        this.loading = false;
      }
    },

    deleteDoc(row) {
      this.askConfirm('Xóa Document?', `Xóa vĩnh viễn document ${row.id.slice(-8)} khỏi "${this.dataSchema}"?`, async () => {
        try {
          await this.api('/data/' + encodeURIComponent(this.dataSchema) + '/' + row.id, { method: 'DELETE' });
          this.toast('Đã xóa document');
          this.loadData();
          this.loadDataSchemas();
          this.loadSummary();
        } catch (e) {
          this.toast(e.message, 'error');
        }
      });
    },

    exportData(format) {
      if (!this.dataRows.length) {
        this.toast('Không có dữ liệu để xuất', 'warning');
        return;
      }
      let content = '';
      let mime = 'application/json';
      let ext = 'json';
      if (format === 'json') {
        content = JSON.stringify(this.dataRows, null, 2);
      } else {
        mime = 'text/csv;charset=utf-8';
        ext = 'csv';
        const headers = ['id', 'schema', 'source', 'created_at', 'data'];
        const esc = (v) => {
          let s = String(v ?? '');
          // Neutralize CSV Formula Injection (Excel / LibreOffice DDE)
          if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;
          return '"' + s.replace(/"/g, '""') + '"';
        };
        const lines = [headers.join(',')];
        for (const r of this.dataRows) {
          lines.push([r.id, r.schema, r.source, r.created_at, JSON.stringify(r.data)].map(esc).join(','));
        }
        content = '\uFEFF' + lines.join('\n');
      }
      const blob = new Blob([content], { type: mime });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `${this.dataSchema}_${new Date().toISOString().slice(0, 10)}.${ext}`;
      a.click();
      URL.revokeObjectURL(a.href);
      this.toast(`Đã tải xuống tệp .${ext}`);
    },

    // ---------- Webhooks & Multi-Provider Integrations ----------
    webhookProviders: [
      { id: 'telegram',    label: 'Telegram',      short: 'Telegram',    badge: 'bg-sky-100 text-sky-700 dark:bg-sky-950/70 dark:text-sky-300',             placeholder: '', hint: 'Nhận cảnh báo tức thì qua Telegram Bot API (HTML format).' },
      { id: 'slack',       label: 'Slack',         short: 'Slack',       badge: 'bg-fuchsia-100 text-fuchsia-700 dark:bg-fuchsia-950/70 dark:text-fuchsia-300', placeholder: 'https://hooks.slack.com/services/T00000000/B00000000/XXXXXXXX', hint: 'Slack App → Incoming Webhooks → Copy URL (tự động gửi Block Kit đẹp).' },
      { id: 'discord',     label: 'Discord',       short: 'Discord',     badge: 'bg-indigo-100 text-indigo-700 dark:bg-indigo-950/70 dark:text-indigo-300',  placeholder: 'https://discord.com/api/webhooks/123456789/xxxxxxxx', hint: 'Channel Settings → Integrations → Webhooks (tự động gửi Rich Embed).' },
      { id: 'teams',       label: 'MS Teams',      short: 'MS Teams',    badge: 'bg-violet-100 text-violet-700 dark:bg-violet-950/70 dark:text-violet-300',  placeholder: 'https://prod-xx.westus.logic.azure.com:443/workflows/...', hint: 'Hỗ trợ Microsoft Teams Workflows (Power Automate) với Adaptive Card 1.4.' },
      { id: 'lark',        label: 'Lark / Feishu', short: 'Lark',        badge: 'bg-teal-100 text-teal-700 dark:bg-teal-950/70 dark:text-teal-300',          placeholder: 'https://open.larksuite.com/open-apis/bot/v2/hook/xxxxxxxx', hint: 'Group Settings → Bots → Custom Bot (Interactive Card + tùy chọn chữ ký HMAC).' },
      { id: 'google_chat', label: 'Google Chat',   short: 'Google Chat', badge: 'bg-emerald-100 text-emerald-700 dark:bg-emerald-950/70 dark:text-emerald-300', placeholder: 'https://chat.googleapis.com/v1/spaces/XXXX/messages?key=...', hint: 'Google Chat Space → Apps & integrations → Webhooks.' },
      { id: 'http',        label: 'HTTP Custom',   short: 'HTTP',        badge: 'bg-amber-100 text-amber-800 dark:bg-amber-950/70 dark:text-amber-300',      placeholder: 'https://api.partner.com/v1/webhooks/ingest', hint: 'Đấu nối mọi bên thứ 3 (CRM, ERP, n8n, Zapier, Make, Zalo OA...) với Custom Headers & JSON Template.' },
    ],

    webhookProviderMeta(type) {
      return this.webhookProviders.find((p) => p.id === type) || this.webhookProviders[this.webhookProviders.length - 1];
    },

    webhookBadgeLabel(w) {
      if (w.type === 'http') {
        return 'HTTP ' + (w.http_method || 'POST');
      }
      return this.webhookProviderMeta(w.type).label;
    },

    async loadWebhooks() {
      try {
        const res = await this.api('/webhooks');
        this.webhooks = res.data || [];
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    async loadWebhookDeliveries() {
      try {
        const res = await this.api('/webhooks/deliveries?limit=30');
        this.webhookDeliveries = res.data || [];
      } catch {}
    },

    openWebhookModal(existing = null) {
      this.webhookError = '';
      this.createdWebhookSecret = '';
      if (existing) {
        this.editingWebhookId = existing.id;
        this.webhookForm = {
          name: existing.name,
          type: existing.type || 'http',
          url: existing.url || '',
          http_method: existing.http_method || 'POST',
          custom_headers: Array.isArray(existing.custom_headers)
            ? existing.custom_headers.map((h) => ({ key: h.key || '', value: h.value || '', sensitive: !!h.sensitive }))
            : [],
          payload_template: existing.payload_template || '',
          lark_secret: '',
          telegram_bot_token: '',
          telegram_chat_id: existing.telegram_chat_id || '',
          events: Array.isArray(existing.events) && existing.events.length ? [...existing.events] : ['document.created'],
          schemasText: Array.isArray(existing.schemas) ? existing.schemas.join(', ') : '',
        };
      } else {
        this.editingWebhookId = null;
        this.webhookForm = {
          name: '',
          type: 'slack',
          url: '',
          http_method: 'POST',
          custom_headers: [],
          payload_template: '',
          lark_secret: '',
          telegram_bot_token: '',
          telegram_chat_id: '',
          events: ['document.created'],
          schemasText: '',
        };
      }
      this.webhookModal = true;
    },

    toggleWebhookEvent(ev) {
      const idx = this.webhookForm.events.indexOf(ev);
      if (idx >= 0) {
        if (this.webhookForm.events.length > 1) {
          this.webhookForm.events.splice(idx, 1);
        }
      } else {
        this.webhookForm.events.push(ev);
      }
    },

    addWebhookHeader(key = '', value = '') {
      if (this.webhookForm.custom_headers.length >= 10) {
        this.toast('Tối đa 10 Custom Headers', 'warning');
        return;
      }
      this.webhookForm.custom_headers.push({ key, value, sensitive: false });
    },

    removeWebhookHeader(idx) {
      this.webhookForm.custom_headers.splice(idx, 1);
    },

    insertWebhookTemplateSample(kind = 'crm') {
      if (kind === 'crm') {
        this.webhookForm.payload_template = JSON.stringify({
          event: '{{event}}',
          collection: '{{schema}}',
          record_id: '{{document_id}}',
          summary: '{{summary}}',
          payload: '{{data_raw}}',
          sent_at: '{{timestamp}}',
        }, null, 2);
      } else if (kind === 'chat') {
        this.webhookForm.payload_template = JSON.stringify({
          text: '[{{event}}] {{schema}} (#{{document_id}}): {{data_json}}',
        }, null, 2);
      } else {
        this.webhookForm.payload_template = '';
      }
    },

    appendTemplateToken(token) {
      this.copyText(token, `Đã chép biến ${token}`);
    },

    async saveWebhook() {
      this.loading = true;
      this.webhookError = '';
      const schemas = this.webhookForm.schemasText.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
      const body = {
        name: this.webhookForm.name,
        type: this.webhookForm.type,
        events: this.webhookForm.events.length ? this.webhookForm.events : ['document.created'],
        schemas: schemas.length ? schemas : null,
      };
      if (this.webhookForm.type === 'telegram') {
        if (this.webhookForm.telegram_bot_token.trim()) body.telegram_bot_token = this.webhookForm.telegram_bot_token.trim();
        body.telegram_chat_id = this.webhookForm.telegram_chat_id.trim();
      } else {
        body.url = this.webhookForm.url.trim();
        if (this.webhookForm.type === 'http') {
          body.http_method = this.webhookForm.http_method || 'POST';
          body.custom_headers = (this.webhookForm.custom_headers || [])
            .filter((h) => h.key && h.key.trim())
            .map((h) => ({ key: h.key.trim(), value: (h.value || '').trim() }));
          body.payload_template = (this.webhookForm.payload_template || '').trim();
        } else if (this.webhookForm.type === 'lark' && this.webhookForm.lark_secret.trim()) {
          body.lark_secret = this.webhookForm.lark_secret.trim();
        }
      }

      try {
        if (this.editingWebhookId) {
          await this.api('/webhooks/' + this.editingWebhookId, { method: 'PATCH', body: JSON.stringify(body) });
          this.toast('Đã cập nhật Webhook');
          this.webhookModal = false;
        } else {
          const res = await this.api('/webhooks', { method: 'POST', body: JSON.stringify(body) });
          if (res.data?.type === 'http' && res.data?.secret) {
            this.createdWebhookSecret = res.data.secret;
          } else {
            this.webhookModal = false;
          }
          this.toast('Đã tạo kênh tích hợp mới!');
        }
        this.loadWebhooks();
        this.loadSummary();
      } catch (e) {
        this.webhookError = e.message;
      } finally {
        this.loading = false;
      }
    },

    async toggleWebhookEnabled(w) {
      try {
        await this.api('/webhooks/' + w.id, { method: 'PATCH', body: JSON.stringify({ enabled: !w.enabled }) });
        w.enabled = !w.enabled;
        this.toast(w.enabled ? 'Đã bật Webhook' : 'Đã tạm tắt Webhook');
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    async testWebhook(w) {
      this.testingWebhookId = w.id;
      try {
        const res = await this.api('/webhooks/' + w.id + '/test', { method: 'POST' });
        this.toast(`Gửi thử thành công (${res.result?.duration_ms ?? 0}ms)`);
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.testingWebhookId = null;
        this.loadWebhooks();
        this.loadWebhookDeliveries();
      }
    },

    deleteWebhook(w) {
      this.askConfirm('Xóa Webhook?', `Xóa kênh thông báo "${w.name}"?`, async () => {
        try {
          await this.api('/webhooks/' + w.id, { method: 'DELETE' });
          this.toast('Đã xóa Webhook');
          this.loadWebhooks();
          this.loadSummary();
        } catch (e) {
          this.toast(e.message, 'error');
        }
      });
    },

    // ---------- Playground ----------
    async runPlayground() {
      this.pgLoading = true;
      this.pgResponse = '';
      this.pgStatus = '';
      const t0 = performance.now();
      try {
        const opts = { method: this.pgMethod, headers: { 'Content-Type': 'application/json' } };
        if (this.token) opts.headers['Authorization'] = 'Bearer ' + this.token;
        if (['POST', 'PUT', 'PATCH'].includes(this.pgMethod) && this.pgBody.trim()) {
          opts.body = this.pgBody;
        }
        const path = this.pgPath.startsWith('/') ? this.pgPath : '/' + this.pgPath;
        const res = await fetch(base + path, opts);
        this.pgTime = Math.round(performance.now() - t0) + ' ms';
        this.pgStatus = res.status + ' ' + res.statusText;
        const txt = await res.text();
        try {
          this.pgResponse = JSON.stringify(JSON.parse(txt), null, 2);
        } catch {
          this.pgResponse = txt;
        }
      } catch (e) {
        this.pgStatus = 'ERR';
        this.pgResponse = e.message;
      } finally {
        this.pgLoading = false;
      }
    },

    // ---------- Admin Users ----------
    async loadUsers() {
      this.usersLoading = true;
      try {
        const qs = this.userSearch.trim() ? '?q=' + encodeURIComponent(this.userSearch.trim()) : '';
        const res = await this.api('/admin/users' + qs);
        this.users = res.data || [];
        this.usersTotal = res.total ?? this.users.length;
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.usersLoading = false;
      }
    },

    async updateUserRole(id, role) {
      try {
        await this.api('/admin/users/' + id, { method: 'PATCH', body: JSON.stringify({ role }) });
        this.toast('Đã cập nhật quyền người dùng');
        this.loadUsers();
      } catch (e) {
        this.toast(e.message, 'error');
        this.loadUsers();
      }
    },

    async toggleUserStatus(u) {
      const status = u.status === 'active' ? 'disabled' : 'active';
      try {
        await this.api('/admin/users/' + u.id, { method: 'PATCH', body: JSON.stringify({ status }) });
        this.toast(status === 'active' ? 'Đã mở khóa tài khoản' : 'Đã vô hiệu hóa & thu hồi phiên tài khoản');
        this.loadUsers();
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    deleteUser(u) {
      this.askConfirm(
        'Xóa người dùng vĩnh viễn?',
        `Xóa "${u.username}" cùng toàn bộ API Keys, Schemas, Webhooks và Documents của tài khoản này?`,
        async () => {
          try {
            await this.api('/admin/users/' + u.id, { method: 'DELETE' });
            this.toast('Đã xóa người dùng');
            this.loadUsers();
            this.loadStats();
          } catch (e) {
            this.toast(e.message, 'error');
          }
        }
      );
    },

    // ---------- Admin Security Center ----------
    get secDemoTimelineMax() {
      const vals = (this.secDemo?.timeline || []).map((p) => p.events || 0);
      return Math.max(1, ...vals);
    },

    get secDemoMapMax() {
      const vals = (this.secDemo?.map_points || []).map((p) => p.events || 0);
      return Math.max(1, ...vals);
    },

    get filteredTopAttackIps() {
      const list = this.secDemo?.top_ips || [];
      if (!this.secCountryFilter) return list;
      return list.filter((row) => row.country_code === this.secCountryFilter);
    },

    async loadSecurity() {
      this.secLoading = true;
      try {
        const qs = this.secEventFilter ? '?event=' + encodeURIComponent(this.secEventFilter) : '';
        const [res] = await Promise.all([
          this.api('/admin/security' + qs),
          this.loadSecurityDemographics(),
        ]);
        this.security = res;
        if (res.settings) {
          this.secSettingsForm = { ...this.secSettingsForm, ...res.settings };
        }
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.secLoading = false;
      }
    },

    async loadSecurityDemographics(win = null) {
      if (win) {
        this.secDemoWindow = win;
      }
      this.secDemoLoading = true;
      try {
        const params = new URLSearchParams();
        params.set('window', this.secDemoWindow || '7d');
        if (this.secEventFilter) {
          params.set('event', this.secEventFilter);
        }
        const res = await this.api('/admin/security/demographics?' + params.toString());
        this.secDemo = res;
        if (this.secCountryFilter && !(res.countries || []).some((c) => c.country_code === this.secCountryFilter)) {
          this.secCountryFilter = '';
        }
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.secDemoLoading = false;
      }
    },

    toggleSecCountryFilter(code) {
      this.secCountryFilter = this.secCountryFilter === code ? '' : code;
    },

    countryFlag(code) {
      if (!code || code === 'XX') return '🌐';
      if (code === 'LOCAL') return '🏠';
      const upper = String(code).toUpperCase();
      if (!/^[A-Z]{2}$/.test(upper)) return '🌐';
      return String.fromCodePoint(
        0x1f1e6 + upper.charCodeAt(0) - 65,
        0x1f1e6 + upper.charCodeAt(1) - 65
      );
    },

    networkTypeLabel(type) {
      const map = {
        hosting: 'Datacenter / VPS',
        proxy: 'VPN / Proxy / Tor',
        residential: 'ISP Dân cư',
        mobile: 'Mạng Di động',
        local: 'Mạng nội bộ',
        unknown: 'Chưa xác định',
      };
      return map[type] || 'Chưa xác định';
    },

    networkTypeShort(type) {
      const map = {
        hosting: 'VPS/DC',
        proxy: 'VPN/Proxy',
        residential: 'ISP',
        mobile: 'Mobile',
        local: 'Local',
        unknown: 'N/A',
      };
      return map[type] || 'N/A';
    },

    networkTypeBadgeClass(type) {
      const map = {
        proxy: 'bg-rose-100 text-rose-700 dark:bg-rose-950/70 dark:text-rose-300 border border-rose-200 dark:border-rose-800/70',
        hosting: 'bg-violet-100 text-violet-700 dark:bg-violet-950/70 dark:text-violet-300 border border-violet-200 dark:border-violet-800/70',
        residential: 'bg-sky-100 text-sky-700 dark:bg-sky-950/70 dark:text-sky-300 border border-sky-200 dark:border-sky-800/70',
        mobile: 'bg-teal-100 text-teal-700 dark:bg-teal-950/70 dark:text-teal-300 border border-teal-200 dark:border-teal-800/70',
        local: 'bg-slate-100 text-slate-600 dark:bg-slate-800 dark:text-slate-300 border border-slate-200 dark:border-slate-700',
        unknown: 'bg-slate-100 text-slate-500 dark:bg-slate-800 dark:text-slate-400',
      };
      return map[type] || map.unknown;
    },

    networkTypeBarClass(type) {
      const map = {
        proxy: 'bg-rose-500',
        hosting: 'bg-violet-500',
        residential: 'bg-sky-500',
        mobile: 'bg-teal-500',
        local: 'bg-slate-400',
        unknown: 'bg-slate-300 dark:bg-slate-700',
      };
      return map[type] || map.unknown;
    },

    deviceCategoryLabel(cat) {
      const map = {
        bot_script: 'Bot / Script tự động',
        desktop: 'Trình duyệt Desktop',
        mobile: 'Thiết bị Di động',
        other: 'Tác nhân khác',
      };
      return map[cat] || 'Khác';
    },

    deviceCategoryBarClass(cat) {
      const map = {
        bot_script: 'bg-amber-500',
        desktop: 'bg-brand-500',
        mobile: 'bg-emerald-500',
        other: 'bg-slate-400',
      };
      return map[cat] || 'bg-slate-400';
    },

    formatGeoLocation(geo) {
      if (!geo) return '—';
      const parts = [];
      if (geo.city) parts.push(geo.city);
      if (geo.region && geo.region !== geo.city) parts.push(geo.region);
      if (geo.country) parts.push(geo.country);
      return parts.length ? parts.join(', ') : (geo.country_code || '—');
    },

    mapProjectX(lon) {
      const n = Number(lon);
      if (Number.isNaN(n)) return 500;
      return Math.max(12, Math.min(988, ((n + 180) / 360) * 1000));
    },

    mapProjectY(lat) {
      const n = Number(lat);
      if (Number.isNaN(n)) return 250;
      return Math.max(12, Math.min(488, ((90 - n) / 180) * 500));
    },

    mapPointRadius(events) {
      const ratio = Math.min(1, (events || 1) / this.secDemoMapMax);
      return +(5 + ratio * 10).toFixed(1);
    },

    async saveSecuritySettings() {
      this.secLoading = true;
      try {
        const res = await this.api('/admin/security/settings', {
          method: 'PUT',
          body: JSON.stringify(this.secSettingsForm),
        });
        this.security.settings = res.settings;
        this.toast('Đã lưu cấu hình bảo mật!');
        this.loadStats();
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.secLoading = false;
      }
    },

    async banIpSubmit(customIp = null, customMinutes = null, customReason = null) {
      const ip = customIp || this.banForm.ip.trim();
      if (!ip) {
        this.toast('Vui lòng nhập địa chỉ IP hợp lệ', 'error');
        return;
      }
      const minutes = customMinutes !== null
        ? Number(customMinutes)
        : (customIp ? 60 : Number(this.banForm.minutes ?? 60));
      const reason = customReason || (customIp ? 'quick_ban_from_log' : (this.banForm.reason || 'manual_admin_ban'));
      try {
        await this.api('/admin/security/ban', {
          method: 'POST',
          body: JSON.stringify({
            ip,
            minutes,
            reason,
          }),
        });
        this.toast(`Đã chặn IP ${ip}` + (minutes === 0 ? ' (vĩnh viễn)' : ` (${minutes} phút)`));
        if (!customIp) this.banForm.ip = '';
        this.loadSecurity();
        this.loadStats();
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    async unbanIp(ip) {
      try {
        await this.api('/admin/security/ban?ip=' + encodeURIComponent(ip), { method: 'DELETE' });
        this.toast(`Đã gỡ chặn IP ${ip}`);
        this.loadSecurity();
        this.loadStats();
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    // ---------- Profile: Change Password ----------
    async changePassword() {
      if (this.pwForm.new_password !== this.pwForm.confirm_password) {
        this.toast('Mật khẩu xác nhận không khớp', 'error');
        return;
      }
      this.pwLoading = true;
      try {
        const res = await this.api('/me/password', {
          method: 'POST',
          body: JSON.stringify({
            current_password: this.pwForm.current_password,
            new_password: this.pwForm.new_password,
          }),
        });
        if (res.token) {
          this.token = res.token;
          localStorage.setItem('api_token', res.token);
        }
        this.pwForm = { current_password: '', new_password: '', confirm_password: '' };
        this.toast('Đổi mật khẩu thành công! Các phiên cũ đã bị đăng xuất.');
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.pwLoading = false;
      }
    },

    // ---------- Passkeys (WebAuthn / FIDO2) ----------
    async loadPasskeys() {
      try {
        const res = await this.api('/auth/passkeys');
        this.passkeys = res.data || [];
        this.passkeyRpId = res.rp_id || '';
      } catch {}
    },

    async registerPasskey() {
      if (!this.supportsPasskey) {
        this.toast('Trình duyệt của bạn không hỗ trợ Passkey (WebAuthn).', 'error');
        return;
      }
      this.passkeyLoading = true;
      try {
        const opts = await this.api('/auth/passkeys/register/options', { method: 'POST', body: '{}' });
        const pk = opts.publicKey;
        const cred = await navigator.credentials.create({
          publicKey: {
            rp: pk.rp,
            user: {
              id: this.b64urlToBytes(pk.user.id),
              name: pk.user.name,
              displayName: pk.user.displayName,
            },
            challenge: this.b64urlToBytes(pk.challenge),
            pubKeyCredParams: pk.pubKeyCredParams,
            timeout: pk.timeout || 60000,
            attestation: pk.attestation || 'none',
            excludeCredentials: (pk.excludeCredentials || []).map((c) => ({
              type: 'public-key',
              id: this.b64urlToBytes(c.id),
              transports: c.transports,
            })),
            authenticatorSelection: pk.authenticatorSelection,
          },
        });
        if (!cred) throw new Error('Đã hủy tạo Passkey.');

        const transports = typeof cred.response.getTransports === 'function' ? cred.response.getTransports() : [];
        await this.api('/auth/passkeys/register/verify', {
          method: 'POST',
          body: JSON.stringify({
            challenge_id: opts.challenge_id,
            name: (this.passkeyName || '').trim(),
            transports,
            response: {
              clientDataJSON: this.bytesToB64url(cred.response.clientDataJSON),
              attestationObject: this.bytesToB64url(cred.response.attestationObject),
            },
          }),
        });
        this.passkeyName = '';
        this.toast('Đã đăng ký Passkey mới thành công!');
        this.loadPasskeys();
      } catch (e) {
        const msg = e.name === 'InvalidStateError'
          ? 'Thiết bị này đã được đăng ký Passkey cho tài khoản rồi.'
          : (e.name === 'NotAllowedError' ? 'Đã hủy hoặc hết thời gian xác thực thiết bị.' : e.message);
        this.toast(msg, 'error');
      } finally {
        this.passkeyLoading = false;
      }
    },

    deletePasskey(pk) {
      this.askConfirm('Xóa Passkey?', `Gỡ Passkey "${pk.name}" khỏi tài khoản của bạn?`, async () => {
        try {
          await this.api('/auth/passkeys/' + pk.id, { method: 'DELETE' });
          this.toast('Đã xóa Passkey');
          this.loadPasskeys();
        } catch (e) {
          this.toast(e.message, 'error');
        }
      });
    },

    // ---------- OAuth 2.0 / OIDC SSO Apps & Consents ----------
    async loadOAuthClients() {
      this.oauthLoading = true;
      try {
        const res = await this.api('/oauth/clients');
        this.oauthClients = res.data || [];
        this.oauthEndpoints = res.endpoints || {};
      } catch (e) {
        this.toast(e.message, 'error');
      } finally {
        this.oauthLoading = false;
      }
    },

    openOAuthModal(existing = null) {
      this.oauthError = '';
      this.createdOAuthSecret = '';
      if (existing) {
        this.editingOAuthId = existing.id;
        this.oauthForm = {
          name: existing.name || '',
          description: existing.description || '',
          homepage_url: existing.homepage_url || '',
          logo_url: existing.logo_url || '',
          client_type: existing.client_type || 'confidential',
          redirectUrisText: Array.isArray(existing.redirect_uris) ? existing.redirect_uris.join('\n') : '',
          allowed_scopes: Array.isArray(existing.allowed_scopes) && existing.allowed_scopes.length
            ? [...existing.allowed_scopes]
            : ['openid', 'profile', 'email'],
          trusted: !!existing.trusted,
        };
      } else {
        this.editingOAuthId = null;
        this.oauthForm = {
          name: '',
          description: '',
          homepage_url: '',
          logo_url: '',
          client_type: 'confidential',
          redirectUrisText: '',
          allowed_scopes: ['openid', 'profile', 'email', 'plan', 'offline_access'],
          trusted: false,
        };
      }
      this.oauthModal = true;
    },

    toggleOAuthScope(sc) {
      const idx = this.oauthForm.allowed_scopes.indexOf(sc);
      if (idx >= 0) {
        if (this.oauthForm.allowed_scopes.length > 1) this.oauthForm.allowed_scopes.splice(idx, 1);
      } else {
        this.oauthForm.allowed_scopes.push(sc);
      }
    },

    async saveOAuthClient() {
      this.loading = true;
      this.oauthError = '';
      const redirectUris = this.oauthForm.redirectUrisText
        .split(/[\n,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      const body = {
        name: this.oauthForm.name.trim(),
        description: this.oauthForm.description.trim(),
        homepage_url: this.oauthForm.homepage_url.trim(),
        logo_url: this.oauthForm.logo_url.trim(),
        client_type: this.oauthForm.client_type,
        redirect_uris: redirectUris,
        allowed_scopes: this.oauthForm.allowed_scopes,
        trusted: this.user?.role === 'admin' ? !!this.oauthForm.trusted : false,
      };
      try {
        if (this.editingOAuthId) {
          await this.api('/oauth/clients/' + this.editingOAuthId, { method: 'PATCH', body: JSON.stringify(body) });
          this.toast('Đã cập nhật OAuth App!');
          this.oauthModal = false;
        } else {
          const res = await this.api('/oauth/clients', { method: 'POST', body: JSON.stringify(body) });
          if (res.data?.client_secret) {
            this.createdOAuthSecret = res.data.client_secret;
          } else {
            this.oauthModal = false;
          }
          this.toast('Đã tạo OAuth App mới!');
        }
        this.loadOAuthClients();
      } catch (e) {
        this.oauthError = e.message;
      } finally {
        this.loading = false;
      }
    },

    rotateOAuthSecret(c) {
      this.askConfirm('Xoay vòng Client Secret?', `Client Secret cũ của "${c.name}" sẽ ngừng hoạt động ngay lập tức.`, async () => {
        try {
          const res = await this.api('/oauth/clients/' + c.id + '/rotate', { method: 'POST' });
          this.editingOAuthId = c.id;
          this.createdOAuthSecret = res.data?.client_secret || '';
          this.oauthModal = true;
          this.toast('Đã tạo Client Secret mới!');
          this.loadOAuthClients();
        } catch (e) {
          this.toast(e.message, 'error');
        }
      });
    },

    async toggleOAuthEnabled(c) {
      try {
        await this.api('/oauth/clients/' + c.id, { method: 'PATCH', body: JSON.stringify({ enabled: !c.enabled }) });
        c.enabled = !c.enabled;
        this.toast(c.enabled ? 'Đã bật OAuth App' : 'Đã tạm tắt OAuth App');
      } catch (e) {
        this.toast(e.message, 'error');
      }
    },

    deleteOAuthClient(c) {
      this.askConfirm('Xóa OAuth App?', `Xóa "${c.name}" và thu hồi toàn bộ phiên SSO liên quan?`, async () => {
        try {
          await this.api('/oauth/clients/' + c.id, { method: 'DELETE' });
          this.toast('Đã xóa OAuth App');
          this.loadOAuthClients();
        } catch (e) {
          this.toast(e.message, 'error');
        }
      });
    },

    openOAuthGuide(c) {
      this.oauthGuideClient = c;
      this.oauthGuideTab = c.client_type === 'public' ? 'spa' : 'nextauth';
    },

    oauthSnippet(c, tab) {
      if (!c) return '';
      const iss = this.oauthEndpoints.issuer || this.originBase;
      const redirect = (c.redirect_uris && c.redirect_uris[0]) || 'https://yourapp.com/auth/callback';
      const scopes = (c.allowed_scopes || ['openid', 'profile', 'email']).join(' ');
      if (tab === 'nextauth') {
        return `// NextAuth.js / Auth.js (OIDC Provider)\n{\n  id: "dynamic-api-sso",\n  name: "Dynamic API",\n  type: "oidc",\n  issuer: "${iss}",\n  clientId: "${c.client_id}",\n  clientSecret: process.env.SSO_CLIENT_SECRET,\n  authorization: { params: { scope: "${scopes}" } }\n}`;
      }
      if (tab === 'spa') {
        return `// 1. Tạo PKCE verifier + S256 challenge trên trình duyệt\nconst verifier = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))\n  .replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');\nconst digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));\nconst challenge = btoa(String.fromCharCode(...new Uint8Array(digest)))\n  .replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');\nsessionStorage.setItem('pkce_verifier', verifier);\n\n// 2. Chuyển hướng người dùng sang màn hình SSO (hỗ trợ cả Passkey!)\nconst url = "${iss}/oauth/authorize?" + new URLSearchParams({\n  client_id: "${c.client_id}",\n  redirect_uri: "${redirect}",\n  response_type: "code",\n  scope: "${scopes}",\n  state: crypto.randomUUID(),\n  code_challenge: challenge,\n  code_challenge_method: "S256"\n});\nlocation.href = url;`;
      }
      return `# Bước 1: Chuyển hướng trình duyệt người dùng tới:\n${iss}/oauth/authorize?client_id=${c.client_id}&redirect_uri=${encodeURIComponent(redirect)}&response_type=code&scope=${encodeURIComponent(scopes)}&state=random123\n\n# Bước 2: Đổi authorization code lấy access_token + id_token:\ncurl -X POST "${iss}/oauth/token" \\\n  -H "Content-Type: application/x-www-form-urlencoded" \\\n  -d "grant_type=authorization_code" \\\n  -d "client_id=${c.client_id}" \\\n  -d "client_secret=YOUR_CLIENT_SECRET" \\\n  -d "redirect_uri=${redirect}" \\\n  -d "code=CODE_FROM_CALLBACK"\n\n# Bước 3: Lấy thông tin người dùng (UserInfo):\ncurl "${iss}/oauth/userinfo" \\\n  -H "Authorization: Bearer ACCESS_TOKEN"`;
    },

    async loadOAuthConsents() {
      try {
        const res = await this.api('/oauth/consents');
        this.oauthConsents = res.data || [];
      } catch {}
    },

    revokeOAuthConsent(c) {
      this.askConfirm('Thu hồi quyền SSO?', `Ngắt kết nối ứng dụng "${c.app_name}" khỏi tài khoản của bạn?`, async () => {
        try {
          await this.api('/oauth/consents/' + encodeURIComponent(c.client_id), { method: 'DELETE' });
          this.toast(`Đã thu hồi quyền của ${c.app_name}`);
          this.loadOAuthConsents();
        } catch (e) {
          this.toast(e.message, 'error');
        }
      });
    },

    // ---------- Formatters ----------
    formatDate(iso) {
      if (!iso) return '—';
      try {
        return new Date(iso).toLocaleString('vi-VN');
      } catch {
        return iso;
      }
    },

    eventBadgeClass(ev) {
      const map = {
        rate_limit: 'bg-amber-100 text-amber-800 dark:bg-amber-900/40 dark:text-amber-300',
        ip_banned: 'bg-rose-100 text-rose-800 dark:bg-rose-900/40 dark:text-rose-300',
        honeypot: 'bg-rose-100 text-rose-800 dark:bg-rose-900/40 dark:text-rose-300',
        spam_register: 'bg-orange-100 text-orange-800 dark:bg-orange-900/40 dark:text-orange-300',
        brute_force: 'bg-red-100 text-red-800 dark:bg-red-900/40 dark:text-red-300',
        invalid_key: 'bg-slate-200 text-slate-700 dark:bg-slate-800 dark:text-slate-300',
        settings_updated: 'bg-indigo-100 text-indigo-800 dark:bg-indigo-900/40 dark:text-indigo-300',
      };
      return map[ev] || 'bg-slate-100 text-slate-700 dark:bg-slate-800 dark:text-slate-300';
    },
  };
}
