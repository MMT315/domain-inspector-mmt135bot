/**
 * Domain Inspector | MMT135
 * Cloudflare Workers + Rubika Bot API v3 + Who.is API v1
 *
 * Required Worker bindings:
 *   KV namespace: SESSIONS
 *
 * Required Worker secrets:
 *   BOT_TOKEN
 *   WHOIS_API_KEY
 *   WEBHOOK_SECRET (32-128 URL-safe characters)
 *
 * No HTML parse mode is assumed for Rubika messages; all output is plain text.
 */

const CONFIG = Object.freeze({
  NAME: "Domain Inspector | MMT135",
  VERSION: "4.1.0",
  RUBIKA_BASE: "https://botapi.rubika.ir/v3",
  WHOIS_BASE: "https://api.who.is/v1",
  GOOGLE_DNS_BASE: "https://dns.google/resolve",
  REQUEST_TIMEOUT_MS: 12000,
  SECURITY_TIMEOUT_MS: 7000,
  CACHE_TTL_SECONDS: 300,
  MODE_TTL_SECONDS: 600,
  VERIFY_TTL_SECONDS: 3600,
  MAX_WEBHOOK_BYTES: 65536,
  MAX_RUBIKA_TEXT: 3900,
  WHOIS_SPACING_MS: 1250,
  MAX_RETRY_WAIT_MS: 5000,
  MAX_REPORT_LINES: 90
});

const BUTTON = Object.freeze({
  ALL: "🔎 بررسی کامل",
  DATES: "📅 تاریخ‌های دامنه",
  OWNER: "👤 اطلاعات ثبت‌کننده",
  DNS: "🌐 DNS و IP",
  SSL: "🔐 گواهی SSL",
  SECURITY: "🛡 امنیت سایت",
  HISTORY: "🕘 تاریخچه دامنه",
  VERIFY: "☑️ تأیید مالکیت DNS",
  HELP: "❔ راهنما",
  HOME: "🏠 منوی اصلی"
});

const MENU = Object.freeze({
  rows: [
    { buttons: [
      { button_text: BUTTON.ALL, id: "all", type: "Simple" },
      { button_text: BUTTON.DATES, id: "dates", type: "Simple" }
    ]},
    { buttons: [
      { button_text: BUTTON.OWNER, id: "owner", type: "Simple" },
      { button_text: BUTTON.DNS, id: "dns", type: "Simple" }
    ]},
    { buttons: [
      { button_text: BUTTON.SSL, id: "ssl", type: "Simple" },
      { button_text: BUTTON.SECURITY, id: "security", type: "Simple" }
    ]},
    { buttons: [
      { button_text: BUTTON.HISTORY, id: "history", type: "Simple" },
      { button_text: BUTTON.VERIFY, id: "verify", type: "Simple" }
    ]},
    { buttons: [
      { button_text: BUTTON.HELP, id: "help", type: "Simple" },
      { button_text: BUTTON.HOME, id: "home", type: "Simple" }
    ]}
  ],
  resize_keyboard: true,
  on_time_keyboard: false
});

const ACTIONS = new Map([
  [BUTTON.ALL, "all"],
  [BUTTON.DATES, "dates"],
  [BUTTON.OWNER, "owner"],
  [BUTTON.DNS, "dns"],
  [BUTTON.SSL, "ssl"],
  [BUTTON.SECURITY, "security"],
  [BUTTON.HISTORY, "history"],
  [BUTTON.VERIFY, "verify"],
  [BUTTON.HELP, "help"],
  [BUTTON.HOME, "home"]
]);

const VALID_MODES = new Set([
  "all", "dates", "owner", "dns", "ssl", "security", "history", "verify"
]);

const BUTTON_ID_TO_TEXT = new Map([
  ["all", BUTTON.ALL], ["dates", BUTTON.DATES], ["owner", BUTTON.OWNER],
  ["dns", BUTTON.DNS], ["ssl", BUTTON.SSL], ["security", BUTTON.SECURITY],
  ["history", BUTTON.HISTORY], ["verify", BUTTON.VERIFY],
  ["help", BUTTON.HELP], ["home", BUTTON.HOME]
]);

// Per-isolate queue reduces bursts against Who.is. It is intentionally not
// described as a global lock: separate Cloudflare isolates can run concurrently.
let whoisQueue = Promise.resolve();
let whoisLastRequestAt = 0;

class AppError extends Error {
  constructor(message, code = "APP_ERROR", status = 400) {
    super(message);
    this.name = "AppError";
    this.code = code;
    this.status = status;
  }
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
      "x-content-type-options": "nosniff"
    }
  });
}

function textSafe(value, max = 500) {
  return String(value ?? "")
    .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "")
    .trim()
    .slice(0, max);
}

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function normalizeDomain(input) {
  let value = textSafe(input, 300).toLowerCase();
  value = value.replace(/^https?:\/\//i, "");
  value = value.split(/[/?#]/, 1)[0].replace(/\.$/, "");

  if (!value || value.length > 253) {
    throw new AppError("نام دامنه خالی یا بیش از حد طولانی است.", "INVALID_DOMAIN");
  }

  if (/[\s@:#\\%]/.test(value)) {
    throw new AppError("فقط نام دامنه را بفرست؛ بدون پورت، مسیر یا اطلاعات ورود.", "INVALID_DOMAIN");
  }

  // URL.hostname converts internationalized domain names to ASCII/Punycode.
  try {
    value = new URL(`https://${value}`).hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    throw new AppError("ساختار دامنه معتبر نیست.", "INVALID_DOMAIN");
  }

  if (
    !value || value.length > 253 ||
    value === "localhost" || value.endsWith(".localhost") ||
    value.endsWith(".local") || value.endsWith(".internal") ||
    value.endsWith(".test") || value.endsWith(".invalid")
  ) {
    throw new AppError("این نام برای بررسی عمومی دامنه مناسب نیست.", "INVALID_DOMAIN");
  }

  if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) || value.includes(":")) {
    throw new AppError("لطفاً نام دامنه وارد کن، نه IP.", "INVALID_DOMAIN");
  }

  const labels = value.split(".");
  if (labels.length < 2) {
    throw new AppError("دامنه باید پسوند داشته باشد؛ نمونه: example.com", "INVALID_DOMAIN");
  }

  for (const label of labels) {
    if (
      label.length < 1 || label.length > 63 ||
      !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)
    ) {
      throw new AppError("فرمت نام دامنه صحیح نیست.", "INVALID_DOMAIN");
    }
  }

  const tld = labels[labels.length - 1];
  if (!/^(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$/.test(tld)) {
    throw new AppError("پسوند دامنه معتبر نیست.", "INVALID_DOMAIN");
  }

  return value;
}

function validateSecrets(env) {
  if (!env.BOT_TOKEN) {
    throw new AppError("Secret با نام BOT_TOKEN تنظیم نشده است.", "CONFIG_BOT_TOKEN", 500);
  }
  if (!env.WHOIS_API_KEY || !String(env.WHOIS_API_KEY).startsWith("wis_live_")) {
    throw new AppError("WHOIS_API_KEY تنظیم نشده یا قالب کلید Who.is صحیح نیست.", "CONFIG_WHOIS_KEY", 500);
  }
  if (!env.WEBHOOK_SECRET || !/^[A-Za-z0-9_-]{32,128}$/.test(env.WEBHOOK_SECRET)) {
    throw new AppError("WEBHOOK_SECRET باید ۳۲ تا ۱۲۸ کاراکتر URL-safe باشد.", "CONFIG_WEBHOOK_SECRET", 500);
  }
}

function validateWorkerConfig(env, requireKV = true) {
  validateSecrets(env);
  if (requireKV && !env.SESSIONS) {
    throw new AppError("KV با نام SESSIONS به Worker متصل نشده است.", "CONFIG_KV", 500);
  }
}

async function fetchWithTimeout(url, options = {}, timeoutMs = CONFIG.REQUEST_TIMEOUT_MS) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, {
      ...options,
      signal: controller.signal,
      redirect: "manual"
    });
  } catch (error) {
    if (error?.name === "AbortError") {
      throw new AppError("زمان پاسخ سرویس تمام شد؛ دوباره تلاش کن.", "TIMEOUT", 504);
    }
    throw new AppError("ارتباط شبکه با سرویس برقرار نشد.", "NETWORK_ERROR", 502);
  } finally {
    clearTimeout(timer);
  }
}

async function readJsonResponse(response) {
  const contentLength = Number(response.headers.get("content-length") || 0);
  if (contentLength > 1_500_000) {
    throw new AppError("پاسخ سرویس بیش از حد بزرگ است.", "RESPONSE_TOO_LARGE", 502);
  }

  const raw = await response.text();
  if (raw.length > 1_500_000) {
    throw new AppError("پاسخ سرویس بیش از حد بزرگ است.", "RESPONSE_TOO_LARGE", 502);
  }

  let data;
  try {
    data = raw ? JSON.parse(raw) : {};
  } catch {
    throw new AppError("سرویس پاسخ JSON معتبر برنگرداند.", "INVALID_UPSTREAM_JSON", 502);
  }

  return data;
}

function retryDelayMs(response, fallback = 1300) {
  const header = response.headers.get("retry-after");
  if (!header) return fallback;

  const seconds = Number(header);
  if (Number.isFinite(seconds)) {
    return Math.max(250, Math.min(CONFIG.MAX_RETRY_WAIT_MS, seconds * 1000));
  }

  const dateMs = Date.parse(header);
  if (Number.isFinite(dateMs)) {
    return Math.max(250, Math.min(CONFIG.MAX_RETRY_WAIT_MS, dateMs - Date.now()));
  }

  return fallback;
}

function apiErrorFrom(data, response) {
  const type = textSafe(data?.type || data?.code || "", 120).toLowerCase();
  const detail = textSafe(data?.detail || data?.message || data?.title || "", 220);

  if (response.status === 401) {
    return new AppError("کلید Who.is نامعتبر یا غیرفعال است.", "WHOIS_UNAUTHORIZED", 401);
  }
  if (response.status === 403 || type.includes("plan_required")) {
    return new AppError("این درخواست در پلن فعلی Who.is فعال نیست.", "WHOIS_PLAN_REQUIRED", 403);
  }
  if (response.status === 429) {
    if (type.includes("quota") || type.includes("credit")) {
      return new AppError("اعتبار ماهانه یا اعتبار خریداری‌شده Who.is کافی نیست.", "WHOIS_QUOTA", 429);
    }
    return new AppError("محدودیت سرعت Who.is فعال شده؛ کمی بعد دوباره امتحان کن.", "WHOIS_RATE_LIMIT", 429);
  }
  if (response.status === 404) {
    return new AppError("برای این دامنه در منبع Who.is اطلاعاتی پیدا نشد.", "WHOIS_NOT_FOUND", 404);
  }
  if (response.status >= 500) {
    return new AppError("سرویس Who.is موقتاً در دسترس نیست.", "WHOIS_UPSTREAM_ERROR", 502);
  }

  return new AppError(detail || `خطای Who.is با کد ${response.status}.`, "WHOIS_API_ERROR", response.status || 502);
}

async function whoisFetchUncached(env, path) {
  const task = async () => {
    const url = `${CONFIG.WHOIS_BASE}${path}`;
    const headers = {
      authorization: `Bearer ${env.WHOIS_API_KEY}`,
      accept: "application/json"
    };

    const wait = Math.max(0, CONFIG.WHOIS_SPACING_MS - (Date.now() - whoisLastRequestAt));
    if (wait) await sleep(wait);
    whoisLastRequestAt = Date.now();

    let response = await fetchWithTimeout(url, { method: "GET", headers });

    // Retry once for a per-second rate limit only; never retry quota exhaustion.
    if (response.status === 429) {
      const firstData = await readJsonResponse(response);
      const type = textSafe(firstData?.type || firstData?.code || "", 120).toLowerCase();
      if (type.includes("quota") || type.includes("credit")) {
        throw apiErrorFrom(firstData, response);
      }

      await sleep(retryDelayMs(response));
      whoisLastRequestAt = Date.now();
      response = await fetchWithTimeout(url, { method: "GET", headers });
    }

    const data = await readJsonResponse(response);
    if (!response.ok) throw apiErrorFrom(data, response);
    return data;
  };

  const scheduled = whoisQueue.then(task, task);
  whoisQueue = scheduled.then(() => undefined, () => undefined);
  return scheduled;
}

async function kvGetJson(env, key) {
  try {
    return await env.SESSIONS.get(key, "json");
  } catch {
    return null;
  }
}

async function kvPutJson(env, key, value, ttlSeconds = CONFIG.CACHE_TTL_SECONDS) {
  try {
    await env.SESSIONS.put(key, JSON.stringify(value), { expirationTtl: ttlSeconds });
  } catch {
    // KV cache failure must not make a lookup fail.
  }
}

async function cachedWhoisRequest(env, cacheKey, path) {
  const cacheKeyVersioned = `di41:${cacheKey}`;
  const cached = await kvGetJson(env, cacheKeyVersioned);
  if (cached !== null && cached !== undefined) return cached;

  const data = await whoisFetchUncached(env, path);
  await kvPutJson(env, cacheKeyVersioned, data);
  return data;
}

function encodedDomainPath(domain) {
  return encodeURIComponent(domain);
}

async function getWhois(env, domain) {
  const encoded = encodedDomainPath(domain);
  return cachedWhoisRequest(env, `whois:${domain}`, `/whois/${encoded}`);
}

async function getRdap(env, domain) {
  const encoded = encodedDomainPath(domain);
  return cachedWhoisRequest(env, `rdap:${domain}`, `/rdap/${encoded}`);
}

async function getDns(env, domain) {
  const encoded = encodedDomainPath(domain);
  return cachedWhoisRequest(env, `dns:${domain}`, `/dns/${encoded}`);
}

async function getCertificate(env, domain) {
  // Certificate observations are host-specific; do not strip www/subdomains.
  const encoded = encodedDomainPath(domain);
  return cachedWhoisRequest(env, `cert:${domain}`, `/certificates/${encoded}`);
}

async function getHistory(env, domain) {
  const encoded = encodedDomainPath(domain);
  return cachedWhoisRequest(
    env,
    `history:${domain}`,
    `/domains/${encoded}/history`
  );
}

async function rubikaCall(env, method, payload = {}) {
  const url = `${CONFIG.RUBIKA_BASE}/${encodeURIComponent(env.BOT_TOKEN)}/${method}`;
  const response = await fetchWithTimeout(url, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify(payload)
  });

  const data = await readJsonResponse(response);
  if (!response.ok) {
    const detail = textSafe(data?.status_det || data?.message || "", 180);
    throw new AppError(detail || `ارتباط با روبیکا خطا داد (${response.status}).`, "RUBIKA_HTTP_ERROR", response.status);
  }

  if (data?.status && data.status !== "OK") {
    const detail = textSafe(data.status_det || data.status, 180);
    throw new AppError(`خطای روبیکا: ${detail}`, "RUBIKA_API_ERROR", 502);
  }

  return data?.data ?? data;
}

async function sendMessage(env, chatId, text, withMenu = true) {
  if (!chatId) return null;
  const payload = {
    chat_id: String(chatId),
    text: String(text).slice(0, CONFIG.MAX_RUBIKA_TEXT)
  };
  if (withMenu) payload.chat_keypad = MENU;
  return rubikaCall(env, "sendMessage", payload);
}

function dateText(value) {
  if (!value) return "نامشخص";
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return textSafe(value, 80);

  const gregorian = date.toISOString().slice(0, 10);
  let persian = "";
  try {
    persian = new Intl.DateTimeFormat("fa-IR-u-ca-persian", {
      year: "numeric", month: "2-digit", day: "2-digit"
    }).format(date);
  } catch {
    persian = "تقویم شمسی در محیط اجرا در دسترس نیست";
  }
  return `${gregorian} | ${persian}`;
}

function line(label, value) {
  if (value === undefined || value === null || value === "") return null;
  let rendered;
  if (Array.isArray(value)) {
    rendered = value.map(item => {
      if (item && typeof item === "object") {
        return item.ldh_name || item.name || JSON.stringify(item);
      }
      return String(item);
    }).join("، ");
  } else if (typeof value === "object") {
    rendered = JSON.stringify(value);
  } else {
    rendered = String(value);
  }
  return `• ${label}: ${textSafe(rendered, 420)}`;
}

function section(title, rows) {
  const items = rows.filter(Boolean);
  return `${title}\n${items.length ? items.join("\n") : "• اطلاعاتی از منبع دریافت نشد."}`;
}

function getEventDate(events, candidates) {
  if (!Array.isArray(events)) return null;
  const found = events.find(event => {
    const action = String(event?.event_action || "").toLowerCase();
    return candidates.some(candidate => action.includes(candidate));
  });
  return found?.event_date || null;
}

function registrarEntity(rdap) {
  const roots = Array.isArray(rdap?.entities) ? rdap.entities : [];
  const queue = [...roots];
  while (queue.length) {
    const entity = queue.shift();
    if ((entity?.roles || []).includes("registrar")) return entity;
    if (Array.isArray(entity?.child_entities)) queue.push(...entity.child_entities);
  }
  return null;
}

function whoisDateRows(whois) {
  return [
    line("تاریخ ثبت", dateText(getEventDate(whois?.events, ["registration", "creation", "created"]))),
    line("آخرین به‌روزرسانی", dateText(getEventDate(whois?.events, ["last changed", "last update", "updated"]))),
    line("تاریخ انقضا", dateText(getEventDate(whois?.events, ["expiration", "expiry"]))),
    line("زمان Snapshot", dateText(whois?.snapshot_time))
  ];
}

function ownerRows(whois, rdap) {
  const registrant = whois?.contacts?.registrant || {};
  const registrar = registrarEntity(rdap);
  return [
    line("Registrar", whois?.registrar || registrar?.org || registrar?.fn),
    line("شناسه Registrar", registrar?.public_id),
    line("سازمان ثبت‌شده", registrant.organization),
    line("استان", registrant.state_province),
    line("کشور", registrant.country || registrar?.country_code),
    line("ایمیل عمومی", registrant.email),
    line("تلفن عمومی", registrant.phone)
  ];
}

function dnsRows(data) {
  const rows = [];
  const hosts = Array.isArray(data?.hostnames) ? data.hostnames : [];
  for (const host of hosts.slice(0, 12)) {
    if (host?.hostname) rows.push(line("Hostname", host.hostname));
    if (host?.hosting_class) rows.push(line("نوع میزبانی", host.hosting_class));
    if (host?.provider_name) rows.push(line("ارائه‌دهنده", host.provider_name));

    const records = host?.records && typeof host.records === "object" ? host.records : {};
    for (const type of ["A", "AAAA", "CNAME", "MX", "NS", "TXT"]) {
      const values = records[type];
      if (!Array.isArray(values)) continue;
      for (const value of values.slice(0, 6)) {
        rows.push(`• ${type}: ${textSafe(typeof value === "object" ? JSON.stringify(value) : value, 300)}`);
      }
    }
  }
  if (data?.snapshot_time) rows.push(line("زمان Snapshot", dateText(data.snapshot_time)));
  return rows;
}

function certificateRows(cert) {
  // Who.is current certificate response fields are at the top level.
  return [
    line("نام دامنه گواهی", cert?.subject_cn),
    line("صادرکننده", cert?.issuer_ca),
    line("نام گواهی صادرکننده", cert?.issuer_cn),
    line("شروع اعتبار", dateText(cert?.valid_from)),
    line("پایان اعتبار", dateText(cert?.valid_to)),
    line("وضعیت زنجیره", cert?.chain_status),
    line("گواهی Self-signed", cert?.self_signed === true ? "بله" : cert?.self_signed === false ? "خیر" : null),
    line("الگوریتم کلید", cert?.key_algo),
    line("طول کلید", cert?.key_bits),
    line("SAN", cert?.sans),
    line("Fingerprint SHA-256", cert?.fingerprint_sha256),
    line("زمان Snapshot", dateText(cert?.snapshot_time))
  ];
}

function historyRows(history) {
  return [
    line("تعداد Snapshotها", history?.snapshot_count),
    line("WHOIS Snapshotها", history?.whois_snapshot_count),
    line("RDAP Snapshotها", history?.rdap_snapshot_count),
    line("تعداد تغییرات", history?.change_count),
    line("تعداد Registrarها", history?.registrar_count),
    line("اولین مشاهده", dateText(history?.first_seen)),
    line("آخرین مشاهده", dateText(history?.last_seen)),
    line("آخرین به‌روزرسانی آرشیو", dateText(history?.updated_at))
  ];
}

async function securityRows(domain) {
  const url = `https://${domain}/`;
  try {
    const response = await fetchWithTimeout(
      url,
      { method: "HEAD", headers: { "user-agent": "DomainInspector-MMT135/4.1" } },
      CONFIG.SECURITY_TIMEOUT_MS
    );

    const headers = response.headers;
    const rows = [
      line("وضعیت HTTP", response.status),
      line("پاسخ", response.status >= 300 && response.status < 400 ? "Redirect (به مقصد هدایت‌شده مراجعه نشده)" : "پاسخ HTTPS دریافت شد")
    ];

    const checks = [
      ["HSTS", "strict-transport-security"],
      ["CSP", "content-security-policy"],
      ["X-Frame-Options", "x-frame-options"],
      ["X-Content-Type-Options", "x-content-type-options"],
      ["Referrer-Policy", "referrer-policy"],
      ["Permissions-Policy", "permissions-policy"]
    ];

    for (const [label, header] of checks) {
      rows.push(`• ${label}: ${headers.has(header) ? "وجود دارد" : "در این پاسخ یافت نشد"}`);
    }

    return rows;
  } catch (error) {
    return [
      `• دریافت HEAD از HTTPS موفق نبود (${error instanceof AppError ? error.code : "NETWORK_ERROR"}).`,
      "• ممکن است میزبان HEAD را نپذیرد، پاسخ ندهد یا اتصال محدود شده باشد."
    ];
  }
}

function friendlyWhoisError(error) {
  return error instanceof AppError ? error.message : "خطای پیش‌بینی‌نشده در دریافت اطلاعات.";
}

async function runWhoisTasks(tasks) {
  const output = [];
  for (const task of tasks) {
    try {
      output.push({ ok: true, data: await task.run() });
    } catch (error) {
      output.push({ ok: false, error });
    }
  }
  return output;
}

async function buildReport(env, domain, mode) {
  const tasks = [];
  const names = [];
  const add = (name, run) => { names.push(name); tasks.push({ run }); };

  if (["all", "dates", "owner"].includes(mode)) add("whois", () => getWhois(env, domain));
  if (mode === "owner") add("rdap", () => getRdap(env, domain));
  if (["all", "dns"].includes(mode)) add("dns", () => getDns(env, domain));
  if (["all", "ssl"].includes(mode)) add("ssl", () => getCertificate(env, domain));
  if (mode === "history") add("history", () => getHistory(env, domain));

  const results = await runWhoisTasks(tasks);
  const data = {};
  results.forEach((result, index) => {
    data[names[index]] = result.ok ? { value: result.data } : { error: result.error };
  });

  const report = [`🔎 گزارش دامنه: ${domain}`, "━━━━━━━━━━━━━━━━━━━━"];

  if (["all", "dates"].includes(mode)) {
    if (data.whois?.value) {
      report.push(section("📅 تاریخ‌های دامنه", whoisDateRows(data.whois.value)));
    } else {
      report.push(`📅 تاریخ‌ها\n⚠️ ${friendlyWhoisError(data.whois?.error)}`);
    }
  }

  if (["all", "owner"].includes(mode)) {
    if (mode === "all") {
      const whois = data.whois?.value;
      if (whois) {
        report.push(section("🏢 اطلاعات ثبت دامنه", [
          line("Registrar", whois.registrar),
          line("وضعیت‌ها", whois.statuses),
          line("WHOIS Server", whois.whois_server),
          line("Referral URL", whois.referral_url),
          line("Name Server", whois.nameservers)
        ]));
      }
    } else {
      const whois = data.whois?.value || {};
      const rdap = data.rdap?.value || {};
      if (data.whois?.value || data.rdap?.value) {
        report.push(section("👤 اطلاعات عمومی ثبت‌کننده", ownerRows(whois, rdap)));
        if (!whois?.contacts?.registrant) {
          report.push("اطلاعات شخصی ثبت‌کننده ممکن است توسط سرویس ثبت دامنه خصوصی یا مخفی شده باشد.");
        }
      } else {
        report.push("👤 اطلاعات ثبت‌کننده\nاطلاعاتی از سرویس دریافت نشد.");
        if (data.whois?.error) report.push(friendlyWhoisError(data.whois.error));
        if (data.rdap?.error) report.push(friendlyWhoisError(data.rdap.error));
      }
    }
  }

  if (["all", "dns"].includes(mode)) {
    if (data.dns?.value) {
      report.push(section("🌐 رکوردهای DNS", dnsRows(data.dns.value)));
    } else {
      report.push(`🌐 DNS\n⚠️ ${friendlyWhoisError(data.dns?.error)}`);
    }
  }

  if (["all", "ssl"].includes(mode)) {
    if (data.ssl?.value) {
      report.push(section("🔐 گواهی SSL/TLS", certificateRows(data.ssl.value)));
    } else {
      report.push(`🔐 SSL/TLS\n⚠️ ${friendlyWhoisError(data.ssl?.error)}`);
    }
  }

  if (["all", "security"].includes(mode)) {
    report.push(section("🛡 هدرهای امنیتی", await securityRows(domain)));
    report.push("این بخش فقط هدرهای پاسخ HTTPS را بررسی می‌کند؛ اسکن آسیب‌پذیری یا تست نفوذ انجام نمی‌دهد.");
  }

  if (mode === "history") {
    if (data.history?.value) {
      report.push(section("🕘 خلاصه تاریخچه دامنه", historyRows(data.history.value)));
      report.push("این خروجی خلاصه آرشیو است؛ دریافت Snapshotهای کامل endpoint جداگانه و پرهزینه دارد.");
    } else {
      report.push(`🕘 تاریخچه\n⚠️ ${friendlyWhoisError(data.history?.error)}`);
    }
  }

  report.push("━━━━━━━━━━━━━━━━━━━━");
  report.push(CONFIG.NAME);

  let finalText = report.filter(Boolean).join("\n\n");
  if (finalText.length > CONFIG.MAX_RUBIKA_TEXT) {
    finalText = finalText.slice(0, CONFIG.MAX_RUBIKA_TEXT - 35) + "\n\n… گزارش کوتاه شد.";
  }
  return finalText;
}

async function startVerification(env, chatId, domain) {
  const key = `verify:${chatId}:${domain}`;
  const token = `MMT135-${crypto.randomUUID().replace(/-/g, "").slice(0, 24)}`;
  await env.SESSIONS.put(key, token, { expirationTtl: CONFIG.VERIFY_TTL_SECONDS });

  const recordName = `_domain-inspector.${domain}`;
  return sendMessage(env, chatId, [
    "☑️ تأیید کنترل DNS",
    "",
    `دامنه: ${domain}`,
    "",
    "یک رکورد TXT در DNS دامنه ایجاد کن:",
    `نام/Host: ${recordName}`,
    `مقدار/Value: ${token}`,
    "",
    `بعد از انتشار رکورد، این دستور را بفرست: /check ${domain}`,
    "اعتبار کد: یک ساعت"
  ].join("\n"), true);
}

function decodeTxtAnswer(value) {
  // DNS-over-HTTPS JSON wraps TXT values in quotes; TXT character chunks
  // can be represented as adjacent quoted segments.
  return String(value ?? "")
    .replace(/"\s*"/g, "")
    .replace(/^"|"$/g, "")
    .replace(/\\(["\\])/g, "$1");
}

async function checkVerification(env, chatId, domain) {
  const key = `verify:${chatId}:${domain}`;
  const expected = await env.SESSIONS.get(key);
  if (!expected) {
    return sendMessage(env, chatId,
      "برای این دامنه درخواست فعالی پیدا نشد یا کد منقضی شده است. ابتدا /verify دامنه را بفرست.", true);
  }

  const recordName = `_domain-inspector.${domain}`;
  const dnsUrl = `${CONFIG.GOOGLE_DNS_BASE}?name=${encodeURIComponent(recordName)}&type=TXT`;
  const response = await fetchWithTimeout(dnsUrl, {
    headers: { accept: "application/dns-json" }
  }, CONFIG.REQUEST_TIMEOUT_MS);

  if (!response.ok) {
    throw new AppError("سرویس بررسی DNS پاسخ مناسبی نداد.", "DNS_VERIFY_UPSTREAM", 502);
  }

  const data = await readJsonResponse(response);
  const answers = Array.isArray(data?.Answer) ? data.Answer : [];
  const verified = answers.some(answer => decodeTxtAnswer(answer?.data) === expected);

  if (!verified) {
    return sendMessage(env, chatId,
      "⏳ رکورد TXT هنوز پیدا نشد یا مقدار آن دقیقاً مطابق کد نیست. پس از انتشار DNS دوباره امتحان کن.", true);
  }

  await env.SESSIONS.delete(key);
  return sendMessage(env, chatId,
    `✅ کنترل رکورد DNS تأیید شد.\nدامنه: ${domain}\n\n${CONFIG.NAME}`, true);
}

async function sendHelp(env, chatId) {
  return sendMessage(env, chatId, [
    "راهنمای Domain Inspector",
    "",
    "برای گزارش کامل، نام دامنه را به‌تنهایی ارسال کن.",
    "",
    "دستورها:",
    "/start - شروع ربات",
    "/help - راهنما",
    "/whois example.com - گزارش کامل",
    "/dates example.com - تاریخ‌ها",
    "/owner example.com - اطلاعات عمومی ثبت‌کننده",
    "/dns example.com - رکوردهای DNS",
    "/ssl example.com - گواهی SSL",
    "/security example.com - هدرهای امنیتی",
    "/history example.com - خلاصه تاریخچه",
    "/verify example.com - ساخت کد TXT",
    "/check example.com - بررسی کد TXT",
    "",
    "نمونه دامنه: example.com"
  ].join("\n"), true);
}

function userModeKey(chatId, senderId) {
  // Store selection per sender, not only per group chat, to avoid collisions.
  return `mode:${chatId}:${senderId || "unknown"}`;
}

async function handleText(env, chatId, senderId, rawText) {
  const text = textSafe(rawText, 500);
  if (!text) return;

  const lower = text.toLowerCase();
  const modeKey = userModeKey(chatId, senderId);

  if (/^\/(?:start|menu)(?:@\w+)?$/i.test(text) || text === BUTTON.HOME || lower === "شروع" || lower === "منو") {
    await env.SESSIONS.delete(modeKey);
    return sendMessage(env, chatId, [
      `سلام! به ${CONFIG.NAME} خوش آمدی.`,
      "",
      "برای دریافت گزارش کامل، نام دامنه را بفرست.",
      "یا یک بخش را از منوی پایین انتخاب کن."
    ].join("\n"), true);
  }

  if (/^\/help(?:@\w+)?$/i.test(text) || text === BUTTON.HELP) {
    return sendHelp(env, chatId);
  }

  const commandMatch = text.match(/^\/(whois|all|dates|owner|dns|ssl|security|history|verify|check)(?:@\w+)?\s+(.+)$/i);
  if (commandMatch) {
    const command = commandMatch[1].toLowerCase();
    const domain = normalizeDomain(commandMatch[2]);

    if (command === "verify") return startVerification(env, chatId, domain);
    if (command === "check") return checkVerification(env, chatId, domain);

    const modes = {
      whois: "all", all: "all", dates: "dates", owner: "owner",
      dns: "dns", ssl: "ssl", security: "security", history: "history"
    };
    return sendMessage(env, chatId, await buildReport(env, domain, modes[command]), true);
  }

  const selectedMode = ACTIONS.get(text);
  if (selectedMode === "home") {
    await env.SESSIONS.delete(modeKey);
    return sendMessage(env, chatId, "منوی اصلی:", true);
  }
  if (selectedMode === "help") return sendHelp(env, chatId);

  if (selectedMode) {
    await env.SESSIONS.put(modeKey, selectedMode, { expirationTtl: CONFIG.MODE_TTL_SECONDS });
    return sendMessage(env, chatId, "حالا نام دامنه را بفرست؛ نمونه: example.com", true);
  }

  const domain = normalizeDomain(text);
  const savedMode = await env.SESSIONS.get(modeKey);
  if (savedMode) await env.SESSIONS.delete(modeKey);

  if (savedMode === "verify") return startVerification(env, chatId, domain);
  const mode = VALID_MODES.has(savedMode) ? savedMode : "all";
  return sendMessage(env, chatId, await buildReport(env, domain, mode), true);
}

async function processRubikaUpdate(env, body) {
  // Rubika webhook examples commonly wrap the update as { update: {...} }.
  // Accept the direct Update object as well for compatibility with gateways.
  const update = body?.update && typeof body.update === "object" ? body.update : body;
  if (!update || update.type !== "NewMessage") return;

  const message = update.new_message;
  const chatId = update.chat_id || message?.chat_id;
  const senderId = message?.sender_id || chatId;
  const buttonId = message?.aux_data?.button_id;
  const buttonText = BUTTON_ID_TO_TEXT.get(String(buttonId || ""));
  const text = (typeof message?.text === "string" && message.text.trim())
    ? message.text
    : buttonText;

  if (!chatId || typeof text !== "string" || !text.trim()) return;

  // Best-effort duplicate suppression for webhook redelivery.
  const messageId = message?.message_id;
  if (messageId !== undefined && messageId !== null) {
    const seenKey = `seen:${String(chatId)}:${String(messageId)}`;
    try {
      if (await env.SESSIONS.get(seenKey)) return;
      await env.SESSIONS.put(seenKey, "1", { expirationTtl: 86400 });
    } catch {
      // Continue if the best-effort de-duplication write fails.
    }
  }

  try {
    await handleText(env, String(chatId), String(senderId), text);
  } catch (error) {
    const userMessage = error instanceof AppError
      ? error.message
      : "خطای داخلی رخ داد. کمی بعد دوباره تلاش کن.";
    try {
      await sendMessage(env, chatId,
        `⚠️ ${userMessage}\n\nبرای راهنما /help را بفرست.`, true);
    } catch {
      // Do not leak credentials, request URLs, or stack traces to chat.
    }
  }
}

function timingSafeEqual(a, b) {
  const left = String(a);
  const right = String(b);
  if (left.length !== right.length) return false;
  let diff = 0;
  for (let i = 0; i < left.length; i++) diff |= left.charCodeAt(i) ^ right.charCodeAt(i);
  return diff === 0;
}

async function readRequestJsonLimited(request) {
  const headerLength = Number(request.headers.get("content-length") || 0);
  if (headerLength > CONFIG.MAX_WEBHOOK_BYTES) {
    throw new AppError("حجم بدنه درخواست بیش از حد مجاز است.", "PAYLOAD_TOO_LARGE", 413);
  }

  const raw = await request.text();
  if (raw.length > CONFIG.MAX_WEBHOOK_BYTES) {
    throw new AppError("حجم بدنه درخواست بیش از حد مجاز است.", "PAYLOAD_TOO_LARGE", 413);
  }

  try {
    return raw ? JSON.parse(raw) : {};
  } catch {
    throw new AppError("بدنه وب‌هوک JSON معتبر نیست.", "INVALID_JSON", 400);
  }
}

async function setupWebhook(request, env, url) {
  const supplied = request.headers.get("x-setup-key") || "";
  if (!timingSafeEqual(supplied, env.WEBHOOK_SECRET)) {
    return jsonResponse({ ok: false, error: "Unauthorized" }, 401);
  }

  const webhookUrl = `${url.origin}/webhook/${env.WEBHOOK_SECRET}`;
  await rubikaCall(env, "updateBotEndpoints", {
    url: webhookUrl,
    type: "ReceiveUpdate"
  });

  // Deliberately do not return the secret-bearing webhook URL.
  return jsonResponse({
    ok: true,
    message: "درخواست ثبت وب‌هوک به روبیکا ارسال شد.",
    endpointPath: "/webhook/[hidden]"
  });
}

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);

    if (request.method === "GET" && url.pathname === "/") {
      return new Response(`${CONFIG.NAME}\nVersion: ${CONFIG.VERSION}\nStatus: running`, {
        headers: {
          "content-type": "text/plain; charset=utf-8",
          "cache-control": "no-store",
          "x-content-type-options": "nosniff"
        }
      });
    }

    if (request.method === "GET" && url.pathname === "/health") {
      return jsonResponse({
        ok: true,
        service: CONFIG.NAME,
        version: CONFIG.VERSION,
        timestamp: new Date().toISOString(),
        kvConfigured: Boolean(env.SESSIONS),
        botConfigured: Boolean(env.BOT_TOKEN),
        whoisConfigured: Boolean(env.WHOIS_API_KEY),
        webhookConfigured: Boolean(env.WEBHOOK_SECRET)
      });
    }

    if (url.pathname === "/setup") {
      if (request.method !== "POST") {
        return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
      }
      try {
        validateSecrets(env);
        return await setupWebhook(request, env, url);
      } catch (error) {
        const status = error instanceof AppError ? error.status : 502;
        return jsonResponse({
          ok: false,
          error: textSafe(error.message || "Webhook setup failed", 240)
        }, status);
      }
    }

    let expectedWebhookPath = null;
    if (env.WEBHOOK_SECRET && /^[A-Za-z0-9_-]{32,128}$/.test(env.WEBHOOK_SECRET)) {
      expectedWebhookPath = `/webhook/${env.WEBHOOK_SECRET}`;
    }

    if (expectedWebhookPath && url.pathname === expectedWebhookPath) {
      if (request.method !== "POST") {
        return jsonResponse({ ok: false, error: "Method not allowed" }, 405);
      }

      try {
        validateWorkerConfig(env, true);
        const body = await readRequestJsonLimited(request);
        ctx.waitUntil(processRubikaUpdate(env, body).catch(() => undefined));
        return jsonResponse({ ok: true });
      } catch (error) {
        const status = error instanceof AppError ? error.status : 500;
        return jsonResponse({
          ok: false,
          error: textSafe(error.message || "Webhook processing error", 200)
        }, status);
      }
    }

    return jsonResponse({ ok: false, error: "Not found" }, 404);
  }
};
