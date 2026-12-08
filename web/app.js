"use strict";

const byId = (id) => document.getElementById(id);

const loginView = byId("login-view");
const mainNav = byId("main-nav");
const dialog = byId("editor");
const form = byId("server-form");
const tokenDialog = byId("token-dialog");
const secretDialog = byId("secret-dialog");
const tgRuleDialog = byId("tg-rule-dialog");
const adminUserDialog = byId("admin-user-dialog");
const schedDialog = byId("sched-dialog");

const TAB_TITLES = {
  servers: "Серверы TRASSIR VMS",
  tokens: "Токены доступа к MCP",
  scheduler: "Планировщик и снимки",
  telegram: "Уведомления в Telegram",
  admins: "Администраторы панели",
  audit: "Журнал аудита",
  backup: "Импорт и экспорт настроек",
  openapi: "Документация OpenAPI 3.1.0 (RU)",
};

const ROLE_LABELS = {
  superadmin: "Суперадмин",
  admin: "Администратор",
  viewer: "Наблюдатель",
};

const MATCH_KIND_LABELS = {
  all: "Все действия",
  writes: "Запись / изменения",
  reads: "Только чтение",
  denied: "Отказы доступа",
  error: "Ошибки",
  category: "Категории действий",
  operation: "Выбранные операции",
};

const requests = new Set();
const checks = new Set();

let token = "";
let session = 0;
let currentTab = "servers";
let currentPrincipal = null;
let allOperations = [];
let servers = [];
let mcpTokens = [];
let tgConfig = { settings: null, rules: [] };
let adminUsers = [];
let auditEvents = [];
let schedulerJobs = [];
let schedulerRuns = [];
let vmsSnapshots = [];
let registrySnapshots = [];
let openApiSpecs = { mcp: null, admin: null };
let openApiMode = "mcp";

let editingServer = null;
let editingToken = null;
let editingTgRule = null;
let editingAdminUser = null;
let editingSchedJob = null;
let savingServer = false;
const runningJobs = new Set();

let srvOpInputs = [];
let tokOpInputs = [];
let ruleOpInputs = [];
let ruleCatInputs = [];

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function node(tag, text = "", className = "") {
  const el = document.createElement(tag);
  if (text) el.textContent = text;
  if (className) el.className = className;
  return el;
}

function message(id, content = "", type = "") {
  const el = byId(id);
  if (!el) return;
  el.textContent = content;
  el.className = type ? "form-status " + type : "form-status";
}

function showBusy(button, busy, title) {
  button.disabled = busy;
  button.setAttribute("aria-busy", String(busy));
  button.textContent = title;
}

function actionBtn(text, label, handler) {
  const button = node("button", text, "small-button");
  button.type = "button";
  button.setAttribute("aria-label", label);
  button.addEventListener("click", handler);
  return button;
}

function canWrite() {
  return currentPrincipal && currentPrincipal.role !== "viewer";
}

function isSuperadmin() {
  return currentPrincipal && currentPrincipal.role === "superadmin";
}

async function api(path, method = "GET", body, skipAuthRedirect = false) {
  const controller = new AbortController();
  requests.add(controller);
  const requestSession = session;
  const timer = setTimeout(() => controller.abort(), 30000);
  try {
    const headers = { Accept: "application/json" };
    if (token) headers.Authorization = "Bearer " + token;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const response = await fetch(path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      mode: "same-origin",
      redirect: "error",
      cache: "no-store",
      credentials: "omit",
      signal: controller.signal,
    });
    if (requestSession !== session && !skipAuthRedirect) throw new ApiError(0, "");
    if (response.status === 401 && !skipAuthRedirect) {
      signOut("Сессия завершена или токен недействителен. Войдите снова.");
      throw new ApiError(401, "");
    }
    if (!response.ok) {
      const detail = response.headers
        .get("content-type")
        ?.startsWith("application/json")
        ? await response.json().catch(() => null)
        : null;
      if (typeof detail?.error === "string" && detail.error.length > 0 && detail.error.length <= 300) {
        throw new ApiError(response.status, detail.error);
      }
      const descriptions = {
        400: "Проверьте введённые параметры.",
        401: "Неверный логин, пароль или токен.",
        403: "Недостаточно прав для этой операции.",
        404: "Запись не найдена.",
        409: "Запись с таким идентификатором или именем уже существует.",
        413: "Превышен допустимый размер запроса.",
        429: "Слишком много запросов. Подождите немного.",
        502: "Удалённый сервис (VMS или Telegram) вернул ошибку.",
        503: "База данных PostgreSQL недоступна.",
        504: "Истекло время ожидания ответа.",
      };
      throw new ApiError(response.status, descriptions[response.status] || "Ошибка HTTP " + response.status);
    }
    const result = response.status === 204 ? {} : await response.json();
    if (requestSession !== session && !skipAuthRedirect) throw new ApiError(0, "");
    return result;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error.name === "AbortError") throw new ApiError(0, "Время ожидания истекло.");
    if (error instanceof SyntaxError) throw new ApiError(0, "Некорректный формат ответа сервера.");
    throw new ApiError(0, "Нет связи с панелью управления.");
  } finally {
    clearTimeout(timer);
    requests.delete(controller);
  }
}

// --- Auth & Navigation -----------------------------------------------------------------

function setAuthMode(mode) {
  const isUser = mode === "user";
  byId("auth-mode-user").classList.toggle("active", isUser);
  byId("auth-mode-user").setAttribute("aria-selected", String(isUser));
  byId("auth-mode-cli").classList.toggle("active", !isUser);
  byId("auth-mode-cli").setAttribute("aria-selected", String(!isUser));
  byId("login-password-form").hidden = !isUser;
  byId("login-form").hidden = isUser;
  message("login-user-message");
  message("login-message");
  (isUser ? byId("login-username") : byId("token")).focus();
}

byId("auth-mode-user").addEventListener("click", () => setAuthMode("user"));
byId("auth-mode-cli").addEventListener("click", () => setAuthMode("cli"));

function signOut(reason = "") {
  const hadSessionToken = token && token.startsWith("adm_");
  const authSnapshot = token;
  session++;
  token = "";
  currentPrincipal = null;
  for (const c of requests) c.abort();
  checks.clear();
  servers = [];
  mcpTokens = [];
  adminUsers = [];
  auditEvents = [];
  schedulerJobs = [];
  schedulerRuns = [];
  vmsSnapshots = [];
  registrySnapshots = [];
  for (const d of [dialog, tokenDialog, secretDialog, tgRuleDialog, adminUserDialog, schedDialog]) {
    if (d && d.open) d.close();
  }
  mainNav.hidden = true;
  byId("whoami").hidden = true;
  byId("logout").hidden = true;
  for (const view of document.querySelectorAll(".tab-view")) view.hidden = true;
  loginView.hidden = false;
  byId("topline-title").textContent = "Вход в реестр";
  showBusy(byId("login-submit"), false, "Войти по токену");
  showBusy(byId("login-user-submit"), false, "Войти");
  message("login-message", reason, reason ? "error" : "");
  message("login-user-message", reason, reason ? "error" : "");
  if (hadSessionToken) {
    fetch("/api/auth/logout", {
      method: "POST",
      headers: { Authorization: "Bearer " + authSnapshot },
      mode: "same-origin",
      credentials: "omit",
      keepalive: true,
    }).catch(() => {});
  }
}

async function enterDashboard(principal) {
  currentPrincipal = principal;
  loginView.hidden = true;
  mainNav.hidden = false;
  byId("logout").hidden = false;
  byId("whoami").hidden = false;
  byId("whoami-name").textContent = principal.display_name || principal.username;
  byId("whoami-role").textContent = ROLE_LABELS[principal.role] || principal.role;
  byId("add").hidden = !canWrite();
  byId("add-token").hidden = !canWrite();
  byId("add-sched-job").hidden = !canWrite();
  byId("add-tg-rule").hidden = !canWrite();
  byId("tg-save-btn").hidden = !canWrite();
  byId("test-tg-btn").hidden = !canWrite();
  byId("add-admin-user").hidden = !isSuperadmin();
  byId("admin-users-panel").hidden = !isSuperadmin();
  byId("own-password-panel").hidden = principal.auth_type !== "session";
  byId("nav-admins").hidden = !isSuperadmin() && principal.auth_type !== "session";
  byId("nav-backup").hidden = !canWrite();
  const hostNow = window.location.hostname || "127.0.0.1";
  if (byId("tok-banner-http")) byId("tok-banner-http").textContent = "http://" + hostNow + ":8766/mcp";
  if (byId("tok-banner-oa")) byId("tok-banner-oa").textContent = "http://" + hostNow + ":8766/openapi.json";

  await loadOperationsCatalog();
  await switchTab("servers");
}

byId("login-password-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = byId("login-user-submit");
  if (btn.disabled) return;
  const username = byId("login-username").value.trim();
  const password = byId("login-password").value;
  if (!username || !password) {
    message("login-user-message", "Введите логин и пароль.", "error");
    return;
  }
  const started = ++session;
  showBusy(btn, true, "Вход…");
  message("login-user-message", "Проверка учётной записи…");
  try {
    const res = await api("/api/auth/login", "POST", { username, password }, true);
    if (session !== started) return;
    token = res.token;
    byId("login-password").value = "";
    await enterDashboard(res.user);
  } catch (err) {
    if (session === started) {
      token = "";
      message("login-user-message", err.message, "error");
    }
  } finally {
    if (session === started) showBusy(btn, false, "Войти");
  }
});

byId("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = byId("login-submit");
  if (btn.disabled) return;
  const field = byId("token");
  const candidate = field.value.trim();
  field.value = "";
  if (!candidate) {
    message("login-message", "Введите CLI-токен администратора.", "error");
    return;
  }
  token = candidate;
  const started = ++session;
  showBusy(btn, true, "Проверка…");
  message("login-message", "Загрузка панели…");
  try {
    const me = await api("/api/auth/me", "GET", undefined, true);
    if (session !== started) return;
    await enterDashboard(me.user);
  } catch (err) {
    if (session === started) {
      token = "";
      message("login-message", err.message, "error");
      field.focus();
    }
  } finally {
    if (session === started) showBusy(btn, false, "Войти по токену");
  }
});

async function switchTab(tab) {
  currentTab = tab;
  for (const btn of mainNav.querySelectorAll(".nav-item")) {
    const active = btn.dataset.tab === tab;
    btn.setAttribute("aria-current", active ? "page" : "false");
  }
  for (const view of document.querySelectorAll(".tab-view")) {
    view.hidden = view.id !== "tab-" + tab;
  }
  byId("topline-title").textContent = TAB_TITLES[tab] || tab;

  if (tab === "servers") await refreshServers();
  else if (tab === "tokens") await Promise.all([loadServersQuiet(), refreshTokens()]);
  else if (tab === "scheduler") await Promise.all([loadServersQuiet(), refreshScheduler()]);
  else if (tab === "telegram") await Promise.all([loadServersQuiet(), loadTokensQuiet(), loadTelegram()]);
  else if (tab === "admins") await refreshAdminUsers();
  else if (tab === "audit") await refreshAudit();
  else if (tab === "backup") message("backup-message", "");
  else if (tab === "openapi") await loadOpenApi();
}

for (const btn of mainNav.querySelectorAll(".nav-item")) {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
}

// --- Operations Catalog & Categorized Checkboxes ---------------------------------------

async function loadOperationsCatalog() {
  if (allOperations.length > 0) return;
  try {
    const res = await api("/api/operations");
    allOperations = Array.isArray(res?.operations) ? res.operations : [];
  } catch {
    allOperations = [];
  }
  srvOpInputs = buildCategorizedOps(byId("operations"), allOperations);
  tokOpInputs = buildCategorizedOps(byId("tok-operations"), allOperations);
  ruleOpInputs = buildCategorizedOps(byId("rule-operations"), allOperations);
  if (allOperations.length > 0) {
    if (byId("ops-count-label")) byId("ops-count-label").textContent = String(allOperations.length);
    if (byId("srv-ops-count")) byId("srv-ops-count").textContent = String(allOperations.length);
  }
  buildRuleCategories(byId("rule-categories"), allOperations);
}

function buildCategorizedOps(container, ops) {
  container.replaceChildren();
  const byCat = new Map();
  for (const op of ops) {
    const cat = op.category_ru || "Операции";
    if (!byCat.has(cat)) byCat.set(cat, []);
    byCat.get(cat).push(op);
  }
  const inputs = [];
  for (const [catName, list] of byCat) {
    const box = node("div", "", "op-category");
    box.append(node("div", catName, "op-category-title"));
    const grid = node("div", "", "grant-grid");
    for (const op of list) {
      const label = node("label", "", "check");
      label.title = op.operation + " — " + (op.description_ru || "");
      const input = node("input");
      input.type = "checkbox";
      input.value = op.operation;
      input.dataset.isWrite = String(Boolean(op.is_write));
      label.append(input, document.createTextNode(op.title_ru || op.operation));
      if (op.is_write) {
        label.append(node("span", "запись", "tag-write"));
      }
      grid.append(label);
      inputs.push(input);
    }
    box.append(grid);
    container.append(box);
  }
  return inputs;
}

function buildRuleCategories(container, ops) {
  container.replaceChildren();
  const seen = new Map();
  for (const op of ops) {
    if (!seen.has(op.category)) seen.set(op.category, op.category_ru);
  }
  ruleCatInputs = [];
  for (const [key, title] of seen) {
    const label = node("label", "", "check");
    const input = node("input");
    input.type = "checkbox";
    input.value = key;
    label.append(input, document.createTextNode(title));
    container.append(label);
    ruleCatInputs.push(input);
  }
}

function applyOpPreset(inputs, mode) {
  for (const input of inputs) {
    if (mode === "all") input.checked = true;
    else if (mode === "none") input.checked = false;
    else if (mode === "ro") input.checked = input.dataset.isWrite !== "true";
  }
}

byId("srv-ops-all").addEventListener("click", () => applyOpPreset(srvOpInputs, "all"));
byId("srv-ops-ro").addEventListener("click", () => applyOpPreset(srvOpInputs, "ro"));
byId("srv-ops-none").addEventListener("click", () => applyOpPreset(srvOpInputs, "none"));
byId("tok-ops-all").addEventListener("click", () => applyOpPreset(tokOpInputs, "all"));
byId("tok-ops-ro").addEventListener("click", () => applyOpPreset(tokOpInputs, "ro"));
byId("tok-ops-none").addEventListener("click", () => applyOpPreset(tokOpInputs, "none"));

// --- Servers Tab & Modal ---------------------------------------------------------------

async function loadServersQuiet() {
  const res = await api("/api/servers");
  servers = Array.isArray(res?.servers) ? res.servers : [];
}

async function refreshServers(savedMsg = "") {
  showBusy(byId("refresh"), true, "Обновление…");
  message("registry-message", savedMsg || "Загрузка серверов…");
  try {
    await loadServersQuiet();
    renderServers();
    message("registry-message", savedMsg || "Список серверов обновлён.", "success");
  } catch (err) {
    message("registry-message", err.message, "error");
  } finally {
    showBusy(byId("refresh"), false, "Обновить");
  }
}

function renderServers() {
  const tbody = byId("servers");
  tbody.replaceChildren();
  byId("count").textContent = String(servers.length);
  byId("empty").hidden = servers.length > 0;
  byId("table-wrap").hidden = servers.length === 0;
  for (const s of servers) {
    const row = node("tr");
    const ident = row.insertCell();
    ident.append(node("div", s.name, "server-name"), node("span", s.id, "server-id"));
    const urlEl = node("span", s.url, "url");
    urlEl.title = s.url;
    row.insertCell().append(urlEl);
    row.insertCell().textContent = s.read_only ? "Только чтение" : "Чтение и запись";
    row.insertCell().textContent = String((s.operations || []).length) + " из " + allOperations.length;
    const pollCell = row.insertCell();
    const ps = s.poll_status;
    if (!ps) {
      pollCell.append(node("span", s.enabled ? "Ожидает опроса" : "Не опрашивается", "meta-sub"));
    } else {
      let badgeCls = "state off";
      let badgeText = "Нет данных";
      if (ps.health_ok === true) {
        badgeCls = "state enabled";
        badgeText = "Онлайн";
      } else if (ps.health_ok === false) {
        badgeCls = "state error";
        badgeText = "Недоступен";
      }
      pollCell.append(node("span", badgeText, badgeCls));
      const metrics = [];
      const h = ps.health || {};
      if (h.channels_online !== undefined && h.channels_total !== undefined) {
        metrics.push(`кам. ${h.channels_online}/${h.channels_total}`);
      } else if (ps.channels_count !== null && ps.channels_count !== undefined) {
        metrics.push(`кам. ${ps.channels_count}`);
      }
      if (h.disks_stat_main_days !== undefined) {
        metrics.push(`архив ${h.disks_stat_main_days} дн.`);
      }
      if (ps.health_error) metrics.push(ps.health_error);
      if (metrics.length > 0) {
        pollCell.append(node("span", metrics.join(" · "), "meta-sub"));
      }
      if (ps.health_polled_at) {
        pollCell.append(node("span", "опрос: " + ps.health_polled_at, "meta-sub"));
      }
    }
    row.insertCell().append(
      node("span", s.enabled ? "Включён" : "Отключён", s.enabled ? "state enabled" : "state off")
    );
    const acts = node("div", "", "actions");
    if (canWrite()) {
      acts.append(
        actionBtn("Изменить", "Изменить " + s.name, () => openServerEditor(s)),
        actionBtn(checks.has(s.id) ? "Проверка…" : "Проверить", "Проверить " + s.name, (e) =>
          checkServer(s, e.currentTarget)
        )
      );
    } else {
      acts.append(node("span", "Только просмотр", "server-id"));
    }
    row.insertCell().append(acts);
    tbody.append(row);
  }
}

async function checkServer(server, button) {
  if (checks.has(server.id)) return;
  checks.add(server.id);
  showBusy(button, true, "Проверка…");
  message("registry-message", "Проверяется подключение к «" + server.name + "»…");
  try {
    const res = await api("/api/servers/" + encodeURIComponent(server.id) + "/check", "POST", {});
    const online = res?.health?.channels_online;
    const total = res?.health?.channels_total;
    const extra = online !== undefined ? ` (каналы: ${online}/${total ?? "?"})` : "";
    message("registry-message", "«" + server.name + "» — соединение подтверждено" + extra + ".", "success");
    await loadServersQuiet().then(renderServers).catch(() => {});
  } catch (err) {
    message("registry-message", "«" + server.name + "» — " + err.message, "error");
    await loadServersQuiet().then(renderServers).catch(() => {});
  } finally {
    checks.delete(server.id);
    if (button.isConnected) showBusy(button, false, "Проверить");
  }
}

function updateClear(fieldId, toggleId) {
  const field = byId(fieldId);
  field.disabled = byId(toggleId).checked;
  if (field.disabled) field.value = "";
}

function openServerEditor(server = null) {
  form.reset();
  editingServer = server;
  byId("editor-title").textContent = server ? "Изменить сервер" : "Добавить сервер";
  byId("server-id").value = server?.id || "";
  byId("server-id").readOnly = Boolean(server);
  byId("id-help").textContent = server
    ? "Идентификатор нельзя изменить."
    : "Латиница или цифры в начале, далее точка, дефис, подчёркивание.";
  byId("server-name").value = server?.name || "";
  byId("server-url").value = server?.url || "";
  byId("username").value = server?.username || "";
  byId("password").required = !server;
  byId("password-help").textContent = server?.has_password ? "Пароль задан. Оставьте пустым, чтобы не менять." : "";
  byId("vms-build").value = server?.vms_build || "";
  byId("vms-platform").value = server?.vms_platform || "";
  byId("enabled").checked = server?.enabled ?? true;
  byId("read-only").checked = server?.read_only ?? true;
  byId("screenshot-profile").value = server?.screenshot_profile || "dssl_query";
  byId("clear-sdk-label").hidden = !server?.has_sdk_password;
  byId("clear-ca-label").hidden = !server?.has_ca;
  updateClear("sdk-password", "clear-sdk");
  updateClear("ca-pem", "clear-ca");
  const curOps = server?.operations || [];
  for (const input of srvOpInputs) input.checked = curOps.includes(input.value);
  byId("delete-server-btn").hidden = !server;
  byId("access-details").open = true;
  byId("extra-details").open = false;
  message("editor-message");
  dialog.showModal();
  byId("server-name").focus();
}

function httpsOrigin(raw) {
  try {
    if (!/^https:\/\/[^\s/@?#\\]+\/?$/i.test(raw)) return null;
    const u = new URL(raw);
    return u.protocol === "https:" && u.hostname && u.port !== "0" && u.pathname === "/" ? u.origin : null;
  } catch {
    return null;
  }
}

form.addEventListener("submit", async (e) => {
  e.preventDefault();
  if (savingServer) return;
  const url = httpsOrigin(byId("server-url").value.trim());
  if (!url) {
    message("editor-message", "Укажите корректный HTTPS URL (без пути).", "error");
    return;
  }
  const data = {
    name: byId("server-name").value.trim(),
    url,
    username: byId("username").value.trim(),
    enabled: byId("enabled").checked,
    read_only: byId("read-only").checked,
    screenshot_profile: byId("screenshot-profile").value,
    vms_build: byId("vms-build").value.trim() || null,
    vms_platform: byId("vms-platform").value.trim() || null,
    operations: srvOpInputs.filter((i) => i.checked).map((i) => i.value),
  };
  if (!editingServer) data.id = byId("server-id").value.trim();
  const pw = byId("password").value;
  if (pw.trim()) data.password = pw;
  const sdk = byId("sdk-password").value;
  if (byId("clear-sdk").checked) data.sdk_password = "";
  else if (sdk.trim()) data.sdk_password = sdk;
  const ca = byId("ca-pem").value.trim();
  if (byId("clear-ca").checked) data.ca_pem = "";
  else if (ca) data.ca_pem = ca;

  savingServer = true;
  showBusy(byId("save"), true, "Сохранение…");
  message("editor-message", "Сохранение…");
  try {
    const path = editingServer ? "/api/servers/" + encodeURIComponent(editingServer.id) : "/api/servers";
    await api(path, editingServer ? "PATCH" : "POST", data);
    dialog.close();
    await refreshServers("Сервер сохранён.");
  } catch (err) {
    message("editor-message", err.message, "error");
  } finally {
    savingServer = false;
    showBusy(byId("save"), false, "Сохранить");
  }
});

byId("delete-server-btn").addEventListener("click", async () => {
  if (!editingServer) return;
  if (!confirm("Удалить сервер «" + editingServer.name + "» из реестра?")) return;
  try {
    await api("/api/servers/" + encodeURIComponent(editingServer.id), "DELETE");
    dialog.close();
    await refreshServers("Сервер удалён.");
  } catch (err) {
    message("editor-message", err.message, "error");
  }
});

// --- MCP Tokens Tab & Modals -----------------------------------------------------------

async function loadTokensQuiet() {
  const res = await api("/api/tokens");
  mcpTokens = Array.isArray(res?.tokens) ? res.tokens : [];
}

async function refreshTokens(savedMsg = "") {
  showBusy(byId("refresh-tokens"), true, "Обновление…");
  message("tokens-message", savedMsg || "Загрузка токенов MCP…");
  try {
    await loadTokensQuiet();
    renderTokens();
    message("tokens-message", savedMsg || "Список токенов обновлён.", "success");
  } catch (err) {
    message("tokens-message", err.message, "error");
  } finally {
    showBusy(byId("refresh-tokens"), false, "Обновить");
  }
}

function renderTokens() {
  const tbody = byId("tokens-tbody");
  tbody.replaceChildren();
  byId("tokens-count").textContent = String(mcpTokens.length);
  byId("tokens-empty").hidden = mcpTokens.length > 0;
  byId("tokens-table-wrap").hidden = mcpTokens.length === 0;
  for (const t of mcpTokens) {
    const row = node("tr");
    const ident = row.insertCell();
    ident.append(node("div", t.name, "server-name"), node("span", t.token_prefix + (t.description ? " · " + t.description : ""), "server-id"));
    row.insertCell().textContent = t.all_servers ? "Все серверы" : (t.allowed_servers || []).join(", ") || "Нет";
    row.insertCell().textContent = t.all_operations ? "Все действия" : String((t.allowed_operations || []).length) + " действий";
    row.insertCell().textContent = t.read_only ? "Только чтение" : "Полный по правам";
    const statusLabel = !t.enabled ? "Отключён" : t.expires_at ? "До " + t.expires_at.slice(0, 10) : "Активен";
    row.insertCell().append(node("span", statusLabel, t.enabled ? "state enabled" : "state off"));
    const acts = node("div", "", "actions");
    if (canWrite()) {
      acts.append(
        actionBtn("Изменить", "Изменить токен " + t.name, () => openTokenEditor(t)),
        actionBtn("Ротация", "Перевыпустить секрет " + t.name, () => rotateToken(t)),
        actionBtn("Удалить", "Удалить токен " + t.name, () => deleteToken(t))
      );
    }
    row.insertCell().append(acts);
    tbody.append(row);
  }
}

function syncTokenVisibility() {
  byId("tok-servers-list").hidden = byId("tok-all-servers").checked;
  byId("tok-ops-picker").hidden = byId("tok-all-ops").checked;
}

byId("tok-all-servers").addEventListener("change", syncTokenVisibility);
byId("tok-all-ops").addEventListener("change", syncTokenVisibility);

function openTokenEditor(tok = null) {
  editingToken = tok;
  byId("token-form").reset();
  byId("token-dialog-title").textContent = tok ? "Изменить токен MCP" : "Создать токен MCP";
  byId("tok-name").value = tok?.name || "";
  byId("tok-desc").value = tok?.description || "";
  byId("tok-expires").value = tok?.expires_at || "";
  byId("tok-enabled").checked = tok?.enabled ?? true;
  byId("tok-readonly").checked = tok?.read_only ?? false;
  byId("tok-all-servers").checked = tok?.all_servers ?? true;
  byId("tok-all-ops").checked = tok?.all_operations ?? false;

  const srvBox = byId("tok-servers-list");
  srvBox.replaceChildren();
  for (const s of servers) {
    const lbl = node("label", "", "check");
    const cb = node("input");
    cb.type = "checkbox";
    cb.value = s.id;
    cb.checked = tok?.allowed_servers?.includes(s.id) ?? false;
    lbl.append(cb, document.createTextNode(s.name + " (" + s.id + ")"));
    srvBox.append(lbl);
  }
  const allowedOps = tok?.allowed_operations || [];
  for (const input of tokOpInputs) input.checked = allowedOps.includes(input.value);
  syncTokenVisibility();
  message("tok-dialog-message");
  tokenDialog.showModal();
  byId("tok-name").focus();
}

function showRevealedSecret(title, rawToken) {
  byId("secret-dialog-title").textContent = title;
  byId("secret-raw-token").textContent = rawToken;
  const mcpHost = window.location.hostname || "127.0.0.1";
  byId("secret-http-snippet").textContent = JSON.stringify(
    {
      mcpServers: {
        trassir: {
          url: "http://" + mcpHost + ":8766/mcp",
          headers: { Authorization: "Bearer " + rawToken },
        },
      },
    },
    null,
    2
  );
  byId("secret-curl-snippet").textContent =
    `curl -s -X POST http://${mcpHost}:8766/tools/server_list \\\n  -H "Authorization: Bearer ${rawToken}" \\\n  -H "Content-Type: application/json" -d '{}'`;
  secretDialog.showModal();
}

byId("secret-copy-btn").addEventListener("click", async () => {
  const val = byId("secret-raw-token").textContent;
  await navigator.clipboard?.writeText(val).catch(() => {});
  byId("secret-copy-btn").textContent = "Скопировано!";
  setTimeout(() => { byId("secret-copy-btn").textContent = "Копировать токен"; }, 1800);
});

byId("token-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const allowedServers = [...byId("tok-servers-list").querySelectorAll("input:checked")].map((i) => i.value);
  const allowedOps = tokOpInputs.filter((i) => i.checked).map((i) => i.value);
  const payload = {
    name: byId("tok-name").value.trim(),
    description: byId("tok-desc").value.trim(),
    enabled: byId("tok-enabled").checked,
    read_only: byId("tok-readonly").checked,
    all_servers: byId("tok-all-servers").checked,
    allowed_servers: allowedServers,
    all_operations: byId("tok-all-ops").checked,
    allowed_operations: allowedOps,
    expires_at: byId("tok-expires").value.trim() || null,
  };
  try {
    if (editingToken) {
      await api("/api/tokens/" + encodeURIComponent(editingToken.id), "PATCH", payload);
      tokenDialog.close();
      await refreshTokens("Права токена обновлены.");
    } else {
      const created = await api("/api/tokens", "POST", payload);
      tokenDialog.close();
      await refreshTokens("Токен MCP выпущен.");
      showRevealedSecret("Новый токен MCP создан", created.token);
    }
  } catch (err) {
    message("tok-dialog-message", err.message, "error");
  }
});

async function rotateToken(tok) {
  if (!confirm("Перевыпустить секрет токена «" + tok.name + "»? Старый токен сразу перестанет работать.")) return;
  try {
    const res = await api("/api/tokens/" + encodeURIComponent(tok.id) + "/rotate", "POST", {});
    await refreshTokens("Секрет токена обновлён.");
    showRevealedSecret("Токен «" + tok.name + "» перевыпущен", res.token);
  } catch (err) {
    message("tokens-message", err.message, "error");
  }
}

async function deleteToken(tok) {
  if (!confirm("Отозвать и удалить токен «" + tok.name + "»?")) return;
  try {
    await api("/api/tokens/" + encodeURIComponent(tok.id), "DELETE");
    await refreshTokens("Токен удалён.");
  } catch (err) {
    message("tokens-message", err.message, "error");
  }
}

// --- Telegram Tab & Rules --------------------------------------------------------------

async function loadTelegram(savedMsg = "") {
  message("tg-message", savedMsg || "Загрузка настроек Telegram…");
  try {
    const res = await api("/api/telegram");
    tgConfig = res || { settings: null, rules: [] };
    renderTelegram();
    message("tg-message", savedMsg || "Настройки Telegram загружены.", "success");
  } catch (err) {
    message("tg-message", err.message, "error");
  }
}

function renderTelegram() {
  const s = tgConfig.settings || {};
  byId("tg-enabled").checked = Boolean(s.enabled);
  byId("tg-bot-token").value = "";
  byId("tg-token-hint").textContent = s.has_bot_token
    ? "Токен задан (" + (s.bot_token_hint || "скрыт") + "). Оставьте пустым, чтобы сохранить."
    : "Токен не задан.";
  byId("tg-clear-token-label").hidden = !s.has_bot_token;
  byId("tg-clear-token").checked = false;
  byId("tg-chat-id").value = s.default_chat_id || "";
  byId("tg-thread-id").value = s.default_thread_id || "";
  byId("tg-on-success").checked = s.notify_on_success ?? true;
  byId("tg-on-denied").checked = s.notify_on_denied ?? true;
  byId("tg-on-error").checked = s.notify_on_error ?? true;
  byId("tg-vms-enabled").checked = Boolean(s.notify_vms_events);
  byId("tg-vms-types").value = (s.vms_event_types || []).join(", ");
  byId("tg-vms-thread").value = s.vms_thread_id || "";
  byId("tg-vms-interval").value = s.vms_poll_interval_secs || 15;

  const rules = tgConfig.rules || [];
  byId("tg-rules-count").textContent = String(rules.length);
  byId("tg-rules-empty").hidden = rules.length > 0;
  byId("tg-rules-wrap").hidden = rules.length === 0;
  const tbody = byId("tg-rules-tbody");
  tbody.replaceChildren();
  for (const r of rules) {
    const row = node("tr");
    row.insertCell().textContent = String(r.priority);
    row.insertCell().append(node("div", r.name, "server-name"));
    let filterDesc = MATCH_KIND_LABELS[r.match_kind] || r.match_kind;
    if (r.match_kind === "category") filterDesc += ": " + (r.categories || []).join(", ");
    if (r.match_kind === "operation") filterDesc += ": " + (r.operations || []).join(", ");
    row.insertCell().textContent = filterDesc;
    const chatLabel = r.chat_id || "(чат по умолч.)";
    const threadLabel = r.thread_id === 0 ? "корень чата" : r.thread_id ? "топик #" + r.thread_id : "топик по умолч.";
    row.insertCell().textContent = chatLabel + " · " + threadLabel;
    row.insertCell().append(node("span", r.enabled ? "Активно" : "Выкл", r.enabled ? "state enabled" : "state off"));
    const acts = node("div", "", "actions");
    if (canWrite()) {
      acts.append(
        actionBtn("Изменить", "Изменить правило " + r.name, () => openTgRuleEditor(r)),
        actionBtn("Удалить", "Удалить правило " + r.name, () => deleteTgRule(r))
      );
    }
    row.insertCell().append(acts);
    tbody.append(row);
  }
}

byId("tg-settings-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const threadRaw = byId("tg-thread-id").value.trim();
  const vmsThreadRaw = byId("tg-vms-thread").value.trim();
  const payload = {
    enabled: byId("tg-enabled").checked,
    bot_token: byId("tg-bot-token").value.trim() || null,
    clear_bot_token: byId("tg-clear-token").checked,
    default_chat_id: byId("tg-chat-id").value.trim() || null,
    default_thread_id: threadRaw ? Number(threadRaw) : null,
    notify_on_success: byId("tg-on-success").checked,
    notify_on_denied: byId("tg-on-denied").checked,
    notify_on_error: byId("tg-on-error").checked,
    notify_vms_events: byId("tg-vms-enabled").checked,
    vms_event_types: byId("tg-vms-types").value.split(",").map((s) => s.trim()).filter(Boolean),
    vms_poll_interval_secs: Number(byId("tg-vms-interval").value) || 15,
    vms_thread_id: vmsThreadRaw ? Number(vmsThreadRaw) : null,
  };
  try {
    await api("/api/telegram", "PUT", payload);
    await loadTelegram("Настройки Telegram сохранены.");
  } catch (err) {
    message("tg-message", err.message, "error");
  }
});

byId("test-tg-btn").addEventListener("click", async () => {
  const threadRaw = byId("tg-thread-id").value.trim();
  const payload = {
    bot_token: byId("tg-bot-token").value.trim() || null,
    chat_id: byId("tg-chat-id").value.trim() || null,
    thread_id: threadRaw ? Number(threadRaw) : null,
  };
  message("tg-message", "Отправка тестового сообщения в Telegram…");
  try {
    await api("/api/telegram/test", "POST", payload);
    message("tg-message", "Тестовое уведомление успешно отправлено в Telegram!", "success");
  } catch (err) {
    message("tg-message", err.message, "error");
  }
});

function syncRuleKindBoxes() {
  const kind = byId("rule-kind").value;
  byId("rule-categories-box").hidden = kind !== "category";
  byId("rule-operations-box").hidden = kind !== "operation";
}
byId("rule-kind").addEventListener("change", syncRuleKindBoxes);

function openTgRuleEditor(rule = null) {
  editingTgRule = rule;
  byId("tg-rule-form").reset();
  byId("tg-rule-title").textContent = rule ? "Изменить правило Telegram" : "Новое правило Telegram";
  byId("rule-name").value = rule?.name || "";
  byId("rule-priority").value = rule?.priority ?? 100;
  byId("rule-kind").value = rule?.match_kind || "writes";
  byId("rule-enabled").checked = rule?.enabled ?? true;
  byId("rule-chat").value = rule?.chat_id || "";
  byId("rule-thread").value = rule?.thread_id ?? "";
  byId("rule-ok").checked = rule?.include_success ?? true;
  byId("rule-denied").checked = rule?.include_denied ?? true;
  byId("rule-err").checked = rule?.include_errors ?? true;

  for (const c of ruleCatInputs) c.checked = rule?.categories?.includes(c.value) ?? false;
  for (const o of ruleOpInputs) o.checked = rule?.operations?.includes(o.value) ?? false;

  const rSrv = byId("rule-servers");
  rSrv.replaceChildren();
  for (const s of servers) {
    const lbl = node("label", "", "check");
    const cb = node("input");
    cb.type = "checkbox";
    cb.value = s.id;
    cb.checked = rule?.match_servers?.includes(s.id) ?? false;
    lbl.append(cb, document.createTextNode(s.name + " (" + s.id + ")"));
    rSrv.append(lbl);
  }
  const rTok = byId("rule-tokens");
  rTok.replaceChildren();
  for (const t of mcpTokens) {
    const lbl = node("label", "", "check");
    const cb = node("input");
    cb.type = "checkbox";
    cb.value = t.id;
    cb.checked = rule?.match_tokens?.includes(t.id) ?? false;
    lbl.append(cb, document.createTextNode(t.name));
    rTok.append(lbl);
  }
  syncRuleKindBoxes();
  message("rule-dialog-message");
  tgRuleDialog.showModal();
  byId("rule-name").focus();
}

byId("tg-rule-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const thrRaw = byId("rule-thread").value.trim();
  const payload = {
    name: byId("rule-name").value.trim(),
    priority: Number(byId("rule-priority").value) || 100,
    match_kind: byId("rule-kind").value,
    enabled: byId("rule-enabled").checked,
    chat_id: byId("rule-chat").value.trim() || null,
    thread_id: thrRaw === "" ? null : Number(thrRaw),
    include_success: byId("rule-ok").checked,
    include_denied: byId("rule-denied").checked,
    include_errors: byId("rule-err").checked,
    categories: ruleCatInputs.filter((i) => i.checked).map((i) => i.value),
    operations: ruleOpInputs.filter((i) => i.checked).map((i) => i.value),
    match_servers: [...byId("rule-servers").querySelectorAll("input:checked")].map((i) => i.value),
    match_tokens: [...byId("rule-tokens").querySelectorAll("input:checked")].map((i) => i.value),
  };
  try {
    if (editingTgRule) {
      await api("/api/telegram/rules/" + encodeURIComponent(editingTgRule.id), "PATCH", payload);
    } else {
      await api("/api/telegram/rules", "POST", payload);
    }
    tgRuleDialog.close();
    await loadTelegram("Правило Telegram сохранено.");
  } catch (err) {
    message("rule-dialog-message", err.message, "error");
  }
});

async function deleteTgRule(rule) {
  if (!confirm("Удалить правило «" + rule.name + "»?")) return;
  try {
    await api("/api/telegram/rules/" + encodeURIComponent(rule.id), "DELETE");
    await loadTelegram("Правило удалено.");
  } catch (err) {
    message("tg-message", err.message, "error");
  }
}

// --- Admin Users Tab & Modals ----------------------------------------------------------

async function refreshAdminUsers(savedMsg = "") {
  if (!isSuperadmin()) return;
  showBusy(byId("refresh-admins"), true, "Обновление…");
  message("admins-message", savedMsg || "Загрузка администраторов…");
  try {
    const res = await api("/api/admin-users");
    adminUsers = Array.isArray(res?.users) ? res.users : [];
    renderAdminUsers();
    message("admins-message", savedMsg || "Список администраторов обновлён.", "success");
  } catch (err) {
    message("admins-message", err.message, "error");
  } finally {
    showBusy(byId("refresh-admins"), false, "Обновить");
  }
}

function renderAdminUsers() {
  const tbody = byId("admins-tbody");
  tbody.replaceChildren();
  byId("admins-count").textContent = String(adminUsers.length);
  byId("admins-empty").hidden = adminUsers.length > 0;
  byId("admins-table-wrap").hidden = adminUsers.length === 0;
  for (const u of adminUsers) {
    const row = node("tr");
    row.insertCell().append(node("div", u.username, "server-name"));
    row.insertCell().textContent = u.display_name || "—";
    row.insertCell().textContent = ROLE_LABELS[u.role] || u.role;
    row.insertCell().textContent = u.last_login_at || "Никогда";
    row.insertCell().append(node("span", u.enabled ? "Активен" : "Заблокирован", u.enabled ? "state enabled" : "state off"));
    const acts = node("div", "", "actions");
    acts.append(actionBtn("Изменить", "Изменить " + u.username, () => openAdminUserEditor(u)));
    if (currentPrincipal?.id !== u.id) {
      acts.append(actionBtn("Удалить", "Удалить " + u.username, () => deleteAdminUser(u)));
    }
    row.insertCell().append(acts);
    tbody.append(row);
  }
}

function openAdminUserEditor(user = null) {
  editingAdminUser = user;
  byId("admin-user-form").reset();
  byId("admin-user-title").textContent = user ? "Изменить администратора" : "Создать администратора";
  byId("au-username").value = user?.username || "";
  byId("au-username").readOnly = Boolean(user);
  byId("au-display").value = user?.display_name || "";
  byId("au-role").value = user?.role || "admin";
  byId("au-enabled").checked = user?.enabled ?? true;
  byId("au-password").required = !user;
  byId("au-password-help").textContent = user
    ? "Оставьте пустым, чтобы не менять пароль."
    : "Обязательно не менее 8 символов.";
  message("au-message");
  adminUserDialog.showModal();
  (user ? byId("au-display") : byId("au-username")).focus();
}

byId("admin-user-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const pw = byId("au-password").value;
  try {
    if (editingAdminUser) {
      const payload = {
        display_name: byId("au-display").value.trim(),
        role: byId("au-role").value,
        enabled: byId("au-enabled").checked,
      };
      if (pw) payload.password = pw;
      await api("/api/admin-users/" + encodeURIComponent(editingAdminUser.id), "PATCH", payload);
      adminUserDialog.close();
      await refreshAdminUsers("Учётная запись обновлена.");
    } else {
      await api("/api/admin-users", "POST", {
        username: byId("au-username").value.trim(),
        display_name: byId("au-display").value.trim() || null,
        role: byId("au-role").value,
        password: pw,
        enabled: byId("au-enabled").checked,
      });
      adminUserDialog.close();
      await refreshAdminUsers("Администратор создан.");
    }
  } catch (err) {
    message("au-message", err.message, "error");
  }
});

async function deleteAdminUser(u) {
  if (!confirm("Удалить администратора «" + u.username + "»?")) return;
  try {
    await api("/api/admin-users/" + encodeURIComponent(u.id), "DELETE");
    await refreshAdminUsers("Администратор удалён.");
  } catch (err) {
    message("admins-message", err.message, "error");
  }
}

byId("own-password-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/auth/password", "POST", {
      current_password: byId("own-cur-pass").value,
      new_password: byId("own-new-pass").value,
    });
    byId("own-password-form").reset();
    message("admins-message", "Ваш пароль успешно обновлён.", "success");
  } catch (err) {
    message("admins-message", err.message, "error");
  }
});

// --- Audit Log Tab ---------------------------------------------------------------------

async function refreshAudit() {
  showBusy(byId("refresh-audit"), true, "Обновление…");
  message("audit-message", "Загрузка журнала…");
  try {
    const res = await api("/api/audit");
    auditEvents = Array.isArray(res?.events) ? res.events : [];
    const tbody = byId("audit-tbody");
    tbody.replaceChildren();
    byId("audit-count").textContent = String(auditEvents.length);
    byId("audit-empty").hidden = auditEvents.length > 0;
    byId("audit-wrap").hidden = auditEvents.length === 0;
    for (const ev of auditEvents) {
      const row = node("tr");
      row.insertCell().textContent = ev.recorded_at;
      row.insertCell().textContent = ev.actor;
      row.insertCell().textContent = ev.category;
      row.insertCell().textContent = ev.action;
      row.insertCell().textContent = ev.target || "—";
      const cls = ev.status === "ok" ? "state enabled" : ev.status === "denied" ? "state off" : "state error";
      row.insertCell().append(node("span", ev.status, cls));
      row.insertCell().textContent = ev.details || "";
      tbody.append(row);
    }
    message("audit-message", "Журнал загружен.", "success");
  } catch (err) {
    message("audit-message", err.message, "error");
  } finally {
    showBusy(byId("refresh-audit"), false, "Обновить журнал");
  }
}

// --- OpenAPI (RU) Browser --------------------------------------------------------------

async function loadOpenApi() {
  message("openapi-message", "Загрузка OpenAPI 3.1.0 спецификации…");
  try {
    const url = openApiMode === "mcp" ? "/api/openapi/mcp.json" : "/api/openapi.json";
    if (!openApiSpecs[openApiMode]) {
      openApiSpecs[openApiMode] = await api(url);
    }
    renderOpenApi();
    message("openapi-message", "Спецификация OpenAPI 3.1.0 загружена.", "success");
  } catch (err) {
    message("openapi-message", err.message, "error");
  }
}

function setOpenApiMode(mode) {
  openApiMode = mode;
  byId("spec-mode-mcp").classList.toggle("active", mode === "mcp");
  byId("spec-mode-admin").classList.toggle("active", mode === "admin");
  loadOpenApi();
}
byId("spec-mode-mcp").addEventListener("click", () => setOpenApiMode("mcp"));
byId("spec-mode-admin").addEventListener("click", () => setOpenApiMode("admin"));
byId("openapi-filter").addEventListener("input", renderOpenApi);

byId("openapi-copy").addEventListener("click", async () => {
  const spec = openApiSpecs[openApiMode];
  if (!spec) return;
  await navigator.clipboard?.writeText(JSON.stringify(spec, null, 2)).catch(() => {});
  message("openapi-message", "JSON-спецификация OpenAPI скопирована в буфер обмена.", "success");
});

byId("openapi-download").addEventListener("click", () => {
  const spec = openApiSpecs[openApiMode];
  if (!spec) return;
  const blob = new Blob([JSON.stringify(spec, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = openApiMode === "mcp" ? "trassir-mcp-openapi-ru.json" : "trassir-admin-openapi-ru.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
});

function renderOpenApi() {
  const spec = openApiSpecs[openApiMode];
  if (!spec) return;
  const q = byId("openapi-filter").value.trim().toLowerCase();
  const ov = byId("openapi-overview");
  ov.replaceChildren();
  ov.append(
    node("strong", spec.info?.title || "OpenAPI"),
    document.createTextNode(" · OpenAPI " + spec.openapi + " · "),
    node("span", spec.info?.summary || "")
  );

  const groupsEl = byId("openapi-groups");
  groupsEl.replaceChildren();
  const grouped = new Map();
  for (const [path, methods] of Object.entries(spec.paths || {})) {
    for (const [method, op] of Object.entries(methods)) {
      const summary = op.summary || "";
      const desc = op.description || "";
      if (q && !(path + " " + summary + " " + desc).toLowerCase().includes(q)) continue;
      const tag = (op.tags && op.tags[0]) || "Общее";
      if (!grouped.has(tag)) grouped.set(tag, []);
      grouped.get(tag).push({ path, method, op });
    }
  }

  for (const [tag, items] of grouped) {
    const group = node("div", "", "oa-group");
    group.append(node("div", tag + " (" + items.length + ")", "oa-group-head"));
    for (const { path, method, op } of items) {
      const details = node("details", "", "oa-op");
      const summaryEl = node("summary");
      summaryEl.append(
        node("span", method, "oa-method " + method.toLowerCase()),
        node("span", path, "oa-path"),
        node("span", op.summary || "", "oa-summary")
      );
      details.append(summaryEl);

      const body = node("div", "", "oa-body");
      if (op.description) body.append(node("p", op.description, "oa-desc"));
      const schemaRef = op.requestBody?.content?.["application/json"]?.schema;
      const props = resolveSchemaProps(schemaRef, spec);
      if (props.length > 0) {
        const tbl = node("table", "", "oa-props");
        const thead = tbl.createTHead().insertRow();
        thead.append(node("th", "Поле"), node("th", "Тип"), node("th", "Описание"));
        const tb = tbl.createTBody();
        for (const p of props) {
          const r = tb.insertRow();
          r.insertCell().append(node("code", p.name + (p.required ? " *" : "")));
          r.insertCell().textContent = p.type;
          r.insertCell().textContent = p.desc;
        }
        body.append(tbl);
      }
      if (op.responses) {
        const respText = Object.entries(op.responses)
          .map(([code, r]) => code + ": " + (r.description || ""))
          .join(" | ");
        body.append(node("div", "Ответы: " + respText, "hint"));
      }
      details.append(body);
      group.append(details);
    }
    groupsEl.append(group);
  }
}

function resolveSchemaProps(schema, spec) {
  if (!schema) return [];
  let target = schema;
  if (schema.$ref && schema.$ref.startsWith("#/components/schemas/")) {
    const key = schema.$ref.slice("#/components/schemas/".length);
    target = spec.components?.schemas?.[key] || {};
  }
  const req = new Set(target.required || []);
  return Object.entries(target.properties || {}).map(([name, prop]) => ({
    name,
    required: req.has(name),
    type: Array.isArray(prop.type) ? prop.type.join(" | ") : prop.type || (prop.$ref ? "object" : "any"),
    desc: prop.description || (prop.enum ? "Значения: " + prop.enum.join(", ") : ""),
  }));
}

// --- Shared Button Wiring --------------------------------------------------------------

byId("logout").addEventListener("click", () => signOut());
byId("refresh").addEventListener("click", () => refreshServers());
byId("add").addEventListener("click", () => openServerEditor());
byId("cancel").addEventListener("click", () => dialog.close());
byId("close").addEventListener("click", () => dialog.close());
byId("clear-sdk").addEventListener("change", () => updateClear("sdk-password", "clear-sdk"));
byId("clear-ca").addEventListener("change", () => updateClear("ca-pem", "clear-ca"));

byId("refresh-tokens").addEventListener("click", () => refreshTokens());
byId("add-token").addEventListener("click", () => openTokenEditor());
byId("tok-cancel").addEventListener("click", () => tokenDialog.close());
byId("token-close").addEventListener("click", () => tokenDialog.close());
byId("secret-close").addEventListener("click", () => secretDialog.close());
byId("secret-done").addEventListener("click", () => secretDialog.close());

byId("add-tg-rule").addEventListener("click", () => openTgRuleEditor());
byId("tg-rule-cancel").addEventListener("click", () => tgRuleDialog.close());
byId("tg-rule-close").addEventListener("click", () => tgRuleDialog.close());

byId("refresh-admins").addEventListener("click", () => refreshAdminUsers());
byId("add-admin-user").addEventListener("click", () => openAdminUserEditor());
byId("admin-user-cancel").addEventListener("click", () => adminUserDialog.close());
byId("admin-user-close").addEventListener("click", () => adminUserDialog.close());

byId("refresh-audit").addEventListener("click", () => refreshAudit());

// --- Service Config Backup (Export / Import) -------------------------------------------

async function fetchConfigBundle() {
  const includeSecrets = byId("backup-include-secrets").checked;
  return api("/api/config/export?include_secrets=" + String(includeSecrets));
}

byId("backup-export-download").addEventListener("click", async () => {
  const btn = byId("backup-export-download");
  showBusy(btn, true, "Экспорт…");
  message("backup-message", "Подготовка конфигурации…");
  try {
    const bundle = await fetchConfigBundle();
    const text = JSON.stringify(bundle, null, 2);
    const blob = new Blob([text + "\n"], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    const stamp = new Date().toISOString().slice(0, 10);
    a.download = "trassir-mcp-config-" + stamp + (bundle.includes_secrets ? "-secrets" : "") + ".json";
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    byId("backup-json-text").value = text;
    message("backup-message", "Файл резервной копии сформирован и скачан.", "success");
  } catch (err) {
    message("backup-message", err.message, "error");
  } finally {
    showBusy(btn, false, "Скачать JSON-бэкап");
  }
});

byId("backup-export-preview").addEventListener("click", async () => {
  const btn = byId("backup-export-preview");
  showBusy(btn, true, "Чтение…");
  message("backup-message", "Чтение конфигурации…");
  try {
    const bundle = await fetchConfigBundle();
    byId("backup-json-text").value = JSON.stringify(bundle, null, 2);
    message("backup-message", "Конфигурация загружена в текстовое поле.", "success");
  } catch (err) {
    message("backup-message", err.message, "error");
  } finally {
    showBusy(btn, false, "Показать JSON ниже");
  }
});

byId("backup-export-copy").addEventListener("click", async () => {
  try {
    let text = byId("backup-json-text").value.trim();
    if (!text) {
      const bundle = await fetchConfigBundle();
      text = JSON.stringify(bundle, null, 2);
      byId("backup-json-text").value = text;
    }
    await navigator.clipboard?.writeText(text);
    message("backup-message", "JSON-конфигурация скопирована в буфер обмена.", "success");
  } catch (err) {
    message("backup-message", err.message || "Не удалось скопировать.", "error");
  }
});

byId("backup-file-input").addEventListener("change", async (e) => {
  const file = e.target.files?.[0];
  if (!file) return;
  try {
    const text = await file.text();
    byId("backup-json-text").value = text;
    message("backup-message", "Файл «" + file.name + "» загружен. Нажмите «Проверить» или «Применить импорт».", "success");
  } catch {
    message("backup-message", "Не удалось прочитать выбранный файл.", "error");
  }
});

function renderBackupReport(res) {
  const box = byId("backup-report");
  box.replaceChildren();
  box.hidden = false;

  const title = res.dry_run
    ? "Результат проверки (Dry-Run — база данных не изменялась):"
    : "Импорт конфигурации успешно применён:";
  box.append(node("strong", title));

  const lines = [
    "Режим: " + res.mode,
    "Серверы: создано " + res.servers_created + ", обновлено " + res.servers_updated,
    "Токены MCP: создано " + res.tokens_created + ", обновлено " + res.tokens_updated + ", пропущено " + res.tokens_skipped,
    "Настройки Telegram: обновлены, правила: +" + res.telegram_rules_created + " / ~" + res.telegram_rules_updated,
  ];
  const ul = node("ul", "", "backup-summary-list");
  for (const line of lines) ul.append(node("li", line));
  box.append(ul);

  if (Array.isArray(res.warnings) && res.warnings.length > 0) {
    box.append(node("p", "Предупреждения:", "hint hint-warn"));
    const wlist = node("ul", "", "backup-summary-list");
    for (const w of res.warnings) wlist.append(node("li", w));
    box.append(wlist);
  }

  if (Array.isArray(res.created_tokens) && res.created_tokens.length > 0) {
    box.append(node("p", "Перевыпущенные секретные токены MCP (сохраните сейчас — больше не отображаются):", "hint hint-warn"));
    for (const tok of res.created_tokens) {
      const row = node("div", "", "secret-box");
      row.append(node("strong", tok.name + ": "), node("code", tok.token));
      const cbtn = actionBtn("Копировать", "Копировать токен " + tok.name, async () => {
        await navigator.clipboard?.writeText(tok.token).catch(() => {});
        cbtn.textContent = "Скопировано";
      });
      row.append(cbtn);
      box.append(row);
    }
  }
}

async function runBackupImport(dryRun) {
  const raw = byId("backup-json-text").value.trim();
  if (!raw) {
    message("backup-message", "Загрузите файл или вставьте JSON конфигурации.", "error");
    return;
  }
  let bundle;
  try {
    bundle = JSON.parse(raw);
  } catch {
    message("backup-message", "Некорректный синтаксис JSON.", "error");
    return;
  }
  const mode = byId("backup-import-mode").value;
  if (!dryRun && mode === "replace") {
    const ok = window.confirm("Режим replace удалит текущие серверы, токены и правила Telegram перед загрузкой новых. Продолжить?");
    if (!ok) return;
  }
  const btn = dryRun ? byId("backup-dry-run-btn") : byId("backup-import-btn");
  const idleTitle = dryRun ? "Проверить (Dry-Run)" : "Применить импорт";
  showBusy(btn, true, dryRun ? "Проверка…" : "Импорт…");
  message("backup-message", dryRun ? "Проверка конфигурации…" : "Применение импорта…");
  try {
    const res = await api("/api/config/import", "POST", {
      mode,
      dry_run: dryRun,
      recreate_missing_tokens: byId("backup-recreate-tokens").checked,
      bundle,
    });
    renderBackupReport(res);
    message(
      "backup-message",
      dryRun ? "Проверка пройдена без ошибок." : "Настройки успешно импортированы.",
      "success"
    );
    if (!dryRun) {
      await Promise.all([loadServersQuiet(), loadTokensQuiet()]);
    }
  } catch (err) {
    message("backup-message", err.message, "error");
  } finally {
    showBusy(btn, false, idleTitle);
  }
}

byId("backup-dry-run-btn").addEventListener("click", () => runBackupImport(true));
byId("backup-import-btn").addEventListener("click", () => runBackupImport(false));

// --- Scheduler & Snapshots -------------------------------------------------------------

const ACTION_KIND_LABELS = {
  fleet_health_watch: "Мониторинг /health и кэша",
  camera_inventory_diff: "Кэш камер/объектов + diff",
  vms_events_watcher: "Поток событий VMS → ТГ",
  trassir_vms_config_backup: "Бэкап конфига TRASSIR VMS",
  mcp_registry_maintenance: "Бэкап реестра MCP + очистка",
  vms_user_security_audit: "Аудит пользователей VMS",
};

const ACTION_DEFAULT_PARAMS = {
  fleet_health_watch: { min_archive_days: 0, max_cpu_load: 95, fail_threshold: 2 },
  camera_inventory_diff: { include_objects: true, alert_on_diff: true },
  vms_events_watcher: { use_telegram_settings: true, attach_screenshot: false, max_messages_per_tick: 5 },
  trassir_vms_config_backup: { include_channels: true, include_ip_devices: true, include_scripts: true, keep_versions: 14 },
  mcp_registry_maintenance: { warn_days: [7, 1], audit_retention_days: 90, runs_retention_days: 30, keep_versions: 14 },
  vms_user_security_audit: { include_collector: true, limit: 20 },
};

function schedStatusMeta(status) {
  if (status === "ok") return ["state enabled", "Успешно"];
  if (status === "partial") return ["state warn", "Частично"];
  if (status === "running") return ["state running", "Выполняется"];
  if (status === "skipped") return ["state off", "Пропущено"];
  if (status === "error") return ["state error", "Ошибка"];
  return ["state off", status || "Не запускалась"];
}

function updateSchedKindVisibility() {
  const isCron = byId("sched-kind").value === "cron";
  byId("sched-interval-box").hidden = isCron;
  byId("sched-cron-box").hidden = !isCron;
}

byId("sched-kind").addEventListener("change", updateSchedKindVisibility);
byId("sched-action").addEventListener("change", () => {
  if (!editingSchedJob) {
    const kind = byId("sched-action").value;
    byId("sched-params").value = JSON.stringify(ACTION_DEFAULT_PARAMS[kind] || {}, null, 2);
  }
});

async function refreshScheduler(savedMsg = "") {
  const btn = byId("refresh-scheduler");
  showBusy(btn, true, "Обновление…");
  message("sched-message", savedMsg || "Загрузка планировщика…");
  try {
    const [jobsRes, runsRes, vmsRes, regRes] = await Promise.all([
      api("/api/scheduler/jobs"),
      api("/api/scheduler/runs?limit=50"),
      api("/api/scheduler/snapshots/vms?limit=30"),
      api("/api/scheduler/snapshots/registry?limit=20"),
    ]);
    const ready = jobsRes?.schema_ready !== false;
    byId("sched-schema-banner").hidden = ready;
    byId("add-sched-job").disabled = !ready;
    schedulerJobs = Array.isArray(jobsRes?.jobs) ? jobsRes.jobs : [];
    schedulerRuns = Array.isArray(runsRes?.runs) ? runsRes.runs : [];
    vmsSnapshots = Array.isArray(vmsRes?.snapshots) ? vmsRes.snapshots : [];
    registrySnapshots = Array.isArray(regRes?.snapshots) ? regRes.snapshots : [];
    renderSchedulerJobs();
    renderSchedulerRuns();
    renderSchedulerSnapshots();
    message("sched-message", savedMsg || "Данные планировщика обновлены.", "success");
  } catch (err) {
    message("sched-message", err.message, "error");
  } finally {
    showBusy(btn, false, "Обновить");
  }
}

function renderSchedulerJobs() {
  const tbody = byId("sched-jobs-tbody");
  tbody.replaceChildren();
  byId("sched-jobs-count").textContent = String(schedulerJobs.length);
  byId("sched-jobs-wrap").hidden = schedulerJobs.length === 0;
  byId("sched-jobs-empty").hidden = schedulerJobs.length > 0;
  for (const job of schedulerJobs) {
    const tr = node("tr");
    const nameCell = tr.insertCell();
    nameCell.append(
      node("div", job.name, "server-name"),
      node("span", ACTION_KIND_LABELS[job.action_kind] || job.action_kind, "meta-sub")
    );
    if (job.description) {
      nameCell.append(node("span", job.description, "meta-sub"));
    }

    const schedCell = tr.insertCell();
    if (job.schedule_kind === "cron") {
      schedCell.append(
        node("code", job.cron_expr || ""),
        node("span", `UTC${job.tz_offset_mins >= 0 ? "+" : ""}${(job.tz_offset_mins / 60).toFixed(job.tz_offset_mins % 60 ? 1 : 0)}`, "meta-sub")
      );
    } else {
      schedCell.textContent = `каждые ${job.interval_secs || 60} с`;
    }

    tr.insertCell().textContent =
      job.server_ids && job.server_ids.length > 0 ? job.server_ids.join(", ") : "Все активные";

    const lastCell = tr.insertCell();
    lastCell.append(node("div", job.last_run_at || "—"));
    if (job.last_summary) {
      lastCell.append(node("span", job.last_summary, "meta-sub"));
    }

    tr.insertCell().textContent = job.next_run_at || "—";

    const stCell = tr.insertCell();
    const [cls, label] = schedStatusMeta(job.last_status);
    stCell.append(
      node("span", job.enabled ? label : "Отключена", job.enabled ? cls : "state off")
    );

    const acts = node("div", "", "actions");
    if (canWrite()) {
      acts.append(
        actionBtn(
          runningJobs.has(job.id) ? "Запуск…" : "Запустить",
          "Запустить " + job.name,
          () => runSchedulerJobNow(job)
        ),
        actionBtn("Изменить", "Изменить " + job.name, () => openSchedulerEditor(job))
      );
    } else {
      acts.append(node("span", "Только просмотр", "server-id"));
    }
    tr.insertCell().append(acts);
    tbody.append(tr);
  }
}

function renderSchedulerRuns() {
  const tbody = byId("sched-runs-tbody");
  tbody.replaceChildren();
  byId("sched-runs-count").textContent = String(schedulerRuns.length);
  byId("sched-runs-wrap").hidden = schedulerRuns.length === 0;
  byId("sched-runs-empty").hidden = schedulerRuns.length > 0;
  for (const r of schedulerRuns) {
    const tr = node("tr");
    tr.insertCell().textContent = r.started_at || "—";
    tr.insertCell().append(
      node("div", r.job_name, "server-name"),
      node("span", r.action_kind, "meta-sub")
    );
    tr.insertCell().textContent = r.trigger_kind === "manual" ? "Вручную" : "Расписание";
    const [cls, label] = schedStatusMeta(r.status);
    tr.insertCell().append(node("span", label, cls));
    tr.insertCell().textContent = r.duration_ms !== null && r.duration_ms !== undefined ? `${r.duration_ms} мс` : "—";
    tr.insertCell().textContent = r.summary || "—";
    tbody.append(tr);
  }
}

async function downloadSnapshotJson(url, filename) {
  try {
    const data = await api(url);
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    document.body.append(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(link.href);
  } catch (err) {
    message("sched-message", err.message, "error");
  }
}

function renderSchedulerSnapshots() {
  const vBody = byId("sched-vms-snaps-tbody");
  vBody.replaceChildren();
  byId("sched-vms-snaps-count").textContent = String(vmsSnapshots.length);
  byId("sched-vms-snaps-wrap").hidden = vmsSnapshots.length === 0;
  byId("sched-vms-snaps-empty").hidden = vmsSnapshots.length > 0;
  for (const s of vmsSnapshots) {
    const tr = node("tr");
    tr.insertCell().append(
      node("div", s.server_id, "server-name"),
      node("span", s.created_at, "meta-sub")
    );
    tr.insertCell().textContent = s.diff_summary || "—";
    tr.insertCell().append(node("code", (s.sha256_hex || "").slice(0, 12)));
    tr.insertCell().append(
      actionBtn("Скачать", "Скачать снимок " + s.server_id, () =>
        downloadSnapshotJson(
          "/api/scheduler/snapshots/vms/" + encodeURIComponent(s.id),
          `vms-${s.server_id}-${s.created_at.replace(/[:]/g, "-")}.json`
        )
      )
    );
    vBody.append(tr);
  }

  const rBody = byId("sched-reg-snaps-tbody");
  rBody.replaceChildren();
  byId("sched-reg-snaps-count").textContent = String(registrySnapshots.length);
  byId("sched-reg-snaps-wrap").hidden = registrySnapshots.length === 0;
  byId("sched-reg-snaps-empty").hidden = registrySnapshots.length > 0;
  for (const s of registrySnapshots) {
    const tr = node("tr");
    tr.insertCell().textContent = s.created_at;
    tr.insertCell().append(node("code", (s.sha256_hex || "").slice(0, 12)));
    tr.insertCell().textContent = `${Math.max(1, Math.round((s.size_bytes || 0) / 1024))} КБ`;
    tr.insertCell().append(
      actionBtn("Скачать", "Скачать снимок реестра", () =>
        downloadSnapshotJson(
          "/api/scheduler/snapshots/registry/" + encodeURIComponent(s.id),
          `trassir-mcp-registry-${s.created_at.replace(/[:]/g, "-")}.json`
        )
      )
    );
    rBody.append(tr);
  }
}

async function runSchedulerJobNow(job) {
  if (runningJobs.has(job.id)) return;
  runningJobs.add(job.id);
  renderSchedulerJobs();
  message("sched-message", "Выполняется «" + job.name + "»…");
  try {
    const res = await api("/api/scheduler/jobs/" + encodeURIComponent(job.id) + "/run", "POST", {});
    await refreshScheduler("«" + job.name + "»: " + (res?.summary || res?.status || "выполнено") + ".");
    await loadServersQuiet();
  } catch (err) {
    message("sched-message", "«" + job.name + "»: " + err.message, "error");
  } finally {
    runningJobs.delete(job.id);
    renderSchedulerJobs();
  }
}

function openSchedulerEditor(job = null) {
  byId("sched-form").reset();
  editingSchedJob = job;
  byId("sched-dialog-title").textContent = job ? "Изменить задачу планировщика" : "Новая задача планировщика";
  byId("sched-name").value = job?.name || "";
  byId("sched-action").value = job?.action_kind || "fleet_health_watch";
  byId("sched-action").disabled = Boolean(job?.slug);
  byId("sched-desc").value = job?.description || "";
  byId("sched-enabled").checked = job?.enabled ?? true;
  byId("sched-notify-tg").checked = job?.notify_telegram ?? true;
  byId("sched-kind").value = job?.schedule_kind || "interval";
  byId("sched-interval").value = String(job?.interval_secs || 30);
  byId("sched-cron").value = job?.cron_expr || "0 3 * * *";
  byId("sched-tz").value = String(job?.tz_offset_mins ?? 180);
  byId("sched-cooldown").value = String(job?.cooldown_secs ?? 300);
  byId("sched-timeout").value = String(job?.timeout_secs ?? 60);
  byId("sched-tg-chat").value = job?.telegram_chat_id || "";
  byId("sched-tg-thread").value = job?.telegram_thread_id !== null && job?.telegram_thread_id !== undefined ? String(job.telegram_thread_id) : "";

  const srvBox = byId("sched-servers");
  srvBox.replaceChildren();
  const selected = new Set(job?.server_ids || []);
  for (const s of servers) {
    const label = node("label", "", "check");
    const cb = node("input");
    cb.type = "checkbox";
    cb.value = s.id;
    cb.checked = selected.has(s.id);
    label.append(cb, document.createTextNode(`${s.name} (${s.id})`));
    srvBox.append(label);
  }
  const paramsObj = job?.params || ACTION_DEFAULT_PARAMS[byId("sched-action").value] || {};
  byId("sched-params").value = JSON.stringify(paramsObj, null, 2);
  byId("delete-sched-btn").hidden = !job || Boolean(job.slug);
  updateSchedKindVisibility();
  message("sched-dialog-message", "");
  schedDialog.showModal();
}

byId("sched-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  let paramsVal = {};
  const rawParams = byId("sched-params").value.trim();
  if (rawParams) {
    try {
      paramsVal = JSON.parse(rawParams);
    } catch {
      message("sched-dialog-message", "Некорректный JSON в параметрах действия.", "error");
      return;
    }
  }
  const kind = byId("sched-kind").value;
  const threadRaw = byId("sched-tg-thread").value.trim();
  const payload = {
    name: byId("sched-name").value.trim(),
    description: byId("sched-desc").value.trim(),
    action_kind: byId("sched-action").value,
    enabled: byId("sched-enabled").checked,
    schedule_kind: kind,
    interval_secs: kind === "interval" ? Number.parseInt(byId("sched-interval").value || "60", 10) : null,
    cron_expr: kind === "cron" ? byId("sched-cron").value.trim() : null,
    tz_offset_mins: Number.parseInt(byId("sched-tz").value || "180", 10),
    server_ids: Array.from(byId("sched-servers").querySelectorAll("input:checked")).map((el) => el.value),
    params: paramsVal,
    cooldown_secs: Number.parseInt(byId("sched-cooldown").value || "300", 10),
    timeout_secs: Number.parseInt(byId("sched-timeout").value || "60", 10),
    notify_telegram: byId("sched-notify-tg").checked,
    telegram_chat_id: byId("sched-tg-chat").value.trim() || null,
    telegram_thread_id: threadRaw ? Number.parseInt(threadRaw, 10) : null,
  };
  const btn = byId("sched-save");
  showBusy(btn, true, "Сохранение…");
  try {
    if (editingSchedJob) {
      await api("/api/scheduler/jobs/" + encodeURIComponent(editingSchedJob.id), "PATCH", payload);
    } else {
      await api("/api/scheduler/jobs", "POST", payload);
    }
    schedDialog.close();
    await refreshScheduler("Задача планировщика сохранена.");
  } catch (err) {
    message("sched-dialog-message", err.message, "error");
  } finally {
    showBusy(btn, false, "Сохранить");
  }
});

byId("delete-sched-btn").addEventListener("click", async () => {
  if (!editingSchedJob) return;
  if (!window.confirm("Удалить задачу «" + editingSchedJob.name + "»?")) return;
  try {
    await api("/api/scheduler/jobs/" + encodeURIComponent(editingSchedJob.id), "DELETE");
    schedDialog.close();
    await refreshScheduler("Задача удалена.");
  } catch (err) {
    message("sched-dialog-message", err.message, "error");
  }
});

byId("refresh-scheduler").addEventListener("click", () => refreshScheduler());
byId("add-sched-job").addEventListener("click", () => openSchedulerEditor());
byId("sched-close").addEventListener("click", () => schedDialog.close());
byId("sched-cancel").addEventListener("click", () => schedDialog.close());
