"use strict";

const byId = (id) => document.getElementById(id);
const loginView = byId("login-view");
const registryView = byId("registry-view");
const dialog = byId("editor");
const form = byId("server-form");
const opNames = new Map([
  ["list_servers", "Список серверов"],
  ["check_server_health", "Диагностика сервера"],
  ["get_objects", "Дерево объектов"],
  ["list_channels", "Список каналов"],
  ["get_channel_info", "Сведения о канале"],
  ["get_screenshot", "Скриншоты"],
  ["get_events", "Последние события"],
]);

const requests = new Set();
const checks = new Set();
let token = "";
let session = 0;
let listVersion = 0;
let servers = [];
let editing = null;
let saving = false;

class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function message(id, content = "", type = "") {
  const element = byId(id);
  element.textContent = content;
  element.className = type ? "form-status " + type : "form-status";
}

function showBusy(button, busy, title) {
  button.disabled = busy;
  button.setAttribute("aria-busy", String(busy));
  button.textContent = title;
}

async function api(path, method = "GET", body) {
  const controller = new AbortController();
  requests.add(controller);
  const requestSession = session;
  const timer = setTimeout(() => controller.abort(), 30000);
  try {
    const headers = {
      Authorization: "Bearer " + token,
      Accept: "application/json",
    };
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
    if (requestSession !== session) throw new ApiError(0, "");
    if (response.status === 401) {
      signOut(
        "Токен недействителен. Введите действующий токен администратора.",
      );
      throw new ApiError(401, "");
    }
    if (!response.ok) {
      // The same-origin API returns a short, operator-facing error in JSON.
      const detail = response.headers
        .get("content-type")
        ?.startsWith("application/json")
        ? await response.json().catch(() => null)
        : null;
      if (
        typeof detail?.error === "string" &&
        detail.error.length > 0 &&
        detail.error.length <= 300
      ) {
        throw new ApiError(response.status, detail.error);
      }
      const descriptions = {
        400: "Проверьте введённые параметры подключения.",
        403: "Для этой операции недостаточно прав.",
        404: "Запись больше недоступна. Обновите список подключений.",
        409: "Запись изменилась или этот идентификатор уже используется. Обновите список.",
        413: "Превышен допустимый размер запроса.",
        422: "Сервер отклонил параметры. Проверьте поля формы.",
        429: "Слишком много запросов. Повторите попытку позже.",
        502: "Не удалось проверить подключение к VMS. Проверьте адрес, учётные данные и сертификат.",
        503: "Сервис временно недоступен. Проверьте подключение к управляющей базе PostgreSQL.",
        504: "Время ожидания ответа VMS истекло.",
      };
      throw new ApiError(
        response.status,
        descriptions[response.status] ||
          "Сервис вернул ошибку HTTP " + response.status + ".",
      );
    }
    const result = response.status === 204 ? {} : await response.json();
    if (requestSession !== session) throw new ApiError(0, "");
    return result;
  } catch (error) {
    if (error instanceof ApiError) throw error;
    if (error.name === "AbortError")
      throw new ApiError(
        0,
        "Время ожидания истекло. Проверьте состояние подключения.",
      );
    if (error instanceof SyntaxError)
      throw new ApiError(0, "Сервис вернул ответ неизвестного формата.");
    throw new ApiError(
      0,
      "Нет связи с панелью управления. Проверьте соединение.",
    );
  } finally {
    clearTimeout(timer);
    requests.delete(controller);
  }
}

function closeEditor() {
  if (dialog.open) dialog.close();
  form.reset();
  editing = null;
  byId("password").value = "";
  byId("sdk-password").value = "";
  byId("ca-pem").value = "";
  message("editor-message");
}

function signOut(reason = "") {
  session++;
  token = "";
  for (const controller of requests) controller.abort();
  checks.clear();
  servers = [];
  closeEditor();
  setSaving(false);
  renderList();
  showBusy(byId("refresh"), false, "Обновить");
  byId("login-form").reset();
  registryView.hidden = true;
  byId("logout").hidden = true;
  loginView.hidden = false;
  showBusy(byId("login-submit"), false, "Войти");
  message("registry-message");
  message("login-message", reason, reason ? "error" : "");
  byId("token").focus();
}

function publicServer(record) {
  const profiles = ["dssl_query", "legacy_path", "v2_bearer"];
  if (
    !record ||
    typeof record.id !== "string" ||
    !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(record.id) ||
    typeof record.name !== "string" ||
    typeof record.username !== "string" ||
    typeof record.url !== "string" ||
    !profiles.includes(record.screenshot_profile) ||
    !Array.isArray(record.operations)
  ) {
    throw new ApiError(
      0,
      "Получена некорректная запись реестра. Проверьте версию сервиса.",
    );
  }
  const url = httpsOrigin(record.url) || "";
  return {
    id: record.id,
    name: record.name,
    url,
    username: record.username,
    enabled: record.enabled === true,
    read_only: record.read_only === true,
    vms_build: record.vms_build || "",
    vms_platform: record.vms_platform || "",
    screenshot_profile: record.screenshot_profile,
    has_password: record.has_password === true,
    has_sdk_password: record.has_sdk_password === true,
    has_ca: record.has_ca === true,
    operations: record.operations.filter((name) => opNames.has(name)),
  };
}

async function loadList() {
  const version = ++listVersion;
  const response = await api("/api/servers");
  if (!response || !Array.isArray(response.servers))
    throw new ApiError(
      0,
      "Сервис вернул неизвестный формат списка подключений.",
    );
  if (version !== listVersion) return;
  servers = response.servers.map(publicServer);
  renderList();
}

function node(tag, text = "", className = "") {
  const element = document.createElement(tag);
  if (text) element.textContent = text;
  if (className) element.className = className;
  return element;
}

function action(text, label, handler) {
  const button = node("button", text, "small-button");
  button.type = "button";
  button.setAttribute("aria-label", label);
  button.addEventListener("click", handler);
  return button;
}

function renderList() {
  const body = byId("servers");
  body.replaceChildren();
  byId("count").textContent = String(servers.length);
  byId("empty").hidden = servers.length > 0;
  byId("table-wrap").hidden = servers.length === 0;
  for (const server of servers) {
    const row = node("tr");
    const identity = row.insertCell();
    identity.append(
      node("div", server.name, "server-name"),
      node("span", server.id, "server-id"),
    );
    const address = node(
      "span",
      server.url || "Требуется исправить адрес",
      "url",
    );
    address.title = server.url;
    row.insertCell().append(address);
    row.insertCell().textContent = server.read_only
      ? "Только чтение"
      : "По правам MCP";
    const state = node(
      "span",
      server.enabled ? "Включён" : "Отключён",
      server.enabled ? "state enabled" : "state off",
    );
    row.insertCell().append(state);
    const buttons = node("div", "", "actions");
    const edit = action("Изменить", "Изменить " + server.name, () =>
      openEditor(server),
    );
    const check = action(
      "Проверить",
      "Проверить подключение к " + server.name,
      () => checkServer(server, check),
    );
    if (checks.has(server.id)) showBusy(check, true, "Проверка…");
    buttons.append(edit, check);
    row.insertCell().append(buttons);
    body.append(row);
  }
}

async function checkServer(server, button) {
  if (checks.has(server.id)) return;
  const started = session;
  checks.add(server.id);
  showBusy(button, true, "Проверка…");
  message(
    "registry-message",
    "Проверяется сохранённое подключение «" + server.name + "»…",
  );
  try {
    const result = await api(
      "/api/servers/" + encodeURIComponent(server.id) + "/check",
      "POST",
      {},
    );
    if (!result || result.ok !== true)
      throw new ApiError(0, "Сервис не подтвердил подключение к VMS.");
    message(
      "registry-message",
      "«" + server.name + "» — подключение к VMS подтверждено.",
      "success",
    );
  } catch (error) {
    if (started === session)
      message(
        "registry-message",
        "«" + server.name + "» — " + error.message,
        "error",
      );
  } finally {
    if (started === session) {
      checks.delete(server.id);
      if (button.isConnected) showBusy(button, false, "Проверить");
      else renderList();
    }
  }
}

byId("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (byId("login-submit").disabled) return;
  const field = byId("token");
  const candidate = field.value.trim();
  field.value = "";
  if (!candidate) {
    message("login-message", "Введите токен администратора.", "error");
    field.focus();
    return;
  }
  token = candidate;
  const started = ++session;
  showBusy(byId("login-submit"), true, "Вход…");
  message("login-message", "Загрузка реестра…");
  try {
    await loadList();
    if (session !== started) return;
    loginView.hidden = true;
    registryView.hidden = false;
    byId("logout").hidden = false;
    byId("registry-title").focus();
  } catch (error) {
    if (session === started) {
      token = "";
      message("login-message", error.message, "error");
      field.focus();
    }
  } finally {
    if (session === started) showBusy(byId("login-submit"), false, "Войти");
  }
});

async function refresh(savedMessage) {
  const started = session;
  const attempt = listVersion + 1;
  showBusy(byId("refresh"), true, "Обновление…");
  message(
    "registry-message",
    savedMessage || "Обновляется список подключений…",
  );
  try {
    await loadList();
    if (started === session && attempt === listVersion)
      message(
        "registry-message",
        savedMessage || "Список обновлён.",
        "success",
      );
  } catch (error) {
    if (started === session && attempt === listVersion)
      message(
        "registry-message",
        (savedMessage || "") + " Не удалось обновить список. " + error.message,
        "error",
      );
  } finally {
    if (started === session && attempt === listVersion)
      showBusy(byId("refresh"), false, "Обновить");
  }
}

for (const [name, title] of opNames) {
  const label = node("label", "", "check");
  const input = node("input");
  input.type = "checkbox";
  input.value = name;
  label.title = name;
  label.append(input, document.createTextNode(title));
  byId("operations").append(label);
}
const operationInputs = [...byId("operations").querySelectorAll("input")];

function updateClear(fieldId, toggleId) {
  const field = byId(fieldId);
  field.disabled = byId(toggleId).checked;
  if (field.disabled) field.value = "";
  field.setCustomValidity("");
}

function openEditor(server = null) {
  closeEditor();
  editing = server;
  setSaving(false);
  byId("editor-title").textContent = server
    ? "Изменить сервер"
    : "Добавить сервер";
  byId("server-id").value = server?.id || "";
  byId("server-id").readOnly = Boolean(server);
  byId("id-help").textContent = server
    ? "Идентификатор существующего подключения закреплён за сервером."
    : "В начале латиница или цифра, далее также точка, дефис и подчёркивание.";
  byId("server-name").value = server?.name || "";
  byId("server-url").value = server?.url || "";
  byId("username").value = server?.username || "";
  byId("password").required = !server;
  byId("password-help").textContent = server?.has_password
    ? "Пароль задан. Для замены введите новый."
    : "";
  byId("vms-build").value = server?.vms_build || "";
  byId("vms-platform").value = server?.vms_platform || "";
  byId("enabled").checked = server?.enabled ?? true;
  byId("read-only").checked = server?.read_only ?? true;
  byId("screenshot-profile").value = server?.screenshot_profile || "dssl_query";
  byId("sdk-help").textContent = server?.has_sdk_password
    ? "Пароль задан. Для замены введите новый."
    : "Необязателен. Используется для операций с учётными данными SDK.";
  byId("ca-help").textContent = server?.has_ca
    ? "Сертификат задан. Для замены вставьте новый PEM."
    : "Если сервер использует внутренний CA, вставьте его сертификат.";
  byId("clear-sdk-label").hidden = !server?.has_sdk_password;
  byId("clear-ca-label").hidden = !server?.has_ca;
  updateClear("sdk-password", "clear-sdk");
  updateClear("ca-pem", "clear-ca");
  for (const input of operationInputs)
    input.checked = server?.operations.includes(input.value) ?? false;
  byId("access-details").open = !server;
  byId("extra-details").open = false;
  for (const input of form.querySelectorAll("input, textarea"))
    input.setCustomValidity("");
  dialog.showModal();
  dialog.querySelector(".dialog-scroll").scrollTop = 0;
  byId("server-name").focus();
}

function httpsOrigin(raw) {
  try {
    if (!/^https:\/\/[^\s/@?#\\]+\/?$/i.test(raw)) return null;
    const url = new URL(raw);
    return url.protocol === "https:" &&
      url.hostname &&
      url.port !== "0" &&
      url.pathname === "/"
      ? url.origin
      : null;
  } catch {
    return null;
  }
}

function readValues() {
  const nameField = byId("server-name");
  const idField = byId("server-id");
  const urlField = byId("server-url");
  const userField = byId("username");
  const name = nameField.value.trim();
  const id = idField.value.trim();
  const url = httpsOrigin(urlField.value.trim());
  const username = userField.value.trim();
  const password = byId("password").value;
  idField.setCustomValidity(
    /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/.test(id)
      ? ""
      : "Проверьте формат идентификатора.",
  );
  nameField.setCustomValidity(name ? "" : "Введите название.");
  userField.setCustomValidity(username ? "" : "Введите логин.");
  urlField.setCustomValidity(
    url ? "" : "Введите адрес HTTPS без учётных данных, пути и параметров.",
  );
  const newOrigin = Boolean(editing && url && url !== editing.url);
  byId("password").setCustomValidity(
    (!editing || newOrigin) && !password.trim()
      ? newOrigin
        ? "Для нового адреса заново укажите пароль VMS."
        : "Введите пароль VMS."
      : "",
  );
  const sdkMissing =
    newOrigin &&
    editing.has_sdk_password &&
    !byId("clear-sdk").checked &&
    !byId("sdk-password").value.trim();
  const caMissing =
    newOrigin &&
    editing.has_ca &&
    !byId("clear-ca").checked &&
    !byId("ca-pem").value.trim();
  if (sdkMissing || caMissing) byId("extra-details").open = true;
  byId("sdk-password").setCustomValidity(
    sdkMissing
      ? "Задайте пароль SDK для нового адреса или отметьте удаление сохранённого пароля."
      : "",
  );
  byId("ca-pem").setCustomValidity(
    caMissing
      ? "Укажите CA для нового адреса или отметьте удаление сохранённого сертификата."
      : "",
  );
  if (!form.reportValidity()) return null;
  const data = {
    name,
    url,
    username,
    enabled: byId("enabled").checked,
    read_only: byId("read-only").checked,
    screenshot_profile: byId("screenshot-profile").value,
    vms_build: byId("vms-build").value.trim() || null,
    vms_platform: byId("vms-platform").value.trim() || null,
  };
  if (!editing) data.id = id;
  if (password.trim()) data.password = password;
  const sdkPassword = byId("sdk-password").value;
  if (byId("clear-sdk").checked) data.sdk_password = "";
  else if (sdkPassword.trim()) data.sdk_password = sdkPassword;
  const ca = byId("ca-pem").value.trim();
  if (byId("clear-ca").checked) data.ca_pem = "";
  else if (ca) data.ca_pem = ca;
  const selections = operationInputs
    .filter((item) => item.checked)
    .map((item) => item.value);
  if (
    !editing ||
    operationInputs.some(
      (item) => editing.operations.includes(item.value) !== item.checked,
    )
  ) {
    data.operations = selections;
  }
  return data;
}

function setSaving(active) {
  saving = active;
  showBusy(byId("save"), active, active ? "Сохранение…" : "Сохранить");
  byId("close").disabled = active;
  byId("cancel").disabled = active;
  dialog.querySelector(".dialog-scroll").inert = active;
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (saving) return;
  const data = readValues();
  if (!data) return;
  const started = session;
  const path = editing
    ? "/api/servers/" + encodeURIComponent(editing.id)
    : "/api/servers";
  const method = editing ? "PATCH" : "POST";
  setSaving(true);
  message("editor-message", "Запись в реестр…");
  try {
    await api(path, method, data);
    if (started !== session) return;
    closeEditor();
  } catch (error) {
    if (started === session) {
      const hint =
        error.status === 0
          ? " Перед повторным сохранением обновите список и проверьте запись."
          : "";
      message("editor-message", error.message + hint, "error");
    }
    return;
  } finally {
    if (started === session) setSaving(false);
  }
  await refresh("Подключение сохранено.");
});

form.addEventListener("input", (event) => {
  event.target.setCustomValidity?.("");
  if (event.target.id === "server-url") {
    for (const id of ["password", "sdk-password", "ca-pem"])
      byId(id).setCustomValidity("");
  }
});
window.addEventListener("pagehide", () => signOut());
byId("clear-sdk").addEventListener("change", () =>
  updateClear("sdk-password", "clear-sdk"),
);
byId("clear-ca").addEventListener("change", () =>
  updateClear("ca-pem", "clear-ca"),
);
byId("logout").addEventListener("click", () => signOut());
byId("refresh").addEventListener("click", () => refresh());
byId("add").addEventListener("click", () => openEditor());
byId("cancel").addEventListener("click", closeEditor);
byId("close").addEventListener("click", closeEditor);
dialog.addEventListener("cancel", (event) => {
  event.preventDefault();
  if (!saving) closeEditor();
});
