#!/usr/bin/env bash
set -euo pipefail

ORIG_ARGS=("$@")

# Скрипт установки и обновления TRASSIR MCP из Git-репозитория.
# Поддерживает установку через Docker Compose (рекомендуется) и нативную сборку из исходников.

REPO_URL="${TRASSIR_MCP_REPO:-https://github.com/aligorov/trassir_mcp.git}"
BRANCH="${TRASSIR_MCP_BRANCH:-main}"
INSTALL_DIR="${TRASSIR_MCP_DIR:-}"
MODE="${TRASSIR_MCP_MODE:-auto}" # auto | docker | native
ACTION="install"                # install | update | uninstall
INSTALL_DEPS=false
AUTO_YES=false
PURGE_DATA=false
PRINT_CLI_TOKEN=false
USE_SYSTEMD=false
CREATE_ADMIN=true

ADMIN_PORT="${TRASSIR_ADMIN_PORT:-8765}"
ADMIN_BIND="${TRASSIR_ADMIN_BIND:-0.0.0.0}"
ADMIN_ORIGIN="${TRASSIR_ADMIN_ORIGIN:-}"
MCP_PORT="${TRASSIR_MCP_PORT:-8766}"
MCP_BIND="${TRASSIR_MCP_BIND:-0.0.0.0}"
PORTS_EXPLICIT=false
ADMIN_USER="${TRASSIR_ADMIN_USER:-admin}"
ADMIN_PASS="${TRASSIR_ADMIN_PASSWORD:-}"
ADMIN_ROLE="${TRASSIR_ADMIN_ROLE:-superadmin}"

IMPORT_FILE=""
IMPORT_MODE="merge"
RECREATE_TOKENS=false

PG_SOCKET_DIR="${TRASSIR_PG_SOCKET_DIR:-}"
PG_PORT="${TRASSIR_PG_PORT:-5432}"
NATIVE_PREFIX="${TRASSIR_PREFIX:-/usr/local}"

MIGRATIONS=(
  "001_registry.sql"
  "002_profiles_policy.sql"
  "004_analytics_profiles.sql"
  "005_admin.sql"
  "006_user_management.sql"
  "007_group_management.sql"
  "008_full_capabilities.sql"
  "009_user_audit.sql"
  "010_tokens_admin_telegram.sql"
  "011_config_backup_and_vms_tools.sql"
  "012_poll_cache_and_scheduler.sql"
)

if [[ -t 1 ]]; then
  C_GREEN=$'\033[0;32m'
  C_YELLOW=$'\033[0;33m'
  C_RED=$'\033[0;31m'
  C_BLUE=$'\033[0;34m'
  C_BOLD=$'\033[1m'
  C_RESET=$'\033[0m'
else
  C_GREEN="" C_YELLOW="" C_RED="" C_BLUE="" C_BOLD="" C_RESET=""
fi

info()  { printf '%s[INFO]%s %s\n' "$C_BLUE" "$C_RESET" "$*"; }
ok()    { printf '%s[OK]%s   %s\n' "$C_GREEN" "$C_RESET" "$*"; }
warn()  { printf '%s[WARN]%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
die()   { printf '%s[ERR]%s  %s\n' "$C_RED" "$C_RESET" "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Установка, обновление и импорт конфигурации TRASSIR MCP из репозитория.

Использование:
  ./install.sh [опции]
  curl -fsSL https://raw.githubusercontent.com/aligorov/trassir_mcp/main/install.sh | bash -s -- [опции]

Основные опции:
  --repo URL               Git URL репозитория (по умолчанию: https://github.com/aligorov/trassir_mcp.git)
  --branch NAME            Ветка Git (по умолчанию: main)
  --dir PATH               Каталог установки (по умолчанию: /opt/trassir_mcp для root, ~/trassir_mcp иначе)
  --mode auto|docker|native
                           Способ установки: Docker Compose или нативная сборка Rust + PostgreSQL
  --install-deps           Установить недостающие пакеты (git/curl/docker или rust/postgresql)
  --update                 Обновить существующую установку (git pull + пересборка + миграции)
  --uninstall              Остановить и удалить установку (--purge-data удалит и тома PostgreSQL)
  --purge-data             Удалить данные БД при --uninstall (требует осторожности!)

Порты и сеть:
  --admin-port PORT        Порт веб-админки (по умолчанию: 8765)
  --admin-bind IP          IP для публикации веб-админки (по умолчанию: 0.0.0.0; 127.0.0.1 только локально)
  --mcp-port PORT          Порт HTTP MCP / OpenAPI (по умолчанию: 8766)
  --mcp-bind IP            IP для публикации порта HTTP MCP (по умолчанию: 0.0.0.0; 127.0.0.1 только локально)
  --local-only             Опубликовать админку и MCP только на 127.0.0.1

Первый администратор и бэкап настроек:
  --admin-user NAME        Логин суперадмина (по умолчанию: admin)
  --admin-password PASS    Пароль суперадмина (или env TRASSIR_ADMIN_PASSWORD; иначе автогенерация)
  --admin-role ROLE        Роль: superadmin | admin | viewer (по умолчанию: superadmin)
  --no-admin               Не создавать пользователя панели при установке
  --print-cli-token        Выпустить резервный одноразовый CLI-токен панели
  --import FILE            Импортировать сохранённый JSON-бэкап настроек (trassir_mcp.config.v1)
  --import-mode merge|replace
                           Режим импорта настроек (по умолчанию: merge)
  --recreate-tokens        При импорте перевыпустить токены MCP, если экспорт был без секретов

Нативная установка (--mode native):
  --prefix PATH            Префикс установки бинарника (по умолчанию: /usr/local)
  --socket-dir DIR         Каталог Unix-сокета PostgreSQL
  --pg-port PORT           Порт PostgreSQL (по умолчанию: 5432)
  --systemd                Установить и запустить systemd-сервисы на Linux
  -y, --yes                Неинтерактивный режим без подтверждений
  -h, --help               Показать эту справку
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --repo)            REPO_URL="${2:?--repo требует URL}"; shift 2 ;;
    --branch)          BRANCH="${2:?--branch требует имя}"; shift 2 ;;
    --dir)             INSTALL_DIR="${2:?--dir требует путь}"; shift 2 ;;
    --mode)            MODE="${2:?--mode требует auto|docker|native}"; shift 2 ;;
    --install-deps)    INSTALL_DEPS=true; shift ;;
    --update)          ACTION="update"; shift ;;
    --uninstall)       ACTION="uninstall"; shift ;;
    --purge-data)      PURGE_DATA=true; shift ;;
    --admin-port)      ADMIN_PORT="${2:?--admin-port требует порт}"; PORTS_EXPLICIT=true; shift 2 ;;
    --admin-bind)      ADMIN_BIND="${2:?--admin-bind требует IP}"; PORTS_EXPLICIT=true; shift 2 ;;
    --mcp-port)        MCP_PORT="${2:?--mcp-port требует порт}"; PORTS_EXPLICIT=true; shift 2 ;;
    --mcp-bind)        MCP_BIND="${2:?--mcp-bind требует IP}"; PORTS_EXPLICIT=true; shift 2 ;;
    --local-only)      ADMIN_BIND="127.0.0.1"; MCP_BIND="127.0.0.1"; PORTS_EXPLICIT=true; shift ;;
    --admin-user)      ADMIN_USER="${2:?--admin-user требует логин}"; shift 2 ;;
    --admin-password)  ADMIN_PASS="${2:?--admin-password требует пароль}"; shift 2 ;;
    --admin-role)      ADMIN_ROLE="${2:?--admin-role требует роль}"; shift 2 ;;
    --no-admin)        CREATE_ADMIN=false; shift ;;
    --print-cli-token) PRINT_CLI_TOKEN=true; shift ;;
    --import)          IMPORT_FILE="${2:?--import требует путь к файлу}"; shift 2 ;;
    --import-mode)     IMPORT_MODE="${2:?--import-mode требует merge|replace}"; shift 2 ;;
    --recreate-tokens) RECREATE_TOKENS=true; shift ;;
    --prefix)          NATIVE_PREFIX="${2:?--prefix требует путь}"; shift 2 ;;
    --socket-dir)      PG_SOCKET_DIR="${2:?--socket-dir требует путь}"; shift 2 ;;
    --pg-port)         PG_PORT="${2:?--pg-port требует порт}"; shift 2 ;;
    --systemd)         USE_SYSTEMD=true; shift ;;
    -y|--yes)          AUTO_YES=true; shift ;;
    -h|--help)         usage; exit 0 ;;
    *)                 die "Неизвестная опция: $1 (используйте --help)" ;;
  esac
done

case "$MODE" in
  auto|docker|native) ;;
  *) die "Неверный --mode '$MODE': используйте auto, docker или native" ;;
esac

case "$IMPORT_MODE" in
  merge|replace) ;;
  *) die "Неверный --import-mode '$IMPORT_MODE': используйте merge или replace" ;;
esac

if [[ -n "$IMPORT_FILE" && ! -f "$IMPORT_FILE" ]]; then
  die "Файл импорта настроек не найден: $IMPORT_FILE"
fi
if [[ -n "$IMPORT_FILE" ]]; then
  IMPORT_FILE="$(cd "$(dirname "$IMPORT_FILE")" && pwd)/$(basename "$IMPORT_FILE")"
fi

if ! [[ "$ADMIN_PORT" =~ ^[0-9]+$ ]] || (( ADMIN_PORT < 1 || ADMIN_PORT > 65535 )); then
  die "Некорректный --admin-port: $ADMIN_PORT"
fi
if ! [[ "$MCP_PORT" =~ ^[0-9]+$ ]] || (( MCP_PORT < 1 || MCP_PORT > 65535 )); then
  die "Некорректный --mcp-port: $MCP_PORT"
fi

run_priv() {
  if [[ "$(id -u)" -eq 0 ]]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo "$@"
  else
    die "Требуются права root (или sudo) для выполнения: $*"
  fi
}

detect_os() {
  OS_NAME="$(uname -s)"
  PKG_MGR="none"
  if [[ "$OS_NAME" == "Darwin" ]]; then
    if command -v brew >/dev/null 2>&1; then PKG_MGR="brew"; fi
  elif [[ -f /etc/os-release ]]; then
    if command -v apt-get >/dev/null 2>&1; then PKG_MGR="apt"
    elif command -v dnf >/dev/null 2>&1; then PKG_MGR="dnf"
    elif command -v yum >/dev/null 2>&1; then PKG_MGR="yum"
    elif command -v apk >/dev/null 2>&1; then PKG_MGR="apk"
    fi
  fi
}

default_install_dir() {
  if [[ -n "$INSTALL_DIR" ]]; then
    return
  fi
  if [[ "$(id -u)" -eq 0 ]]; then
    INSTALL_DIR="/opt/trassir_mcp"
  else
    INSTALL_DIR="${HOME}/trassir_mcp"
  fi
}

is_repo_root() {
  local dir="$1"
  [[ -f "$dir/Cargo.toml" && -f "$dir/compose.yaml" && -d "$dir/migrations" ]]
}

resolve_repo() {
  local script_src="${BASH_SOURCE[0]:-}"
  local script_dir=""
  local remote_pipe=false
  if [[ -n "$script_src" && -e "$script_src" ]]; then
    script_dir="$(cd "$(dirname "$script_src")" && pwd)"
  fi

  if [[ -n "$INSTALL_DIR" ]] && is_repo_root "$INSTALL_DIR"; then
    REPO_DIR="$INSTALL_DIR"
    info "Используется каталог репозитория: $REPO_DIR"
  elif [[ -n "$script_dir" ]] && is_repo_root "$script_dir"; then
    REPO_DIR="$script_dir"
    info "Обнаружен локальный репозиторий: $REPO_DIR"
  elif is_repo_root "$(pwd)"; then
    REPO_DIR="$(pwd)"
    info "Используется текущий каталог репозитория: $REPO_DIR"
  else
    remote_pipe=true
    default_install_dir
    REPO_DIR="$INSTALL_DIR"
    if [[ "$ACTION" == "uninstall" && ! -d "$REPO_DIR" ]]; then
      die "Каталог установки '$REPO_DIR' не найден."
    fi
    if [[ ! -d "$REPO_DIR/.git" ]]; then
      if [[ -z "$REPO_URL" ]]; then
        if [[ "$AUTO_YES" == false && -r /dev/tty ]]; then
          printf "Введите URL Git-репозитория trassir_mcp: " >/dev/tty
          IFS= read -r REPO_URL </dev/tty
        fi
        [[ -n "$REPO_URL" ]] || die "Запуск вне клона репозитория: передайте --repo <GIT_URL> или задайте TRASSIR_MCP_REPO."
      fi
      command -v git >/dev/null 2>&1 || {
        if [[ "$INSTALL_DEPS" == true ]]; then
          install_base_git_curl
        else
          die "Не установлен git. Установите git или добавьте --install-deps."
        fi
      }
      info "Клонирование репозитория $REPO_URL (ветка $BRANCH) в $REPO_DIR..."
      mkdir -p "$(dirname "$REPO_DIR")"
      git clone --branch "$BRANCH" --single-branch "$REPO_URL" "$REPO_DIR"
      ok "Репозиторий склонирован в $REPO_DIR"
      return
    fi
  fi

  if [[ "$ACTION" == "update" || ( "$ACTION" == "install" && "$remote_pipe" == true ) ]]; then
    if [[ -d "$REPO_DIR/.git" ]] && command -v git >/dev/null 2>&1; then
      local git_base=(git -c "safe.directory=$REPO_DIR" -c core.fileMode=false -C "$REPO_DIR")
      local remote_url
      if ! remote_url="$("${git_base[@]}" remote get-url origin 2>&1)"; then
        warn "Не удалось проверить remote 'origin' ($remote_url) — пропускаем git pull и собираем из локальных файлов."
      elif [[ -n "$("${git_base[@]}" status --porcelain --untracked-files=no)" ]]; then
        warn "В $REPO_DIR есть незафиксированные изменения отслеживаемых файлов — пропускаем git pull и собираем из локального кода."
        "${git_base[@]}" status --short --untracked-files=no >&2 || true
      else
        info "Обновление репозитория в $REPO_DIR (ветка $BRANCH)..."
        local before_rev after_rev
        before_rev="$("${git_base[@]}" rev-parse HEAD 2>/dev/null || true)"
        "${git_base[@]}" fetch --prune origin "$BRANCH"
        if ! "${git_base[@]}" checkout "$BRANCH" 2>/dev/null; then
          "${git_base[@]}" checkout -B "$BRANCH" FETCH_HEAD
        fi
        if ! "${git_base[@]}" pull --ff-only origin "$BRANCH"; then
          die "Не удалось выполнить fast-forward обновление ветки '$BRANCH' (ветки разошлись или есть локальные коммиты)."
        fi
        after_rev="$("${git_base[@]}" rev-parse HEAD 2>/dev/null || true)"
        ok "Исходный код обновлён (${after_rev:0:7})"
        if [[ -n "$before_rev" && -n "$after_rev" && "$before_rev" != "$after_rev" \
              && "${TRASSIR_MCP_REEXEC:-0}" != "1" && -f "$REPO_DIR/install.sh" ]]; then
          info "Обновлён install.sh в Git — перезапуск обновлённого скрипта..."
          export TRASSIR_MCP_REEXEC=1
          exec bash "$REPO_DIR/install.sh" ${ORIG_ARGS[@]+"${ORIG_ARGS[@]}"}
        fi
      fi
    else
      warn "$REPO_DIR не является git-репозиторием — пропускаем git pull"
    fi
  fi
}

install_base_git_curl() {
  case "$PKG_MGR" in
    apt)  run_priv apt-get update && run_priv apt-get install -y git curl ca-certificates openssl ;;
    dnf)  run_priv dnf install -y git curl ca-certificates openssl ;;
    yum)  run_priv yum install -y git curl ca-certificates openssl ;;
    apk)  run_priv apk add --no-cache git curl ca-certificates openssl bash ;;
    brew) brew install git curl openssl ;;
    *)    die "Не удалось определить пакетный менеджер для автоустановки git/curl." ;;
  esac
}

install_docker_deps() {
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
    return
  fi
  info "Установка Docker и Docker Compose..."
  case "$PKG_MGR" in
    apt)
      run_priv apt-get update
      run_priv apt-get install -y ca-certificates curl git docker.io
      if ! docker compose version >/dev/null 2>&1; then
        run_priv apt-get install -y docker-compose-v2 2>/dev/null \
          || run_priv apt-get install -y docker-compose-plugin 2>/dev/null \
          || warn "Не найден пакет docker-compose plugin; возможно понадобится установка Docker CE с get.docker.com"
      fi
      run_priv systemctl enable --now docker >/dev/null 2>&1 || true
      ;;
    dnf)
      run_priv dnf install -y ca-certificates curl git docker docker-compose-plugin || true
      run_priv systemctl enable --now docker >/dev/null 2>&1 || true
      ;;
    brew)
      brew install --cask docker
      warn "Запустите Docker Desktop вручную перед продолжением."
      ;;
    *)
      die "Автоустановка Docker не поддерживается для этой ОС. Установите Docker + Docker Compose вручную."
      ;;
  esac
}

install_native_deps() {
  info "Проверка и установка зависимостей для нативной сборки (PostgreSQL, OpenSSL, Rust)..."
  case "$PKG_MGR" in
    apt)
      run_priv apt-get update
      run_priv apt-get install -y git curl ca-certificates build-essential pkg-config libssl-dev postgresql postgresql-client openssl
      ;;
    dnf)
      run_priv dnf install -y git curl ca-certificates gcc gcc-c++ make pkgconfig openssl-devel postgresql-server postgresql openssl
      ;;
    brew)
      brew install git curl openssl@3 postgresql@16 rustup || true
      ;;
    *)
      die "Автоустановка нативных зависимостей не поддерживается для этой ОС."
      ;;
  esac
  if ! command -v cargo >/dev/null 2>&1; then
    info "Установка Rust toolchain через rustup..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
    # shellcheck source=/dev/null
    source "$HOME/.cargo/env"
  fi
}

choose_mode() {
  if [[ "$MODE" != "auto" ]]; then
    return
  fi
  if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    MODE="docker"
  elif [[ "$INSTALL_DEPS" == true && "$OS_NAME" == "Linux" ]]; then
    MODE="docker"
  elif command -v cargo >/dev/null 2>&1 && command -v psql >/dev/null 2>&1; then
    MODE="native"
  else
    die "Не найден запущенный Docker Compose или связка Cargo + PostgreSQL. Повторите с --install-deps (для установки Docker) или выберите --mode native."
  fi
  info "Выбран режим: $MODE"
}

gen_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 18 | tr -d '/+=' | head -c 20
  else
    LC_ALL=C tr -dc 'A-Za-z0-9!@#%^&*_' </dev/urandom | head -c 20 || echo "TrassirAdmin!2026"
  fi
}

resolve_admin_password() {
  GENERATED_PASS=""
  if [[ "$CREATE_ADMIN" == false ]]; then
    return
  fi
  if [[ -n "$ADMIN_PASS" ]]; then
    (( ${#ADMIN_PASS} >= 8 )) || die "Пароль администратора должен быть минимум 8 символов."
    return
  fi
  if [[ "$ACTION" == "update" ]]; then
    CREATE_ADMIN=false
    return
  fi
  if [[ "$AUTO_YES" == false && -r /dev/tty ]]; then
    printf "Введите пароль для администратора '%s' (Enter — сгенерировать автоматически): " "$ADMIN_USER" >/dev/tty
    IFS= read -rs ADMIN_PASS </dev/tty || true
    printf '\n' >/dev/tty
  fi
  if [[ -z "$ADMIN_PASS" ]]; then
    ADMIN_PASS="$(gen_password)"
    GENERATED_PASS="$ADMIN_PASS"
  fi
  (( ${#ADMIN_PASS} >= 8 )) || die "Пароль администратора должен быть минимум 8 символов."
}

write_compose_env() {
  local env_file="$REPO_DIR/.env"
  local effective_origin="${ADMIN_ORIGIN:-http://127.0.0.1:${ADMIN_PORT}}"
  cat > "$env_file" <<EOF
COMPOSE_PROJECT_NAME=trassir_mcp
TRASSIR_ADMIN_BIND=${ADMIN_BIND}
TRASSIR_ADMIN_PORT=${ADMIN_PORT}
TRASSIR_ADMIN_ORIGIN=${effective_origin}
TRASSIR_MCP_BIND=${MCP_BIND}
TRASSIR_MCP_PORT=${MCP_PORT}
EOF
  chmod 0644 "$env_file"
}

compose() {
  docker compose --project-directory "$REPO_DIR" -f "$REPO_DIR/compose.yaml" "$@"
}

install_docker() {
  if [[ "$INSTALL_DEPS" == true ]]; then
    install_docker_deps
  fi
  command -v docker >/dev/null 2>&1 || die "Не найден docker. Установите Docker или используйте --install-deps."
  docker compose version >/dev/null 2>&1 || die "Не найден плагин docker compose."
  docker info >/dev/null 2>&1 || die "Демон Docker не запущен. Запустите Docker и повторите попытку."

  if [[ ! -f "$REPO_DIR/.env" || "$PORTS_EXPLICIT" == true ]] \
     || ! grep -q '^TRASSIR_ADMIN_BIND=' "$REPO_DIR/.env"; then
    if [[ -f "$REPO_DIR/.env" && "$PORTS_EXPLICIT" == false ]]; then
      local cur_ab cur_ap cur_ao cur_mb cur_mp
      cur_ab="$(grep '^TRASSIR_ADMIN_BIND=' "$REPO_DIR/.env" | cut -d= -f2- || true)"
      cur_ap="$(grep '^TRASSIR_ADMIN_PORT=' "$REPO_DIR/.env" | cut -d= -f2- || true)"
      cur_ao="$(grep '^TRASSIR_ADMIN_ORIGIN=' "$REPO_DIR/.env" | cut -d= -f2- || true)"
      cur_mb="$(grep '^TRASSIR_MCP_BIND=' "$REPO_DIR/.env" | cut -d= -f2- || true)"
      cur_mp="$(grep '^TRASSIR_MCP_PORT=' "$REPO_DIR/.env" | cut -d= -f2- || true)"
      [[ -n "$cur_ab" ]] && ADMIN_BIND="$cur_ab"
      [[ "$cur_ap" =~ ^[0-9]+$ ]] && ADMIN_PORT="$cur_ap"
      [[ -n "$cur_ao" ]] && ADMIN_ORIGIN="$cur_ao"
      [[ -n "$cur_mb" ]] && MCP_BIND="$cur_mb"
      [[ "$cur_mp" =~ ^[0-9]+$ ]] && MCP_PORT="$cur_mp"
    fi
    write_compose_env
  fi

  info "Сборка образов Docker (db, admin, mcp-http)..."
  compose build db admin mcp-http

  info "Запуск контейнеров и ожидание готовности PostgreSQL и миграций..."
  local up_args=(up -d --wait)
  if [[ "$ACTION" == "update" ]]; then
    up_args+=(--force-recreate)
  fi
  compose "${up_args[@]}" db admin mcp-http

  if [[ "$CREATE_ADMIN" == true ]]; then
    info "Настройка учётной записи администратора '$ADMIN_USER' ($ADMIN_ROLE)..."
    compose exec -T -e TRASSIR_SETUP_PASS="$ADMIN_PASS" admin \
      trassir_mcp admin user --socket-dir /var/run/postgresql \
      --username "$ADMIN_USER" --password-env TRASSIR_SETUP_PASS --role "$ADMIN_ROLE"
    ok "Администратор '$ADMIN_USER' настроен"
  fi

  if [[ -n "$IMPORT_FILE" ]]; then
    info "Импорт настроек из '$IMPORT_FILE' (режим: $IMPORT_MODE)..."
    local import_args=(admin import --socket-dir /var/run/postgresql --mode "$IMPORT_MODE")
    if [[ "$RECREATE_TOKENS" == true ]]; then
      import_args+=(--recreate-tokens)
    fi
    compose exec -T admin trassir_mcp "${import_args[@]}" < "$IMPORT_FILE"
    ok "Конфигурация импортирована"
  fi

  CLI_BACKUP_TOKEN=""
  if [[ "$PRINT_CLI_TOKEN" == true ]]; then
    CLI_BACKUP_TOKEN="$(compose exec -T admin trassir_mcp admin token --socket-dir /var/run/postgresql)"
  fi

  verify_http
  print_summary "docker"
}

find_pg_bin() {
  if command -v initdb >/dev/null 2>&1 && command -v pg_ctl >/dev/null 2>&1; then
    dirname "$(command -v initdb)"
    return
  fi
  for dir in /opt/homebrew/opt/postgresql@16/bin /usr/local/opt/postgresql@16/bin /usr/lib/postgresql/*/bin /usr/pgsql-*/bin; do
    if [[ -x "$dir/initdb" ]]; then
      echo "$dir"
      return
    fi
  done
  echo ""
}

ensure_pg_hba_peer() {
  local pg_sock="$1"
  local pg_owner="$2"
  local hba_file
  hba_file="$(run_as_pg_owner "$pg_owner" psql -X -At -h "$pg_sock" -p "$PG_PORT" -U "$pg_owner" -d postgres -c 'SHOW hba_file;' 2>/dev/null || true)"
  if [[ -z "$hba_file" || ! -f "$hba_file" ]]; then
    return
  fi
  if ! grep -Eq '^[[:space:]]*local[[:space:]]+trassir_mcp[[:space:]]+trassir_admin[[:space:]]+peer' "$hba_file"; then
    info "Добавление peer-правил в $hba_file (резервная копия ${hba_file}.bak)..."
    run_priv cp -p "$hba_file" "${hba_file}.bak"
    local tmp_hba
    tmp_hba="$(mktemp)"
    {
      echo "local   trassir_mcp     trassir_admin                           peer"
      echo "local   trassir_mcp     trassir_mcp                             peer"
      cat "$hba_file"
    } > "$tmp_hba"
    run_priv install -m 0640 "$tmp_hba" "$hba_file"
    rm -f "$tmp_hba"
    run_as_pg_owner "$pg_owner" psql -X -q -h "$pg_sock" -p "$PG_PORT" -U "$pg_owner" -d postgres -c 'SELECT pg_reload_conf();' >/dev/null || true
    ok "Обновлён $hba_file для peer-аутентификации trassir_mcp / trassir_admin"
  fi
}

ensure_system_users_linux() {
  if ! id trassir_mcp >/dev/null 2>&1; then
    info "Создание системного пользователя trassir_mcp..."
    run_priv useradd --system --no-create-home --shell /usr/sbin/nologin trassir_mcp 2>/dev/null \
      || run_priv adduser --system --no-create-home trassir_mcp
  fi
  if ! id trassir_admin >/dev/null 2>&1; then
    info "Создание системного пользователя trassir_admin..."
    run_priv useradd --system --no-create-home --shell /usr/sbin/nologin trassir_admin 2>/dev/null \
      || run_priv adduser --system --no-create-home trassir_admin
  fi
}

apply_native_migrations() {
  local pg_sock="$1"
  local pg_user="${2:-postgres}"
  local psql_base=(psql -X -q -v ON_ERROR_STOP=1 -h "$pg_sock" -p "$PG_PORT" -U "$pg_user")

  info "Проверка ролей, БД и миграций PostgreSQL (сокет: $pg_sock, порт: $PG_PORT)..."
  run_as_pg_owner "$pg_user" "${psql_base[@]}" -d postgres -f "$REPO_DIR/docker/bootstrap.sql"

  local mig path digest stored tmp_sql
  tmp_sql="$(mktemp /tmp/trassir-mig.XXXXXX.sql)"

  for mig in "${MIGRATIONS[@]}"; do
    path="$REPO_DIR/migrations/$mig"
    digest="$(sha256_file "$path")"
    stored="$(run_as_pg_owner "$pg_user" "${psql_base[@]}" -d trassir_mcp -At -v filename="$mig" -c \
      "SELECT sha256 FROM trassir_bootstrap.migrations WHERE filename = :'filename';" || true)"
    if [[ "$stored" == "$digest" ]]; then
      continue
    fi
    if [[ -n "$stored" ]]; then
      rm -f "$tmp_sql"
      die "Контрольная сумма уже применённой миграции $mig изменилась!"
    fi
    info "Применение миграции $mig..."
    awk '
      /^BEGIN;$/ { starts++ }
      /^COMMIT;$/ { commits++; next }
      commits && NF { exit 1 }
      { print }
      END { if (starts != 1 || commits != 1) exit 1 }
    ' "$path" > "$tmp_sql"
    cat >> "$tmp_sql" <<'SQL'
INSERT INTO trassir_bootstrap.migrations (filename, sha256) VALUES (:'filename', :'digest');
COMMIT;
SQL
    run_as_pg_owner "$pg_user" "${psql_base[@]}" -d trassir_mcp -v filename="$mig" -v digest="$digest" -f "$tmp_sql"
  done
  rm -f "$tmp_sql"
  ok "Все миграции PostgreSQL применены (до ${MIGRATIONS[${#MIGRATIONS[@]}-1]})"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

run_as_pg_owner() {
  local owner="$1"
  shift
  if [[ "$owner" == "$(id -un)" ]]; then
    "$@"
  elif command -v sudo >/dev/null 2>&1; then
    sudo -u "$owner" "$@"
  elif [[ "$(id -u)" -eq 0 ]] && command -v su >/dev/null 2>&1; then
    local sh_bin="/bin/sh"
    command -v bash >/dev/null 2>&1 && sh_bin="$(command -v bash)"
    su -s "$sh_bin" "$owner" -c "$(printf '%q ' "$@")"
  else
    "$@"
  fi
}

install_systemd_units() {
  local bin_path="$1"
  local sock_dir="$2"
  [[ "$OS_NAME" == "Linux" ]] || { warn "--systemd поддерживается только на Linux"; return; }
  command -v systemctl >/dev/null 2>&1 || { warn "systemctl не найден, пропускаем установку systemd"; return; }

  info "Установка systemd-юнитов trassir-mcp-admin и trassir-mcp-http..."
  run_priv tee /etc/systemd/system/trassir-mcp-admin.service >/dev/null <<EOF
[Unit]
Description=TRASSIR MCP Admin Panel
After=network.target postgresql.service
Requires=postgresql.service

[Service]
Type=simple
User=trassir_admin
ExecStart=${bin_path} admin serve --socket-dir ${sock_dir} --port ${PG_PORT} --listen ${ADMIN_BIND}:${ADMIN_PORT} --origin http://127.0.0.1:${ADMIN_PORT} --allow-any-host
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

  run_priv tee /etc/systemd/system/trassir-mcp-http.service >/dev/null <<EOF
[Unit]
Description=TRASSIR MCP HTTP & OpenAPI Gateway
After=network.target postgresql.service
Requires=postgresql.service

[Service]
Type=simple
User=trassir_mcp
ExecStart=${bin_path} serve --socket-dir ${sock_dir} --port ${PG_PORT} --listen ${MCP_BIND}:${MCP_PORT} --allow-any-host
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

  run_priv systemctl daemon-reload
  run_priv systemctl enable trassir-mcp-admin.service trassir-mcp-http.service
  run_priv systemctl restart trassir-mcp-admin.service trassir-mcp-http.service
  ok "Systemd-сервисы перезапущены"
}

install_native() {
  if [[ "$INSTALL_DEPS" == true ]]; then
    install_native_deps
  fi
  command -v cargo >/dev/null 2>&1 || die "Не найден cargo (Rust). Установите Rust или добавьте --install-deps."
  command -v psql >/dev/null 2>&1 || die "Не найден psql (PostgreSQL client). Установите PostgreSQL или добавьте --install-deps."

  info "Сборка релиза TRASSIR MCP (cargo build --release --locked)..."
  (cd "$REPO_DIR" && cargo build --release --locked)
  local built_bin="$REPO_DIR/target/release/trassir_mcp"
  [[ -x "$built_bin" ]] || die "Бинарник не собран: $built_bin"

  local target_bin="${NATIVE_PREFIX%/}/bin/trassir_mcp"
  if [[ -w "$(dirname "$target_bin")" || "$(id -u)" -eq 0 ]]; then
    install -d -m 0755 "$(dirname "$target_bin")"
    install -m 0755 "$built_bin" "$target_bin"
  else
    run_priv install -d -m 0755 "$(dirname "$target_bin")"
    run_priv install -m 0755 "$built_bin" "$target_bin"
  fi
  ok "Бинарник установлен: $target_bin"

  if [[ "$OS_NAME" == "Linux" ]]; then
    ensure_system_users_linux
    if [[ -z "$PG_SOCKET_DIR" ]]; then
      PG_SOCKET_DIR="/var/run/postgresql"
    fi
    local pg_owner="postgres"
    if ! id postgres >/dev/null 2>&1; then pg_owner="$(id -un)"; fi
    apply_native_migrations "$PG_SOCKET_DIR" "$pg_owner"
    ensure_pg_hba_peer "$PG_SOCKET_DIR" "$pg_owner"
  else
    if [[ -z "$PG_SOCKET_DIR" ]]; then
      PG_SOCKET_DIR="/tmp"
    fi
    apply_native_migrations "$PG_SOCKET_DIR" "$(id -un)"
  fi

  if [[ "$CREATE_ADMIN" == true ]]; then
    local admin_runner=("$target_bin" admin user --socket-dir "$PG_SOCKET_DIR" --port "$PG_PORT" --username "$ADMIN_USER" --password-env TRASSIR_SETUP_PASS --role "$ADMIN_ROLE")
    if [[ "$OS_NAME" == "Linux" && "$(id -u)" -eq 0 ]]; then
      TRASSIR_SETUP_PASS="$ADMIN_PASS" run_as_pg_owner trassir_admin env TRASSIR_SETUP_PASS="$ADMIN_PASS" "${admin_runner[@]}"
    else
      TRASSIR_SETUP_PASS="$ADMIN_PASS" "${admin_runner[@]}"
    fi
    ok "Администратор '$ADMIN_USER' настроен"
  fi

  if [[ -n "$IMPORT_FILE" ]]; then
    local import_args=("$target_bin" admin import --socket-dir "$PG_SOCKET_DIR" --port "$PG_PORT" --mode "$IMPORT_MODE")
    [[ "$RECREATE_TOKENS" == true ]] && import_args+=(--recreate-tokens)
    if [[ "$OS_NAME" == "Linux" && "$(id -u)" -eq 0 ]]; then
      run_as_pg_owner trassir_admin "${import_args[@]}" < "$IMPORT_FILE"
    else
      "${import_args[@]}" < "$IMPORT_FILE"
    fi
    ok "Конфигурация импортирована"
  fi

  if [[ "$USE_SYSTEMD" == true ]]; then
    install_systemd_units "$target_bin" "$PG_SOCKET_DIR"
    verify_http
  elif [[ "$ACTION" == "update" && "$OS_NAME" == "Linux" ]] && command -v systemctl >/dev/null 2>&1; then
    local restarted_any=false
    for unit in trassir-mcp-admin.service trassir-mcp-http.service; do
      if [[ -f "/etc/systemd/system/$unit" ]] || systemctl cat "$unit" >/dev/null 2>&1; then
        info "Перезапуск systemd-сервиса $unit..."
        run_priv systemctl restart "$unit"
        restarted_any=true
      fi
    done
    if [[ "$restarted_any" == true ]]; then
      verify_http
    fi
  fi

  print_summary "native" "$target_bin"
}

verify_http() {
  if ! command -v curl >/dev/null 2>&1; then
    return
  fi
  local i
  for i in {1..15}; do
    if curl -fsS "http://127.0.0.1:${MCP_PORT}/healthz" >/dev/null 2>&1; then
      ok "HTTP MCP шлюз отвечает на http://127.0.0.1:${MCP_PORT}/healthz"
      break
    fi
    sleep 1
  done
  if curl -fsS "http://127.0.0.1:${ADMIN_PORT}/" >/dev/null 2>&1; then
    ok "Веб-админка отвечает на http://127.0.0.1:${ADMIN_PORT}/"
  fi
}

uninstall_all() {
  if [[ "$MODE" == "docker" || -f "$REPO_DIR/.env" ]] && command -v docker >/dev/null 2>&1 && compose ps -q 2>/dev/null | grep -q .; then
    info "Остановка и удаление Docker-контейнеров trassir_mcp..."
    if [[ "$PURGE_DATA" == true ]]; then
      compose down -v
      ok "Контейнеры и тома pg-data/pg-socket удалены."
    else
      compose down
      ok "Контейнеры остановлены. Данные PostgreSQL сохранены в томе pg-data."
    fi
    return
  fi

  if [[ "$OS_NAME" == "Linux" ]] && command -v systemctl >/dev/null 2>&1; then
    for unit in trassir-mcp-admin.service trassir-mcp-http.service; do
      if systemctl list-unit-files "$unit" >/dev/null 2>&1; then
        run_priv systemctl disable --now "$unit" || true
        run_priv rm -f "/etc/systemd/system/$unit"
      fi
    done
    run_priv systemctl daemon-reload || true
  fi
  ok "Сервисы остановлены."
}

detect_host_ip() {
  local ip=""
  if command -v ip >/dev/null 2>&1; then
    ip="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' | head -n1 || true)"
  fi
  if [[ -z "$ip" ]] && command -v hostname >/dev/null 2>&1; then
    ip="$(hostname -I 2>/dev/null | awk '{print $1}' || true)"
  fi
  if [[ -z "$ip" ]]; then
    ip="127.0.0.1"
  fi
  echo "$ip"
}

print_summary() {
  local deployed_mode="$1"
  local bin_path="${2:-}"
  local host_ip admin_host mcp_host
  host_ip="$(detect_host_ip)"
  admin_host="$([[ "$ADMIN_BIND" == "0.0.0.0" ]] && echo "$host_ip" || echo "$ADMIN_BIND")"
  mcp_host="$([[ "$MCP_BIND" == "0.0.0.0" ]] && echo "$host_ip" || echo "$MCP_BIND")"

  printf '\n%s============================================================%s\n' "$C_GREEN" "$C_RESET"
  printf '%sTRASSIR MCP успешно %s (%s)%s\n' "$C_BOLD" "$([[ "$ACTION" == "update" ]] && echo "обновлён" || echo "установлен")" "$deployed_mode" "$C_RESET"
  printf 'Каталог:       %s\n' "$REPO_DIR"
  if [[ -d "$REPO_DIR/.git" ]] && command -v git >/dev/null 2>&1; then
    local cur_rev
    cur_rev="$(git -c "safe.directory=$REPO_DIR" -C "$REPO_DIR" rev-parse --short HEAD 2>/dev/null || true)"
    [[ -n "$cur_rev" ]] && printf 'Версия (Git):  %s\n' "$cur_rev"
  fi
  printf 'Веб-админка:   http://%s:%s/\n' "$admin_host" "$ADMIN_PORT"
  printf 'HTTP MCP:      http://%s:%s/mcp\n' "$mcp_host" "$MCP_PORT"
  printf 'OpenAPI (RU):  http://%s:%s/openapi.json\n' "$mcp_host" "$MCP_PORT"
  if [[ "$CREATE_ADMIN" == true ]]; then
    printf 'Логин админа:  %s (%s)\n' "$ADMIN_USER" "$ADMIN_ROLE"
    if [[ -n "$GENERATED_PASS" ]]; then
      printf 'Пароль админа: %s%s%s (сгенерирован, сохраните!)\n' "$C_YELLOW" "$GENERATED_PASS" "$C_RESET"
    fi
  fi
  if [[ -n "${CLI_BACKUP_TOKEN:-}" ]]; then
    printf 'CLI-токен:     %s\n' "$CLI_BACKUP_TOKEN"
  fi
  if [[ "$OS_NAME" == "Linux" ]] && command -v ufw >/dev/null 2>&1; then
    if ufw status 2>/dev/null | grep -qi 'Status: active'; then
      warn "Обнаружен активный UFW. Если порты недоступны из сети, откройте: ufw allow ${ADMIN_PORT}/tcp && ufw allow ${MCP_PORT}/tcp"
    fi
  fi
  if [[ "$deployed_mode" == "docker" ]]; then
    cat <<EOF

Полезные команды:
  Экспорт настроек:  docker compose -f "${REPO_DIR}/compose.yaml" exec -T admin trassir_mcp admin export --socket-dir /var/run/postgresql --include-secrets > trassir-backup.json
  Обновление:        ${REPO_DIR}/install.sh --dir "${REPO_DIR}" --update
  Статус:            docker compose -f "${REPO_DIR}/compose.yaml" ps
  Подключение stdio: docker compose -f "${REPO_DIR}/compose.yaml" run --rm --no-deps -T mcp --token tmcp_...
EOF
  else
    cat <<EOF

Бинарник: ${bin_path}
Запуск админки:  ${bin_path} admin serve --socket-dir ${PG_SOCKET_DIR} --port ${PG_PORT} --listen ${ADMIN_BIND}:${ADMIN_PORT} --origin http://127.0.0.1:${ADMIN_PORT} --allow-any-host
Запуск HTTP MCP: ${bin_path} serve --socket-dir ${PG_SOCKET_DIR} --port ${PG_PORT} --listen ${MCP_BIND}:${MCP_PORT} --allow-any-host
EOF
  fi
  printf '%s============================================================%s\n' "$C_GREEN" "$C_RESET"
}

main() {
  detect_os
  resolve_repo
  choose_mode
  if [[ "$ACTION" == "uninstall" ]]; then
    uninstall_all
    exit 0
  fi
  resolve_admin_password
  if [[ "$MODE" == "docker" ]]; then
    install_docker
  else
    install_native
  fi
}

main
