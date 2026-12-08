# TRASSIR MCP

MCP-сервер по stdio для чтения нескольких серверов TRASSIR VMS. Управляющая база PostgreSQL хранит узлы, права, учётные данные VMS, доверенные сертификаты, профиль скриншота и уровень логирования. Для запуска нужен Unix-сокет с peer-аутентификацией. Конфигурация приложения поступает из БД, запуск поддерживает пустое окружение.

## Быстрая установка и обновление из репозитория (`install.sh`)

Установка одной командой из GitHub (клонирует `https://github.com/aligorov/trassir_mcp.git` и поднимает Docker-стек):

```sh
curl -fsSL https://raw.githubusercontent.com/aligorov/trassir_mcp/main/install.sh | bash -s -- --install-deps
```

С одновременным импортом сохранённого бэкапа настроек:

```sh
curl -fsSL https://raw.githubusercontent.com/aligorov/trassir_mcp/main/install.sh | bash -s -- --install-deps --import trassir-backup.json
```

Обновление существующей установки (подтягивает `main` и пересобирает без потери базы данных):

```sh
~/trassir_mcp/install.sh --update
# или удалённо:
curl -fsSL https://raw.githubusercontent.com/aligorov/trassir_mcp/main/install.sh | bash -s -- --update
```

Скрипт [install.sh](install.sh) поддерживает локальный запуск (`./install.sh`), режимы `--mode docker` (по умолчанию) и `--mode native` (`cargo build --release --locked` + PostgreSQL + `--systemd`), автоматическое создание первого суперадмина, обновление (`--update`) и удаление (`--uninstall`). Подробнее: `./install.sh --help`.

## Docker и веб-панель

```sh
docker compose build db admin
docker compose up -d --wait db admin
docker compose exec -T admin trassir_mcp admin token --socket-dir /var/run/postgresql
```

Откройте [панель настроек](http://127.0.0.1:8765), введите токен из терминала и нажмите «Добавить сервер». Панель сохраняет адрес HTTPS, учётные данные, сертификат CA и базовые разрешения MCP в PostgreSQL. Проверка подключения обращается к показателям здоровья сохранённого узла. [Инструкция Docker и конфигурация клиента](docs/docker.md)

## Запуск без Docker

1. Соберите бинарник командой `cargo build --release --locked`.
2. Создайте управляющую БД и сервисную роль, примените миграции [001](migrations/001_registry.sql) и [002](migrations/002_profiles_policy.sql), настройте peer, зарегистрируйте узел и выдайте права. [Установка и обновление PostgreSQL](docs/registry.md)
3. Укажите абсолютный путь к бинарнику в настройках MCP-клиента. Пример для этого рабочего каталога и стандартного сокета в `/tmp`:

```json
{
  "mcpServers": {
    "trassir": {
      "command": "/Users/aleksey/Documents/trassir_mcp/target/release/trassir_mcp",
      "args": []
    }
  }
}
```

Для другого каталога сокета или порта укажите аргументы, например `["--socket-dir", "/var/run/postgresql", "--port", "5433"]`. Имя базы и сервисной роли — `trassir_mcp`. Аргументы задают только маршрут к управляющей БД. Конфигурация узлов поступает из PostgreSQL.

Вызовите `list_servers` с аргументами `{}`, затем `check_server_health` или `list_channels` с полученным `server_id`. `get_screenshot` принимает `server_id`, однозначный GUID локального канала и необязательное время кадра. Изображение возвращается нативным блоком MCP с MIME `image/jpeg`. Доступные инструменты зависят от выданных прав и профилей узлов. [Аргументы и форматы ответов](docs/tools.md)

## Как применяются права и настройки

Каждый вызов инструмента загружает согласованный снимок включённых узлов и прав. Новый снимок учитывает отзыв права. Уже допущенный вызов может отправить или завершить запрос после отзыва. При недоступности PostgreSQL операция завершается ошибкой, а запуск процесса — ненулевым кодом. Служебный журнал выводится в stderr. Трассировка HTTP- и SQL-библиотек отфильтрована.

Все клиенты одного процесса stdio получают область доступа доверенной сервисной роли. Роль VMS дополнительно ограничивает каналы и изображения. Для дерева объектов и последних событий используются отдельные учётные данные SDK. Опубликованные операции выполняют чтение. Для будущих операций изменения подготовлена [отдельная схема журнала](migrations/003_operations.sql).

## Проверки

Для тестов HTTP используются локальные TLS-фикстуры. Для сквозной проверки MCP, панели и SQL-миграций нужны Python 3, OpenSSL с поддержкой `req -addext` и серверные утилиты PostgreSQL. Скрипт запускает изолированные временные кластеры на Unix-сокетах и останавливает их после теста.

```sh
cargo fmt --check
cargo check --locked
cargo test --locked
cargo clippy --locked --all-targets -- -D warnings
cargo build --release --locked
python3 tests/stdio_postgres.py --binary target/release/trassir_mcp --pg-bin /opt/homebrew/opt/postgresql@16/bin
```

Проверка на конкретной сборке TRASSIR требует тестового узла. Для приёмки сверяются число доступных каналов, известный GUID камеры, показатели здоровья, кадр за известное время и выбранный формат URL. Опрос событий и PostgreSQL-аналитика проверяются на синтетических данных. Аналитика требует дополнительной миграции 004 и настроенного источника. [Аналитика](docs/analytics.md) · [Совместимость](docs/compatibility.md)

## Руководства

- [Справочник SDK](docs/sdk-reference.md), [Python и рабочие примеры](docs/python-scripting.md), [совместимость и результаты проверок](docs/compatibility.md) и [полный план](docs/plans/2026-12-07-trassir-mcp-full-plan.md).
- [Команды TRASSIR SDK и поддерживаемые способы авторизации](https://www.dssl.ru/files/trassir/manual/ru/sdk-commands.html)
- [Режимы скриншотов по DSSL](https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-screenshot.html) и [примеры прежнего формата URL](https://storage.trassir.com/manual/ru/sdk-examples-screenshot.html)
- [Настройка подключения к штатной БД TRASSIR](https://www.dssl.ru/files/trassir/manual/ru/setup-eskuel-v2.html) и [peer-аутентификация управляющей БД MCP](https://www.postgresql.org/docs/16/auth-peer.html)
- [Встроенные Python-скрипты](https://www.dssl.ru/files/trassir/manual/ru/setup-script-feature.html), [каталог готовых скриптов](https://confluence.trassir.com/pages/viewpage.action?pageId=6130173) и [Python-примеры внешнего клиента SDK](https://www.dssl.ru/files/trassir/manual/ru/sdk-python.html)
