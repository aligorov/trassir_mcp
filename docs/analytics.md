# История событий в PostgreSQL

Модуль `events` читает историю одной камеры через представление `trassir_analytics.events_v1` в отдельной PostgreSQL. Администратор включает источник для конкретного узла и сборки VMS. Управляющая БД `trassir_mcp` хранит профиль подключения и разрешения. Проверка выполнена на синтетических данных PostgreSQL 16.11. Совместимость со схемой действующей TRASSIR VMS предстоит подтвердить. [Настройка БД событий в TRASSIR](https://www.dssl.ru/files/trassir/manual/ru/setup-eskuel-v2.html)

## 1. Подготовить базу и роль чтения

Для локального примера администратор создаёт отдельную БД `events_fixture`. В одном кластере можно использовать роль `trassir_mcp`, созданную для реестра. Для отдельного кластера создайте в нём одноимённую роль `LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`. БД, схемой и представлением владеет администратор или специально назначенная роль владельца.

```sql
CREATE DATABASE events_fixture;
```

В `pg_hba.conf` аналитического кластера разместите правило выше общих правил локального доступа и перечитайте конфигурацию PostgreSQL. При разных именах системной и БД-учётной записи укажите административное сопоставление `peer map=…` в `pg_ident.conf`. Приложение получает абсолютный каталог Unix-сокета, порт и имя базы из управляющего реестра. Пароль и переменные окружения для этого подключения не требуются. Используйте каталог сокета, доступный для записи только службе PostgreSQL. [Peer-аутентификация PostgreSQL](https://www.postgresql.org/docs/16/auth-peer.html)

```text
local   events_fixture   trassir_mcp   peer
```

Следующий SQL выполняется **в новой выделенной базе `events_fixture`** её администратором. У читателя должны отсутствовать права `CREATE` и `TEMPORARY` на базу и `CREATE` в любой её схеме. Учитываются права, полученные через `PUBLIC` и членство в ролях.

```sql
REVOKE ALL ON DATABASE events_fixture FROM PUBLIC;
GRANT CONNECT ON DATABASE events_fixture TO trassir_mcp;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
```

## 2. Предоставить стабильное представление

Ниже полностью синтетический источник. DDL предназначен для учебной базы. Для рабочего источника владелец реплики или отдельной витрины сопоставляет поля согласованной схемы и единицы времени с установленной сборкой. Сохраните DDL представления под контролем версий вместе с соответствием полей и одним проверенным контрольным событием.

```sql
CREATE SCHEMA sample_source;
CREATE TABLE sample_source.events (
    server_id     text COLLATE "C" NOT NULL,
    event_id      text COLLATE "C" NOT NULL,
    event_time_us bigint NOT NULL,
    event_type    text NOT NULL,
    channel_guid  text COLLATE "C",
    UNIQUE (server_id, event_time_us, event_id)
);
INSERT INTO sample_source.events VALUES
    ('warehouse', 'a', 100, 'motion', 'cam01'),
    ('warehouse', 'b', 100, 'motion', 'cam01');

CREATE SCHEMA trassir_analytics;
CREATE VIEW trassir_analytics.events_v1 WITH (security_barrier=true) AS
    SELECT server_id, event_id, event_time_us, event_type, channel_guid
    FROM sample_source.events;
GRANT USAGE ON SCHEMA trassir_analytics TO trassir_mcp;
GRANT SELECT ON trassir_analytics.events_v1 TO trassir_mcp;
```

Каждое обращение проверяет, что это обычное представление с пятью указанными колонками и точными типами. Роль `trassir_mcp` должна иметь только необходимые права чтения, без членства в роли владельца схемы или представления. У неё должны отсутствовать права изменения представления, в том числе на уровне отдельных колонок. На исходные таблицы права не выдаются.

`event_time_us` — количество микросекунд Unix UTC. Пара `(event_time_us, event_id)` должна быть уникальной и неизменной в пределах одного узла. Поиск требует `channel_guid` и исключает события без привязки к камере. Права `pg_*` выдаются на узел. **Любой клиент данного stdio-процесса с правом поиска может запросить любой канал узла, который открывает представление.** При разных областях доступа ограничьте строки в самом представлении и изолируйте подключения и процессы соответствующих читателей. [Граница доступа локального процесса](registry.md)

## 3. Включить источник в управляющем реестре

Примените `004` от имени администратора управляющей БД после `001` и `002`. Журнал `003` устанавливается независимо. Команда выполняется из корня проекта. [Миграция профилей аналитики](../migrations/004_analytics_profiles.sql)

```sh
psql -X -v ON_ERROR_STOP=1 -h /tmp -p 5432 -d trassir_mcp -f migrations/004_analytics_profiles.sql
```

Пример предполагает **уже зарегистрированный** узел `warehouse`. Для синтетического примера используется `fixture-build-1`. Для рабочей установки внесите подтверждённую сборку, каталог сокета и порт. `dbname` содержит до 63 символов, начинается с латинской строчной буквы, далее допускаются строчные буквы, цифры и `_`. Для каждого инструмента разрешение вызывающему и включение возможности на узле задаются отдельно. В примере администратор выдаёт все четыре.

```sql
BEGIN;
UPDATE mcp_registry.servers SET vms_build = 'fixture-build-1' WHERE id = 'warehouse';
INSERT INTO mcp_registry.analytics_profiles
    (server_id, module, socket_dir, port, dbname, vms_build, adapter_version, enabled)
VALUES
    ('warehouse', 'events', '/tmp', 5432, 'events_fixture',
     'fixture-build-1', 'events_v1', true);

INSERT INTO mcp_registry.server_capabilities (server_id, operation, enabled)
SELECT 'warehouse', operation, true FROM mcp_registry.operations
WHERE operation IN ('pg_list_tables', 'pg_describe_table', 'pg_query_readonly', 'pg_search_analytics')
ON CONFLICT (server_id, operation) DO UPDATE SET enabled = EXCLUDED.enabled;

INSERT INTO mcp_registry.grants (subject_role, server_id, operation)
SELECT 'trassir_mcp', 'warehouse', operation FROM mcp_registry.operations
WHERE operation IN ('pg_list_tables', 'pg_describe_table', 'pg_query_readonly', 'pg_search_analytics')
ON CONFLICT DO NOTHING;
COMMIT;
```

Если `servers.vms_build` изменится, аналитика узла станет недоступна при следующем чтении политики. Для новой сборки сверьте DDL и результат по контрольному событию, затем обновите `analytics_profiles.vms_build`. Для временного отключения установите `analytics_profiles.enabled=false`.

## 4. Запросить историю

| Инструмент | Аргументы и результат |
|---|---|
| `pg_list_tables` | `{"server_id":"warehouse"}` — показывает `trassir_analytics.events_v1`. |
| `pg_describe_table` | `{"server_id":"warehouse","table":"trassir_analytics.events_v1"}` — возвращает пять колонок, ключ курсора и единицы времени. |
| `pg_query_readonly` | `server_id`, `query_id="events_by_channel"`, объект `query` из примера ниже. SQL задан в приложении. |
| `pg_search_analytics` | `server_id`, `module="events"`, тот же объект `query`. |

Аргументы `pg_search_analytics` для первых двух синтетических событий:

```json
{
  "server_id": "warehouse",
  "module": "events",
  "query": {"channel_guid": "cam01", "from_us": 100, "to_us": 200, "limit": 1}
}
```

Интервал `[from_us, to_us)` охватывает до 31 дня. Страница содержит от 1 до 100 событий, по умолчанию 50. `event_id` и GUID канала занимают до 256 байт, `event_type` — до 1024. Первая страница примера вернёт `a`. Передайте значение `next_cursor` как `query.cursor` при тех же сервере, камере и интервале, чтобы получить `b`. При `next_cursor=null` выборка закончилась. Сортировка идёт по времени и `event_id` в сравнении `COLLATE "C"`. Каждый запрос читает собственный снимок в транзакции `READ ONLY REPEATABLE READ`; добавление или удаление событий между страницами может изменить оставшуюся выдачу. Тайм-аут запроса SQL — 2 секунды, ожидания блокировки — 1 секунда, всего обращения — 5 секунд. [Реализация адаптера](../src/analytics.rs)

## 5. Воспроизвести локальную проверку

На машине с Python 3, OpenSSL и PostgreSQL 16 выполните команды из корня проекта. Для Linux укажите установленный каталог серверных утилит PostgreSQL в `--pg-bin`.

```sh
cargo build --release --locked
python3 tests/stdio_postgres.py --binary target/release/trassir_mcp --pg-bin /opt/homebrew/opt/postgresql@16/bin
```

Сценарий создаёт временные кластеры с приватными Unix-сокетами, синтетические данные и MCP-клиент по stdio. Он проверяет типы представления, поиск, продолжение страницы при совпадении времени, отказ для другого источника или курсора и отзыв доступа при смене сборки. После прогона временные кластеры останавливаются. [Сквозной сценарий](../tests/stdio_postgres.py) · [Проверки профиля и прав SQL](../tests/registry_analytics.sql)
