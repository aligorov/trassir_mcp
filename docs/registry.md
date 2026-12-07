# Реестр серверов TRASSIR в PostgreSQL

Реестр хранит адреса VMS, учётные данные, доверенные сертификаты, режим узла, профиль скриншота и уровень журналирования. Для него нужна отдельная база `trassir_mcp`. Внутренняя БД событий TRASSIR имеет другое назначение.

## Создание

Создайте системную учётную запись `trassir_mcp` для процесса MCP. В PostgreSQL от имени администратора кластера выполните две команды по отдельности. Владельцем базы остаётся администратор.

```sql
CREATE ROLE trassir_mcp LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
    NOINHERIT NOREPLICATION NOBYPASSRLS;
CREATE DATABASE trassir_mcp;
```

Примените обе миграции по порядку в новой выделенной базе от имени её администратора. Команды выполняют из каталога проекта, при необходимости добавив `-U` с именем администратора.

```sh
psql -X -v ON_ERROR_STOP=1 -h /tmp -p 5432 -d trassir_mcp -f migrations/001_registry.sql
psql -X -v ON_ERROR_STOP=1 -h /tmp -p 5432 -d trassir_mcp -f migrations/002_profiles_policy.sql
```

Для процесса MCP поместите следующее правило `pg_hba.conf` выше более общих правил локального доступа. После изменения администратор перечитывает конфигурацию PostgreSQL. При разных именах системной и БД-учётной записи используется явно настроенное администратором peer-сопоставление в `pg_ident.conf`.

```text
local   trassir_mcp   trassir_mcp   peer
```

По умолчанию MCP подключается к Unix-сокету `/tmp` на порту `5432`. Аргументы `--socket-dir /absolute/path` и `--port 5432` задают маршрут подключения. На многопользовательском хосте укажите каталог сокетов, в который записывает только служба PostgreSQL. Имя базы и роли фиксированы. Если БД недоступна или миграция отсутствует, чтение реестра завершается ошибкой. Пустой реестр допустим.

## Добавление и отзыв узла

Администратор добавляет узел в `mcp_registry.servers`. Пример SQL с параметрами PostgreSQL для административного клиента с привязкой значений приведён ниже. Передайте в `$1` идентификатор, в `$2` название, в `$3` HTTPS origin сервера, в `$4` логин VMS, в `$5` пароль. Пароль хранится в PostgreSQL в форме, доступной клиенту SDK, поэтому доступ к резервным копиям и журналам запросов следует ограничить правами администратора реестра.

```sql
INSERT INTO mcp_registry.servers (id, name, url, username, password)
VALUES ($1, $2, $3, $4, $5);
```

Дополнительные поля `sdk_password` и `ca_pem` по умолчанию равны `NULL`. `ca_pem` предназначен для доверенного сертификата CA узла в PEM. `read_only` по умолчанию равен `true`. Поле `screenshot_profile` принимает `dssl_query` по умолчанию, а также `legacy_path` или `v2_bearer`. Выберите профиль, подтверждённый для сборки VMS. URL содержит только схему `https`, имя хоста и при необходимости порт.

```sql
UPDATE mcp_registry.servers SET enabled = false WHERE id = 'warehouse';
UPDATE mcp_registry.settings SET log_level = 'warn' WHERE singleton;
```

Сервисная роль читает настройки, эффективные разрешения и представление с учётными данными доступных ей узлов. Выдача данных через MCP ограничена разрешениями на операцию. Изменяет реестр администратор. Каждый клиент, подключённый к процессу stdio, получает его область доступа. Для разных операторских областей запускайте отдельные экземпляры с изолированными реестрами. Учитывайте доступ системной учётной записи процесса к представлению с секретами.

## Разрешения и профили

Узлам, существовавшим при применении 002, выдаются прежние семь разрешений. Для нового узла задайте право на обнаружение и только нужные операции. Например, для просмотра здоровья и каналов узла `warehouse`:

```sql
INSERT INTO mcp_registry.grants (subject_role, server_id, operation)
VALUES ('trassir_mcp', 'warehouse', 'list_servers'),
       ('trassir_mcp', 'warehouse', 'check_server_health'),
       ('trassir_mcp', 'warehouse', 'list_channels')
ON CONFLICT DO NOTHING;
```

Для доступа ко всему узлу оставьте `resource_guid` и `source_server_guid` пустыми. Для `list_channels` и `get_channel_info` можно выдать право только на камеру. Укажите `resource_guid` и оставьте `source_server_guid` равным SQL `NULL` для локального канала. Для сетевого укажите оба GUID. Удалите уже выданное разрешение на весь узел, если хотите сузить область.

```sql
BEGIN;
DELETE FROM mcp_registry.grants
WHERE subject_role = 'trassir_mcp' AND server_id = 'warehouse'
  AND operation IN ('list_channels', 'get_channel_info') AND resource_guid IS NULL;
INSERT INTO mcp_registry.grants
    (subject_role, server_id, operation, source_server_guid, resource_guid)
VALUES ('trassir_mcp', 'warehouse', 'list_channels', 'SOURCE_GUID', 'CHANNEL_GUID'),
       ('trassir_mcp', 'warehouse', 'get_channel_info', 'SOURCE_GUID', 'CHANNEL_GUID')
ON CONFLICT DO NOTHING;
COMMIT;
```

Профиль операции задаётся в `mcp_registry.server_capabilities`. Строка с `enabled=false` отключает операцию для узла даже при наличии разрешения. Для `settings_get`, `channel_get_settings`, `ip_device_list`, `ip_device_drivers`, `user_list` и `user_get_details` нужны отдельный грант на весь узел и `enabled=true` для каждой операции. Проверяйте эти возможности на конкретной сборке. Поля `vms_build` и `vms_platform` в `mcp_registry.servers` описывают установку. Ревизия меняется в той же транзакции, что и правки настроек. Её показывает `server_reload_config`.

## Обновление существующей установки

1. Сохраните резервную копию управляющей БД. Остановите старые процессы MCP. Старый бинарник не проверяет права на отдельную операцию или камеру.
2. Примените 002 от имени владельца управляющей БД. Запустите новый бинарник и проверьте `list_servers` и контрольные чтения. Сузьте права при необходимости. Для отката на прежний бинарник используйте изолированный реестр с прежней областью чтения.
3. Миграция [003](../migrations/003_operations.sql) предназначена для будущего отдельного исполнителя изменений. Она требует отдельной роли `trassir_mcp_journal` с локальным peer. Текущий MCP работает с 001 и 002 и не открывает соединение с журналом.
4. Для исторического поиска примените [004](../migrations/004_analytics_profiles.sql) после 002. Настройте отдельное представление с разрешёнными данными, права читателя и соответствующий узлу профиль. [Настройка аналитики](analytics.md)

### Потоки событий SDK

У каждой операции `events_poll`, `lpr_events_poll` и `pos_events_poll` собственные грант и строка возможности узла. Они отключены по умолчанию. Для включения операции добавьте грант на весь узел и установите `enabled=true` в `mcp_registry.server_capabilities` под тем же именем. Это разрешает чтение всего соответствующего потока, доступного учётной записи SDK узла. Фильтрация отдельных камер или терминалов на уровне этой политики пока отсутствует. Для AutoTRASSIR и ActivePOS дополнительно нужны установленные модули.

### Журнал будущих изменений

Миграция 003 резервирует допуск к будущей операции в транзакции PostgreSQL. В момент записи допуска команда VMS ещё не отправлена. После неопределённого исхода сверяйте результат, убедившись, что первоначальный исполнитель завершился или утратил возможность отправить команду.

### Пример интерактивной регистрации

Из `psql` под администратором реестра можно передать пароль через скрытый ввод и параметр протокола. В PostgreSQL 16 и новее клиент `psql` поддерживает `\bind`. При наличии Python 3 команда подстановки ниже открывает скрытый ввод в терминале. Параметры запроса передаются отдельно от текста SQL. Порядок заполнения не требует переменных окружения.

```text
\prompt 'ID нового узла: ' node_id
\prompt 'Отображаемое имя: ' node_name
\prompt 'HTTPS origin VMS: ' node_url
\prompt 'Пользователь VMS: ' node_user
\set node_password `python3 -c "import getpass; print(getpass.getpass('Пароль VMS: '))"`
INSERT INTO mcp_registry.servers (id, name, url, username, password) VALUES ($1, $2, $3, $4, $5)
\bind :node_id :node_name :node_url :node_user :node_password
\g
\unset node_password
```

После регистрации предоставьте нужные разрешения по примеру выше.
