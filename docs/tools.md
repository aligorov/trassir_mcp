# Инструменты TRASSIR MCP

Клиент получает список доступных операций через `tools/list`. Инструмент работы с VMS виден, если разрешён хотя бы на одном узле. `list_servers`, `server_list` и `server_reload_config` доступны при пустом реестре. Сначала вызовите `list_servers` с пустым объектом и возьмите `id` нужного сервера. Перед каждым вызовом MCP читает актуальную конфигурацию PostgreSQL.

| Инструмент | Аргументы | Результат |
| --- | --- | --- |
| `list_servers` | `{}` | Объект `servers` со списком записей в порядке `id`. Поля каждой записи — `id`, `name`, `url`, `read_only`. |
| `check_server_health` | `server_id` | Показатели состояния, которые вернул сервер TRASSIR. |
| `get_objects` | `server_id` | Массив записей объектов SDK. Требуется пароль SDK. |
| `list_channels` | `server_id` | Объект с полями `channels` и `count`. Включает локальные `channels` и сетевые `remote_channels`. Для сетевых каналов сохраняется `server_guid`. |
| `get_channel_info` | `server_id`, `channel_guid`, необязательный `source_server_guid` | Одна запись из `list_channels`, включая поля, предоставленные SDK. Для сетевого канала `source_server_guid` соответствует полю `server_guid`. Отсутствие канала и неоднозначный выбор возвращают ошибку. |
| `get_screenshot` | `server_id`, `channel_guid`, необязательный `timestamp` | JPEG в MCP-блоке `image`. Выберите однозначный локальный канал на указанном узле. Для кадра по времени передайте строку, например `"2025-04-20T18:30:00"`. |
| `get_events` | `server_id`, необязательный `event_type` | Массив последних событий (до 100). Требуется пароль SDK. Фильтр применяется к этому массиву по точному значению поля `type`, например `"Motion Start"`. При повторном чтении события могут совпадать. |
| `server_list` | `{}` | Тот же контракт и разрешение, что у `list_servers`. |
| `server_health` | `server_id` | Тот же контракт и разрешение, что у `check_server_health`. |
| `server_reload_config` | `{}` | Перечитывает управляющий реестр и выдаёт `{"revision": N}`. |
| `channel_list` | `server_id` | Тот же контракт и разрешение, что у `list_channels`. |
| `channel_get_settings` | `server_id`, `channel_guid` | Для однозначного локального канала возвращает `detectors_source_stream` с целым значением и меткой `auto`, `main` либо `sub`. |
| `ip_device_list` | `server_id` | Объекты `IP Device` и непосредственно связанные каналы. Возвращает имена и GUID. Источник — дерево объектов SDK. |
| `ip_device_drivers` | `server_id` | Семейства и протоколы подключения, перечисленные сервером. Выдача включает `families` и `count`. Модели и версии драйверов требуют отдельного контракта. |
| `object_tree` | `server_id`, необязательные `root_guid`, `class`, `max_depth` | Плоские `nodes` со связями и глубиной, `count`, `matched`, `truncated`, `depth_limited`. По умолчанию глубина 8, максимум 32 и до 512 записей в ответе. Разрешение — `get_objects`. |
| `fleet_health_summary` | Необязательный `server_ids` | До 16 результатов с показателями или причиной отказа, счётчики `reachable`, `unavailable`, флаг `truncated_nodes`. Разрешение — `check_server_health` на каждый узел. |
| `fleet_search` | `query`, необязательные `server_ids`, `limit` | Поиск по подстроке GUID или имени камеры, до 100 результатов и ошибки узлов. Разрешение — `list_channels` с той же областью камер. |
| `channel_screenshot` | `server_id`, `channel_guid`, необязательный `timestamp` | Тот же контракт и разрешение, что у `get_screenshot`. |
| `channel_batch_screenshots` | `items` с 1–4 запросами кадра | Нулевой блок — JSON со статусом каждого запроса. Поле `content_index` указывает на блок изображения в массиве `content`. До 8 МиБ исходных изображений на пакет. |
| `settings_get` | `server_id`, `field` из `db_connected`, `server_ok`, `channels_network_online`, `channels_network_total` | `{directory,name,type,value}` с целым `value`. Операция по умолчанию отключена. Для включения нужны отдельный грант и профиль узла. [Поля SDK](https://www.dssl.ru/files/trassir/manual/ru/sdk-settings-health.html) |
| `user_list` | `server_id`, необязательные `after`, `limit` | Идентификаторы и типы учётных записей. Проверяются до 20 веток за вызов, по умолчанию 10. Для следующей страницы передайте `next_after` как `after`. Пустая страница может иметь продолжение. |
| `user_get_details` | `server_id`, `user_id` | Идентификатор, тип `User` или `Group`, отображаемое имя и, если доступен, идентификатор группы пользователя. [Поля SDK](https://www.dssl.ru/files/trassir/manual/ru/sdk-settings-users.html) |
| `events_poll` | `server_id`, необязательный `cursor` | Страница общего журнала SDK с полями `events`, `next_cursor`, `gap_possible`. |
| `lpr_events_poll` | `server_id`, необязательный `cursor` | Страница AutoTRASSIR. Нужны включённый модуль и право на этот поток узла. |
| `pos_events_poll` | `server_id`, необязательный `cursor` | Страница ActivePOS. Нужны включённый модуль и право на этот поток узла. |
| `pg_list_tables` | `server_id` | Разрешённое аналитическое представление `trassir_analytics.events_v1`. |
| `pg_describe_table` | `server_id`, `table` | Имена и типы колонок согласованного представления. |
| `pg_query_readonly` | `server_id`, `query_id: "events_by_channel"`, `query` | История для `channel_guid` в диапазоне `[from_us,to_us)` UTC. В `query` можно задать `limit` и `cursor`. |
| `pg_search_analytics` | `server_id`, `module: "events"`, `query` | Та же схема поиска и отдельное полномочие. [Профиль, ограничения и пример](analytics.md) |

JSON-результаты передаются в `result.content[0].text`. Для одиночного изображения первое содержимое имеет `mimeType=image/jpeg`, а `data` содержит Base64. Ошибка отдельной операции возвращает `result.isError=true`. Для пакетных кадров и сводки парка проверьте статус каждого элемента. Некорректные имена и аргументы обрабатывает диспетчер MCP.

Публичные ресурсы `trassir://docs/sdk-reference` и `trassir://docs/python-scripting` доступны через `resources/list` и `resources/read`. Сценарии `onboard_operator` и `audit_server_fleet` доступны через `prompts/list` и `prompts/get`. Вызовы инструментов из сценариев проходят обычную проверку доступа.

### Курсоры потоков

У первых запросов без курсора ответ начинается с доступного окна. Передайте `next_cursor` обратно в тот же инструмент и для того же узла, чтобы получить следующую страницу. Курсоры разных потребителей независимы. Истечение сессии или отказ при чтении могут дать ошибку. После восстановления вызов с прежним курсором отмечает `gap_possible=true`. Возможны повторы. Для поиска за заданный период используйте настроенный источник истории. Прежний `get_events` сохраняет независимый снимок последних до 100 записей.

Первый запрос к SDK открывает окно до 100 событий. MCP отдаёт до 100 записей за вызов и хранит до 512 записей или 2 МиБ на один узел и один поток. Время в потоках передаётся строкой из SDK в микросекундах. Пересчёт в Unix UTC для исторического источника выполняет его адаптер на основании проверенной схемы.

Руководство производителя: [каналы](https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-channels.html), [события](https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-events.html), [скриншоты](https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-screenshot.html).

## Совместимость с черновиком

Семь имён из первоначального каталога сохранены. Для старых и новых имён действует одна политика. У получения кадра появилась проверка однозначности по списку каналов. При совпадении GUID укажите узел, на котором этот канал виден как единственный локальный.

| Прежние имена, отсутствующие в `tools/list` | Основание |
| --- | --- |
| `get_settings`, `set_setting`, `call_method` | Произвольный путь дерева или метод объекта может выполнять запись. Для этой версии доступны только типизированные операции чтения. |
| `list_users`, `list_scripts` | Исходный обработчик отдавал ветвь настроек целиком. Для этих ветвей требуется определить публичные поля и права доступа. |
| `create_user`, `delete_user`, `update_user_password`, `assign_cameras` | Изменение учётных записей и прав требует отдельного контракта и проверки на целевой версии TRASSIR. |
| `get_stream_url` | Поддержка потоков требует управления временем жизни токена и проверки формата URL. |
| `ptz_control`, `run_script` | Эти операции меняют состояние камеры или выполняют код на сервере. |
| `get_archive_timeline`, `export_archive` | Черновик обращался к `archive_command` с неподтверждёнными командами. Статус архива и запуск экспорта требуют разных операций. |

Для текущей совместимости со сборками см. [результаты проверок](compatibility.md).
