# Python в TRASSIR

Редакция от 7 декабря 2026 года. Встроенные скрипты выполняет модуль автоматизации VMS. Внешняя программа на Python работает в собственном интерпретаторе. Пример проекта запрашивает данные у MCP по stdio, а MCP обращается к VMS через HTTP SDK. Для выбора примера нужны место запуска, сборка TRASSIR, платформа и установленные модули. [Автоматизация VMS](https://www.dssl.ru/files/trassir/manual/ru/setup-script-feature.html) · [Внешние примеры SDK](https://www.dssl.ru/files/trassir/manual/ru/sdk-python.html)

## Пример проекта для редактора VMS

Файл `examples/python/embedded_object_info.py` версии 1.0 выводит имя, GUID, класс и GUID родителя одного выбранного канала. Требуются встроенные `objects_list`, `message` и параметр редактора `target_guid`. Сторонних пакетов у примера нет. Совместимость с интерпретатором и платформой конкретной сборки VMS ещё предстоит проверить. [Параметры скриптов](https://www.dssl.ru/files/trassir/manual/ru/setup-script-parameters.html) · [Формат записей объектов](https://www.dssl.ru/files/trassir/manual/ru/setup-script-objects.html)

1. На разрешённом тестовом сервере откройте «Автоматизация», создайте скрипт и вставьте содержимое файла, включая начальный блок `<parameters>`. Можно воспользоваться кнопками «Загрузите пример…» → «Из файла…». [Редактор](https://www.dssl.ru/files/trassir/manual/ru/setup-script.html)
2. Запишите GUID известного канала из дерева VMS в поле **Test channel GUID**. Если оставить поле пустым, пример выведет просьбу указать GUID.
3. Включите скрипт. Первое сообщение содержит имя канала, второе — его GUID, класс `Channel` и GUID родителя. При нуле или нескольких совпадениях выводится их число.
4. Сверьте все четыре значения с деревом объектов этой VMS. В протоколе отметьте сборку, ОС/архитектуру, версию встроенного Python, если она установлена, и результат. По окончании выключите диагностический скрипт.

Пример запрашивает `objects_list("Channel")` один раз за запуск. Руководство описывает результат как последовательность кортежей `(name, guid, class_name, parent_guid)`. Например, родителем канала может быть IP-устройство. [Дерево объектов](https://www.dssl.ru/files/trassir/manual/ru/setup-script-objects.html)

## Здоровье узла из Python 3 по stdio

`examples/python/sdk_health.py` версии 1.0 запускает указанный бинарник MCP, согласует версию протокола и вызывает `check_server_health` с ID узла. Нужны Python 3.9+ со стандартной библиотекой, собранный `trassir_mcp` и системная учётная запись, которой разрешён запуск сервиса с данным реестром PostgreSQL по Unix-сокету. Настройки VMS и доверенные сертификаты MCP получает из PostgreSQL.

Из корня проекта выполните команду с ID включённого узла. Если сокет находится в другом каталоге или использует другой порт, укажите `--socket-dir` и `--port`.

```sh
python3 examples/python/sdk_health.py --binary ./target/release/trassir_mcp --server-id NODE
```

При успехе программа выводит JSON с числовыми показателями, которые передал сервер, например `channels_total` и `channels_online`. Ошибка запуска, запроса, разрешений или формата ответа завершает программу с ненулевым кодом. Для приёмки сверяют эти значения с панелью здоровья той же VMS за тот же момент. Примеры прямых HTTP-запросов из Python опубликованы у производителя. [Сводка здоровья](https://www.dssl.ru/files/trassir/manual/ru/sdk-examples-health.html) · [Внешний HTTP SDK](https://www.dssl.ru/files/trassir/manual/ru/sdk-python.html)

## Примеры и зависимости производителя

| Задача | Где выполняется | Условия и источник |
|---|---|---|
| Читать состояние объекта и реагировать на изменение | Встроенный редактор VMS | Для доступного канала `object(...).state("motion")` читает состояние. Перечень состояний зависит от класса. [Объекты и состояния](https://www.dssl.ru/files/trassir/manual/ru/setup-script-objects.html) |
| Получать события журнала | Встроенный редактор VMS | `activate_on_events(...)` регистрирует обработчик. В примере доступны тип, источник и время. Для событий AutoTRASSIR и ActivePOS нужны соответствующие модули. [События](https://www.dssl.ru/files/trassir/manual/ru/setup-script-events.html) · [AutoTRASSIR](https://www.dssl.ru/files/trassir/manual/ru/setup-script-lpr.html) · [ActivePOS](https://www.dssl.ru/files/trassir/manual/ru/setup-script-pos.html) |
| Отложить действие | Встроенный редактор VMS | `timeout(2000, callback)` вызывает функцию через 2 000 мс, не блокируя обработку остальных событий. [Активация](https://www.dssl.ru/files/trassir/manual/ru/setup-script-activation.html) |
| Использовать вспомогательные классы, включая `BaseUtils` | Редактор с установленным TRASSIR Script Framework | Руководство Framework требует VMS от **4.1.131435**. Для TRASSIR 4.2 на ARM производитель указывает отличия в составе модулей Python. Проверять импорты по сборке и платформе. [Framework](https://confluence.trassir.com/spaces/SCR/pages/12752796/Trassir+Script+Framework) · [Особенности ARM](https://confluence.trassir.com/pages/viewpage.action?pageId=103253117) |
| Вызвать HTTP SDK из внешней программы | Отдельный процесс с установленным Python и сетевым доступом к VMS | В опубликованных примерах встречаются `urllib.urlopen` и синтаксис `print` из Python 2. При переносе в Python 3 проверить HTTP-клиент, TLS и разбор ошибок. Версию встроенного интерпретатора выяснять отдельно. [Примеры SDK на Python](https://www.dssl.ru/files/trassir/manual/ru/sdk-python.html) |

Для готового скрипта записывают ссылку и версию выпуска, минимальную сборку VMS, платформу, нужные модули и ресурсы. При обновлении сохраняют предыдущую разрешённую версию и настройки, чтобы можно было восстановить рабочую конфигурацию. [Каталог DSSL](https://confluence.trassir.com/spaces/WD/pages/63868055/Script+DSSL) · [Бесплатные скрипты](https://confluence.trassir.com/pages/viewpage.action?pageId=6130173)

## Способы установки

Редактор VMS поддерживает загрузку файла, включение скрипта и защиту исходного текста. TRASSIR CMS позволяет создать задачу установки для выбранных устройств. Для удалённой загрузки через HTTP SDK отдельной ноды в проверенных руководствах отсутствует подтверждённый общий контракт. В MCP список доступных функций определяет `tools/list`. [Редактор](https://www.dssl.ru/files/trassir/manual/ru/setup-script.html) · [Задачи установки CMS](https://www.dssl.ru/files/trassir/manual/ru/pcloud-admin-tasks-scripts.html)
