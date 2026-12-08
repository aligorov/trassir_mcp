use crate::policy::Operation;
use rmcp::model::Tool;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;

fn bearer_security_scheme(description: &str, format: &str) -> Value {
    json!({
        "type": "http",
        "scheme": "bearer",
        "bearerFormat": format,
        "description": description
    })
}

fn error_responses() -> Value {
    json!({
        "400": {
            "description": "Некорректные входные параметры или нарушение ограничений формата.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
        },
        "401": {
            "description": "Отсутствует, отозван, просрочен или неверен Bearer-токен доступа.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
        },
        "403": {
            "description": "Недостаточно прав: операция или сервер запрещены политикой токена или ролью пользователя.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
        },
        "404": {
            "description": "Запрашиваемый объект (сервер, токен, правило или инструмент) не найден.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
        },
        "500": {
            "description": "Внутренняя ошибка выполнения или взаимодействия с TRASSIR SDK.",
            "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ErrorResponse" } } }
        }
    })
}

/// Строит подробную OpenAPI 3.1.0 спецификацию на русском языке для HTTP MCP и REST-шлюза инструментов.
pub fn build_mcp_openapi_spec(
    tools: Vec<Tool>,
    server_origin: Option<&str>,
    allowed_servers: Option<&[String]>,
    token_label: Option<&str>,
) -> Value {
    let mut paths = Map::new();
    let mut tags_map = BTreeSet::<String>::new();

    tags_map.insert("MCP Протокол".into());
    tags_map.insert("Система".into());

    paths.insert(
        "/healthz".into(),
        json!({
            "get": {
                "tags": ["Система"],
                "operationId": "healthz",
                "summary": "Проверка готовности HTTP-шлюза MCP",
                "description": "Возвращает статус работы HTTP MCP и OpenAPI шлюза. Авторизация не требуется; секреты и список серверов не раскрываются.",
                "security": [],
                "responses": {
                    "200": {
                        "description": "Шлюз активен и готов принимать запросы.",
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/HealthResponse" },
                                "example": { "status": "ok", "service": "trassir_mcp" }
                            }
                        }
                    }
                }
            }
        }),
    );

    paths.insert(
        "/openapi.json".into(),
        json!({
            "get": {
                "tags": ["Система"],
                "operationId": "get_mcp_openapi",
                "summary": "Спецификация OpenAPI 3.1.0 на русском языке",
                "description": "Возвращает актуальную схему всех доступных REST-инструментов и описание Streamable HTTP MCP. При передаче заголовка Authorization: Bearer tmcp_... список инструментов автоматически фильтруется по правам выданного токена.",
                "security": [{}, { "bearerAuth": [] }],
                "responses": {
                    "200": {
                        "description": "JSON-документ OpenAPI 3.1.0.",
                        "content": { "application/json": { "schema": { "type": "object" } } }
                    }
                }
            }
        }),
    );

    paths.insert(
        "/mcp".into(),
        json!({
            "post": {
                "tags": ["MCP Протокол"],
                "operationId": "mcp_streamable_post",
                "summary": "Точка входа Streamable HTTP MCP (JSON-RPC 2.0 / SSE)",
                "description": "Основной эндпоинт Model Context Protocol (спецификация Streamable HTTP). Поддерживает методы initialize, tools/list, tools/call, resources/list, resources/read, prompts/list, prompts/get. Требует заголовок Authorization: Bearer tmcp_.... Клиент должен передавать Accept: application/json, text/event-stream и сохранять заголовок Mcp-Session-Id после initialize.",
                "security": [{ "bearerAuth": [] }],
                "parameters": [
                    {
                        "name": "Mcp-Session-Id",
                        "in": "header",
                        "required": false,
                        "description": "Идентификатор сессии MCP, выданный сервером в ответе на initialize.",
                        "schema": { "type": "string" }
                    }
                ],
                "requestBody": {
                    "required": true,
                    "description": "JSON-RPC 2.0 сообщение MCP.",
                    "content": {
                        "application/json": {
                            "schema": { "$ref": "#/components/schemas/JsonRpcRequest" }
                        }
                    }
                },
                "responses": {
                    "200": { "description": "JSON-RPC ответ или поток Server-Sent Events (text/event-stream)." },
                    "202": { "description": "Уведомление (notification) принято без ответа." },
                    "401": { "description": "Неверный или отсутствующий Bearer-токен доступа MCP." }
                }
            },
            "get": {
                "tags": ["MCP Протокол"],
                "operationId": "mcp_streamable_sse",
                "summary": "Открыть поток событий SSE для активной сессии MCP",
                "description": "Серверный SSE-канал для получения уведомлений MCP в рамках существующей сессии Mcp-Session-Id.",
                "security": [{ "bearerAuth": [] }],
                "responses": {
                    "200": { "description": "Поток text/event-stream." },
                    "401": { "description": "Неверный или отсутствующий Bearer-токен." }
                }
            },
            "delete": {
                "tags": ["MCP Протокол"],
                "operationId": "mcp_streamable_close",
                "summary": "Закрыть HTTP-сессию MCP",
                "description": "Завершает активную MCP-сессию, переданную в заголовке Mcp-Session-Id.",
                "security": [{ "bearerAuth": [] }],
                "responses": {
                    "200": { "description": "Сессия завершена." },
                    "401": { "description": "Неверный или отсутствующий Bearer-токен." }
                }
            }
        }),
    );

    let err_resps = error_responses();
    let servers_note = allowed_servers.map(|list| {
        if list.is_empty() {
            "Доступных серверов по данному токену нет.".to_owned()
        } else {
            format!(
                "Доступные серверы для текущего токена: {}.",
                list.join(", ")
            )
        }
    });

    for tool in tools {
        let name = tool.name.as_ref();
        let op = Operation::for_tool(name);
        let (tag_ru, title_ru, extra_desc, access_mode) = match op {
            Some(operation) => {
                let m = operation.meta();
                (
                    m.category_ru,
                    m.title_ru,
                    m.description_ru,
                    if operation.is_write() {
                        "Запись / изменение конфигурации или состояния"
                    } else {
                        "Только чтение (без внесения изменений)"
                    },
                )
            }
            None => (
                "Прочие инструменты",
                name,
                "Инструмент TRASSIR MCP.",
                "По политике токена",
            ),
        };
        tags_map.insert(tag_ru.to_owned());

        let tool_desc = tool.description.as_deref().unwrap_or("").trim();
        let mut full_desc = format!(
            "{extra_desc}\n\nОписание инструмента: {tool_desc}\n\nРежим доступа: {access_mode}."
        );
        if let Some(ref note) = servers_note {
            full_desc.push_str("\n\n");
            full_desc.push_str(note);
        }

        let schema_val = serde_json::to_value(tool.input_schema.as_ref())
            .unwrap_or_else(|_| json!({ "type": "object" }));
        let mut responses = err_resps.as_object().cloned().unwrap_or_default();
        responses.insert(
            "200".into(),
            json!({
                "description": "Результат выполнения инструмента (контент MCP и структурированный JSON/изображение).",
                "content": {
                    "application/json": {
                        "schema": { "$ref": "#/components/schemas/ToolCallResponse" }
                    }
                }
            }),
        );

        paths.insert(
            format!("/tools/{name}"),
            json!({
                "post": {
                    "tags": [tag_ru],
                    "operationId": name,
                    "summary": format!("{title_ru} ({name})"),
                    "description": full_desc,
                    "security": [{ "bearerAuth": [] }],
                    "requestBody": {
                        "required": true,
                        "description": "JSON-объект с аргументами инструмента строго по схеме.",
                        "content": {
                            "application/json": {
                                "schema": schema_val
                            }
                        }
                    },
                    "responses": Value::Object(responses)
                }
            }),
        );
    }

    let mut info_desc = String::from(
        "Шлюз управления видеосерверами TRASSIR VMS по протоколам **Streamable HTTP MCP** (`/mcp`) и **OpenAPI REST** (`/tools/{tool_name}`).\n\n\
         ### Аутентификация\n\
         Все вызовы `/mcp` и `/tools/*` требуют персональный токен доступа MCP (`tmcp_...`), создаваемый в панели администратора, в HTTP-заголовке:\n\
         `Authorization: Bearer tmcp_<ваш_токен>`\n\n\
         Каждый токен ограничивается конкретными **серверами** и конкретными **действиями**, а также может иметь режим «только чтение» и срок действия.",
    );
    if let Some(label) = token_label {
        info_desc.push_str(&format!("\n\n### Текущий профиль токена\n{label}"));
    }

    let servers_arr = match server_origin {
        Some(origin) => vec![json!({ "url": origin, "description": "HTTP-шлюз TRASSIR MCP" })],
        None => vec![json!({ "url": "/", "description": "Текущий сервер TRASSIR MCP" })],
    };

    let tags_json: Vec<Value> = tags_map.into_iter().map(|n| json!({ "name": n })).collect();
    let schemas = mcp_schemas();

    json!({
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "info": {
            "title": "TRASSIR VMS — MCP и REST OpenAPI шлюз",
            "version": env!("CARGO_PKG_VERSION"),
            "summary": "Управление серверами, камерами, архивом, пользователями, правами, PTZ и скриптами TRASSIR через токен-защищённый MCP и OpenAPI.",
            "description": info_desc
        },
        "servers": servers_arr,
        "tags": tags_json,
        "security": [{ "bearerAuth": [] }],
        "paths": Value::Object(paths),
        "components": {
            "securitySchemes": {
                "bearerAuth": bearer_security_scheme(
                    "Персональный токен доступа MCP формата tmcp_..., выданный администратором в веб-панели.",
                    "tmcp_<43_base64url_chars>"
                )
            },
            "schemas": schemas
        }
    })
}

fn mcp_schemas() -> Value {
    json!({
        "HealthResponse": {
            "type": "object",
            "description": "Ответ проверки готовности сервиса.",
            "properties": {
                "status": { "type": "string", "description": "Статус сервиса (ok)." },
                "service": { "type": "string", "description": "Имя сервиса (trassir_mcp)." }
            },
            "required": ["status", "service"]
        },
        "JsonRpcRequest": {
            "type": "object",
            "description": "Стандартный запрос JSON-RPC 2.0 для MCP.",
            "properties": {
                "jsonrpc": { "type": "string", "const": "2.0" },
                "id": { "type": ["integer", "string"] },
                "method": { "type": "string", "description": "Имя метода MCP: initialize, tools/list, tools/call и др." },
                "params": { "type": "object" }
            },
            "required": ["jsonrpc", "method"]
        },
        "ToolCallResponse": {
            "type": "object",
            "description": "Результат выполнения REST-инструмента.",
            "properties": {
                "tool": { "type": "string", "description": "Имя вызванного инструмента." },
                "is_error": { "type": "boolean", "description": "Признак ошибки выполнения на стороне инструмента или VMS." },
                "data": { "description": "Распарсенный JSON ответа (если инструмент вернул JSON)." },
                "content": { "type": "array", "items": { "type": "object" } }
            },
            "required": ["tool", "is_error", "content"]
        },
        "ErrorResponse": {
            "type": "object",
            "description": "Стандартное сообщение об ошибке на русском языке.",
            "properties": { "error": { "type": "string", "description": "Человекочитаемое описание ошибки." } },
            "required": ["error"]
        }
    })
}

fn add_admin_auth_and_servers_paths(paths: &mut Map<String, Value>, err: &Map<String, Value>) {
    let r = |code: &str| err.get(code).cloned().unwrap_or_else(|| json!({}));

    paths.insert(
        "/api/auth/login".into(),
        json!({
            "post": {
                "tags": ["Авторизация"],
                "operationId": "adminLogin",
                "summary": "Вход администратора по логину и паролю",
                "description": "Проверяет логин и пароль администратора (PBKDF2-HMAC-SHA256) и выдаёт Bearer-токен сессии adm_... на 12 часов.",
                "security": [],
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/LoginRequest" } } } },
                "responses": {
                    "200": { "description": "Успешный вход; возвращён токен сессии и профиль.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/LoginResponse" } } } },
                    "400": r("400"), "401": r("401")
                }
            }
        }),
    );
    paths.insert(
        "/api/auth/me".into(),
        json!({
            "get": {
                "tags": ["Авторизация"],
                "operationId": "adminMe",
                "summary": "Профиль текущего администратора",
                "description": "Возвращает имя, отображаемое имя, роль (superadmin/admin/viewer) и способ входа.",
                "responses": {
                    "200": { "description": "Профиль администратора.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/CurrentPrincipal" } } } },
                    "401": r("401")
                }
            }
        }),
    );
    paths.insert(
        "/api/auth/password".into(),
        json!({
            "post": {
                "tags": ["Авторизация"],
                "operationId": "changeOwnPassword",
                "summary": "Смена собственного пароля",
                "description": "Обновляет пароль текущего пользователя панели после проверки старого пароля.",
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ChangePasswordRequest" } } } },
                "responses": { "200": { "description": "Пароль обновлён." }, "400": r("400"), "401": r("401") }
            }
        }),
    );
    paths.insert(
        "/api/auth/logout".into(),
        json!({
            "post": {
                "tags": ["Авторизация"],
                "operationId": "adminLogout",
                "summary": "Выход и отзыв текущей сессии",
                "description": "Удаляет текущий сессионный токен adm_... из таблицы активных сессий.",
                "responses": { "200": { "description": "Сессия завершена." }, "401": r("401") }
            }
        }),
    );
    paths.insert(
        "/api/operations".into(),
        json!({
            "get": {
                "tags": ["Серверы VMS"],
                "operationId": "listOperations",
                "summary": "Справочник всех операций TRASSIR MCP",
                "description": "Возвращает полный список операций с русскими названиями, категориями, описаниями и признаком записи.",
                "responses": {
                    "200": { "description": "Массив описаний операций.", "content": { "application/json": { "schema": { "type": "object", "properties": { "operations": { "type": "array", "items": { "$ref": "#/components/schemas/OperationDescriptor" } } } } } } },
                    "401": r("401")
                }
            }
        }),
    );
    paths.insert(
        "/api/servers".into(),
        json!({
            "get": {
                "tags": ["Серверы VMS"],
                "operationId": "listServers",
                "summary": "Список серверов TRASSIR VMS в реестре",
                "description": "Возвращает серверы VMS, режим read_only и все выданные узлу операции. Секреты (пароли, CA) никогда не возвращаются.",
                "responses": {
                    "200": { "description": "Массив серверов.", "content": { "application/json": { "schema": { "type": "object", "properties": { "servers": { "type": "array", "items": { "$ref": "#/components/schemas/ServerSummary" } } } } } } },
                    "401": r("401")
                }
            },
            "post": {
                "tags": ["Серверы VMS"],
                "operationId": "createServer",
                "summary": "Добавить сервер TRASSIR VMS",
                "description": "Регистрирует новый узел TRASSIR и назначает разрешённые на узле операции.",
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ServerInput" } } } },
                "responses": { "201": { "description": "Сервер добавлен." }, "400": r("400"), "403": r("403"), "409": { "description": "Конфликт: сервер уже существует." } }
            }
        }),
    );
    paths.insert(
        "/api/servers/{id}".into(),
        json!({
            "patch": {
                "tags": ["Серверы VMS"],
                "operationId": "updateServer",
                "summary": "Изменить настройки и права сервера VMS",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ServerInput" } } } },
                "responses": { "200": { "description": "Обновлено." }, "400": r("400"), "403": r("403"), "404": r("404") }
            },
            "delete": {
                "tags": ["Серверы VMS"],
                "operationId": "deleteServer",
                "summary": "Удалить сервер VMS",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Удалено." }, "403": r("403"), "404": r("404") }
            }
        }),
    );
    paths.insert(
        "/api/servers/{id}/check".into(),
        json!({
            "post": {
                "tags": ["Серверы VMS"],
                "operationId": "checkServer",
                "summary": "Проверить HTTPS/TLS и /health сервера VMS",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Подключение подтверждено." }, "429": { "description": "Ограничение частоты проверок." }, "502": { "description": "Ошибка подключения или TLS." } }
            }
        }),
    );
}

fn add_admin_tokens_and_tg_paths(paths: &mut Map<String, Value>, err: &Map<String, Value>) {
    let r = |code: &str| err.get(code).cloned().unwrap_or_else(|| json!({}));

    paths.insert(
        "/api/tokens".into(),
        json!({
            "get": {
                "tags": ["Токены MCP"],
                "operationId": "listMcpTokens",
                "summary": "Список токенов доступа к MCP",
                "description": "Возвращает выпущенные токены (имя, префикс tmcp_..., статус, серверы, действия, срок). Полные секреты не возвращаются.",
                "responses": {
                    "200": { "description": "Список токенов.", "content": { "application/json": { "schema": { "type": "object", "properties": { "tokens": { "type": "array", "items": { "$ref": "#/components/schemas/McpTokenSummary" } } } } } } },
                    "401": r("401")
                }
            },
            "post": {
                "tags": ["Токены MCP"],
                "operationId": "createMcpToken",
                "summary": "Создать новый токен MCP с правами на серверы и действия",
                "description": "Выпускает новый 256-битный Bearer-токен tmcp_.... Сырой секрет возвращается ровно один раз.",
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/McpTokenCreateRequest" } } } },
                "responses": {
                    "201": { "description": "Токен создан.", "content": { "application/json": { "schema": { "$ref": "#/components/schemas/McpTokenCreateResponse" } } } },
                    "400": r("400"), "403": r("403")
                }
            }
        }),
    );
    paths.insert(
        "/api/tokens/{id}".into(),
        json!({
            "patch": {
                "tags": ["Токены MCP"],
                "operationId": "updateMcpToken",
                "summary": "Изменить серверы, действия, статус или срок токена MCP",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/McpTokenCreateRequest" } } } },
                "responses": { "200": { "description": "Токен обновлён." }, "400": r("400"), "403": r("403"), "404": r("404") }
            },
            "delete": {
                "tags": ["Токены MCP"],
                "operationId": "deleteMcpToken",
                "summary": "Удалить и отозвать токен MCP",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Токен удалён." }, "403": r("403"), "404": r("404") }
            }
        }),
    );
    paths.insert(
        "/api/tokens/{id}/rotate".into(),
        json!({
            "post": {
                "tags": ["Токены MCP"],
                "operationId": "rotateMcpToken",
                "summary": "Перевыпустить секрет токена MCP",
                "description": "Создаёт новый секрет tmcp_... с сохранением прав; прежний секрет немедленно отзывается.",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Новый одноразовый токен возвращён." }, "403": r("403"), "404": r("404") }
            }
        }),
    );
    paths.insert(
        "/api/telegram".into(),
        json!({
            "get": {
                "tags": ["Уведомления Telegram"],
                "operationId": "getTelegramSettings",
                "summary": "Получить настройки Telegram-бота и правила по топикам",
                "responses": { "200": { "description": "Текущие настройки и правила Telegram." }, "401": r("401") }
            },
            "put": {
                "tags": ["Уведомления Telegram"],
                "operationId": "saveTelegramSettings",
                "summary": "Сохранить настройки бота, группы, топика и VMS-событий",
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/TelegramSettingsInput" } } } },
                "responses": { "200": { "description": "Сохранено." }, "400": r("400"), "403": r("403") }
            }
        }),
    );
    paths.insert(
        "/api/telegram/test".into(),
        json!({
            "post": {
                "tags": ["Уведомления Telegram"],
                "operationId": "testTelegramNotification",
                "summary": "Отправить тестовое сообщение в группу/топик Telegram",
                "requestBody": { "required": false, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/TelegramTestRequest" } } } },
                "responses": { "200": { "description": "Тест доставлен." }, "400": r("400"), "502": { "description": "Ошибка Telegram Bot API." } }
            }
        }),
    );
    paths.insert(
        "/api/telegram/rules".into(),
        json!({
            "post": {
                "tags": ["Уведомления Telegram"],
                "operationId": "createTelegramRule",
                "summary": "Создать правило маршрутизации уведомлений по действиям в топик",
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/TelegramRuleInput" } } } },
                "responses": { "201": { "description": "Правило создано." }, "400": r("400"), "403": r("403") }
            }
        }),
    );
    paths.insert(
        "/api/telegram/rules/{id}".into(),
        json!({
            "patch": {
                "tags": ["Уведомления Telegram"],
                "operationId": "updateTelegramRule",
                "summary": "Обновить правило маршрутизации Telegram",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/TelegramRuleInput" } } } },
                "responses": { "200": { "description": "Правило обновлено." }, "400": r("400"), "403": r("403"), "404": r("404") }
            },
            "delete": {
                "tags": ["Уведомления Telegram"],
                "operationId": "deleteTelegramRule",
                "summary": "Удалить правило маршрутизации Telegram",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Правило удалено." }, "403": r("403"), "404": r("404") }
            }
        }),
    );
}

fn add_admin_users_and_docs_paths(paths: &mut Map<String, Value>, err: &Map<String, Value>) {
    let r = |code: &str| err.get(code).cloned().unwrap_or_else(|| json!({}));

    paths.insert(
        "/api/admin-users".into(),
        json!({
            "get": {
                "tags": ["Администраторы"],
                "operationId": "listAdminUsers",
                "summary": "Список администраторов веб-панели",
                "description": "Возвращает учётные записи администраторов, роли и время последнего входа. Доступно роли superadmin.",
                "responses": { "200": { "description": "Массив администраторов." }, "403": r("403") }
            },
            "post": {
                "tags": ["Администраторы"],
                "operationId": "createAdminUser",
                "summary": "Создать администратора веб-панели",
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AdminUserCreateRequest" } } } },
                "responses": { "201": { "description": "Администратор создан." }, "400": r("400"), "403": r("403") }
            }
        }),
    );
    paths.insert(
        "/api/admin-users/{id}".into(),
        json!({
            "patch": {
                "tags": ["Администраторы"],
                "operationId": "updateAdminUser",
                "summary": "Изменить администратора (роль, имя, активность, пароль)",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "requestBody": { "required": true, "content": { "application/json": { "schema": { "$ref": "#/components/schemas/AdminUserUpdateRequest" } } } },
                "responses": { "200": { "description": "Обновлено." }, "400": r("400"), "403": r("403"), "404": r("404") }
            },
            "delete": {
                "tags": ["Администраторы"],
                "operationId": "deleteAdminUser",
                "summary": "Удалить администратора",
                "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
                "responses": { "200": { "description": "Удалено." }, "400": r("400"), "403": r("403"), "404": r("404") }
            }
        }),
    );
    paths.insert(
        "/api/audit".into(),
        json!({
            "get": {
                "tags": ["Журнал и OpenAPI"],
                "operationId": "listAuditEvents",
                "summary": "Журнал событий администраторов и Telegram",
                "description": "Показывает до 200 последних записей аудита панели, выпуска токенов и доставки Telegram/VMS.",
                "responses": { "200": { "description": "Массив записей журнала." }, "401": r("401") }
            }
        }),
    );
    paths.insert(
        "/api/openapi.json".into(),
        json!({
            "get": {
                "tags": ["Журнал и OpenAPI"],
                "operationId": "getAdminOpenApi",
                "summary": "OpenAPI 3.1.0 документация Admin API на русском",
                "responses": { "200": { "description": "OpenAPI 3.1.0 JSON." } }
            }
        }),
    );
    paths.insert(
        "/api/openapi/mcp.json".into(),
        json!({
            "get": {
                "tags": ["Журнал и OpenAPI"],
                "operationId": "getCatalogMcpOpenApi",
                "summary": "OpenAPI 3.1.0 документация всех инструментов MCP и REST /tools/*",
                "responses": { "200": { "description": "OpenAPI 3.1.0 JSON." } }
            }
        }),
    );
    paths.insert(
        "/api/config/export".into(),
        json!({
            "get": {
                "tags": ["Резервная копия"],
                "operationId": "exportServiceConfig",
                "summary": "Экспорт настроек trassir_mcp в JSON",
                "description": "Выгружает конфигурацию реестра (серверы VMS, права, токены MCP, настройки и правила Telegram). При include_secrets=true включает пароли серверов, CA PEM, токен бота Telegram и хэши токенов MCP для переноса на новый сервер.",
                "parameters": [
                    {
                        "name": "include_secrets",
                        "in": "query",
                        "required": false,
                        "description": "Включать ли секреты (пароли, сертификаты, токен бота, хэши токенов). По умолчанию false.",
                        "schema": { "type": "boolean" }
                    }
                ],
                "responses": {
                    "200": {
                        "description": "JSON-пакет конфигурации trassir_mcp.config.v1.",
                        "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ConfigBundle" } } }
                    },
                    "403": r("403")
                }
            }
        }),
    );
    paths.insert(
        "/api/config/import".into(),
        json!({
            "post": {
                "tags": ["Резервная копия"],
                "operationId": "importServiceConfig",
                "summary": "Импорт настроек trassir_mcp из JSON",
                "description": "Применяет JSON-пакет trassir_mcp.config.v1 в одной транзакции PostgreSQL. Поддерживает режимы merge (обновление и добавление) и replace (полная замена), проверку dry_run и опциональный перевыпуск отсутствующих токенов MCP.",
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/ConfigImportRequest" } } }
                },
                "responses": {
                    "200": { "description": "Подробный отчёт об импорте (и новые токены при перевыпуске)." },
                    "400": r("400"),
                    "403": r("403")
                }
            }
        }),
    );
}

fn add_admin_scheduler_paths(paths: &mut Map<String, Value>, err: &Map<String, Value>) {
    let r = |code: &str| err.get(code).cloned().unwrap_or(Value::Null);
    paths.insert(
        "/api/scheduler/jobs".into(),
        json!({
            "get": {
                "tags": ["Планировщик и снимки"],
                "operationId": "listSchedulerJobs",
                "summary": "Список регламентных задач планировщика",
                "responses": {
                    "200": { "description": "Флаг готовности схемы 012 и массив задач." }
                }
            },
            "post": {
                "tags": ["Планировщик и снимки"],
                "operationId": "createSchedulerJob",
                "summary": "Создать новую задачу планировщика",
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SchedulerJobInput" } } }
                },
                "responses": { "201": { "description": "ID созданной задачи." }, "400": r("400"), "403": r("403") }
            }
        }),
    );
    paths.insert(
        "/api/scheduler/jobs/{id}".into(),
        json!({
            "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
            "patch": {
                "tags": ["Планировщик и снимки"],
                "operationId": "updateSchedulerJob",
                "summary": "Изменить параметры или расписание задачи",
                "requestBody": {
                    "required": true,
                    "content": { "application/json": { "schema": { "$ref": "#/components/schemas/SchedulerJobInput" } } }
                },
                "responses": { "200": { "description": "Задача обновлена." }, "400": r("400"), "403": r("403"), "404": r("404") }
            },
            "delete": {
                "tags": ["Планировщик и снимки"],
                "operationId": "deleteSchedulerJob",
                "summary": "Удалить пользовательскую задачу планировщика",
                "description": "Системные задачи со slug удалить нельзя — используйте отключение enabled=false.",
                "responses": { "200": { "description": "Удалено." }, "400": r("400"), "403": r("403"), "404": r("404") }
            }
        }),
    );
    paths.insert(
        "/api/scheduler/jobs/{id}/run".into(),
        json!({
            "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
            "post": {
                "tags": ["Планировщик и снимки"],
                "operationId": "runSchedulerJob",
                "summary": "Немедленный внеочередной запуск задачи",
                "responses": { "200": { "description": "Результат выполнения RunJobOutcome." }, "403": r("403"), "409": { "description": "Задача уже выполняется или не найдена." } }
            }
        }),
    );
    paths.insert(
        "/api/scheduler/runs".into(),
        json!({
            "get": {
                "tags": ["Планировщик и снимки"],
                "operationId": "listSchedulerRuns",
                "summary": "История запусков планировщика",
                "parameters": [
                    { "name": "job_id", "in": "query", "required": false, "schema": { "type": "string" } },
                    { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1, "maximum": 300 } }
                ],
                "responses": { "200": { "description": "Массив запусков." } }
            }
        }),
    );
    paths.insert(
        "/api/scheduler/snapshots/vms".into(),
        json!({
            "get": {
                "tags": ["Планировщик и снимки"],
                "operationId": "listVmsSnapshots",
                "summary": "Список сохранённых снимков конфигураций VMS",
                "parameters": [
                    { "name": "server_id", "in": "query", "required": false, "schema": { "type": "string" } },
                    { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1, "maximum": 200 } }
                ],
                "responses": { "200": { "description": "Метаданные снимков VMS." } }
            }
        }),
    );
    paths.insert(
        "/api/scheduler/snapshots/vms/{id}".into(),
        json!({
            "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
            "get": {
                "tags": ["Планировщик и снимки"],
                "operationId": "getVmsSnapshot",
                "summary": "Скачать JSON-снимок конфигурации VMS по ID",
                "responses": { "200": { "description": "JSON конфигурации VMS." }, "404": r("404") }
            }
        }),
    );
    paths.insert(
        "/api/scheduler/snapshots/registry".into(),
        json!({
            "get": {
                "tags": ["Планировщик и снимки"],
                "operationId": "listRegistrySnapshots",
                "summary": "Список снимков реестра MCP (без секретов)",
                "parameters": [
                    { "name": "limit", "in": "query", "required": false, "schema": { "type": "integer", "minimum": 1, "maximum": 100 } }
                ],
                "responses": { "200": { "description": "Метаданные снимков реестра MCP." } }
            }
        }),
    );
    paths.insert(
        "/api/scheduler/snapshots/registry/{id}".into(),
        json!({
            "parameters": [{ "name": "id", "in": "path", "required": true, "schema": { "type": "string" } }],
            "get": {
                "tags": ["Планировщик и снимки"],
                "operationId": "getRegistrySnapshot",
                "summary": "Скачать JSON-снимок реестра trassir_mcp (совместим с /api/config/import)",
                "responses": { "200": { "description": "JSON-пакет ConfigBundle." }, "404": r("404") }
            }
        }),
    );
}

fn admin_schemas() -> Value {
    let mut map = Map::new();
    map.insert("LoginRequest".into(), json!({
        "type": "object", "required": ["username", "password"],
        "properties": {
            "username": { "type": "string", "description": "Логин администратора." },
            "password": { "type": "string", "format": "password", "description": "Пароль администратора." }
        }
    }));
    map.insert(
        "LoginResponse".into(),
        json!({
            "type": "object",
            "properties": {
                "token": { "type": "string", "description": "Временный токен сессии adm_..." },
                "user": { "$ref": "#/components/schemas/CurrentPrincipal" }
            }
        }),
    );
    map.insert(
        "CurrentPrincipal".into(),
        json!({
            "type": "object",
            "properties": {
                "id": { "type": ["string", "null"] },
                "username": { "type": "string" },
                "display_name": { "type": "string" },
                "role": { "type": "string", "enum": ["superadmin", "admin", "viewer"] },
                "auth_type": { "type": "string", "enum": ["session", "cli_token"] }
            }
        }),
    );
    map.insert(
        "ChangePasswordRequest".into(),
        json!({
            "type": "object", "required": ["current_password", "new_password"],
            "properties": {
                "current_password": { "type": "string", "format": "password" },
                "new_password": { "type": "string", "format": "password", "minLength": 8 }
            }
        }),
    );
    map.insert(
        "OperationDescriptor".into(),
        json!({
            "type": "object",
            "properties": {
                "operation": { "type": "string" },
                "title_ru": { "type": "string" },
                "category": { "type": "string" },
                "category_ru": { "type": "string" },
                "description_ru": { "type": "string" },
                "is_write": { "type": "boolean" }
            }
        }),
    );
    map.insert("ServerSummary".into(), json!({
        "type": "object",
        "properties": {
            "id": { "type": "string" }, "name": { "type": "string" }, "url": { "type": "string" },
            "username": { "type": "string" }, "enabled": { "type": "boolean" }, "read_only": { "type": "boolean" },
            "screenshot_profile": { "type": "string" },
            "operations": { "type": "array", "items": { "type": "string" } },
            "poll_status": { "$ref": "#/components/schemas/ServerPollStatus" }
        }
    }));
    map.insert(
        "ServerPollStatus".into(),
        json!({
            "type": "object",
            "properties": {
                "server_id": { "type": "string" },
                "health_ok": { "type": ["boolean", "null"] },
                "health": { "type": ["object", "null"] },
                "health_error": { "type": ["string", "null"] },
                "health_polled_at": { "type": ["string", "null"] },
                "channels_count": { "type": ["integer", "null"] },
                "objects_count": { "type": ["integer", "null"] }
            }
        }),
    );
    map.insert("ServerInput".into(), json!({
        "type": "object", "required": ["name", "url", "username", "enabled", "read_only", "screenshot_profile"],
        "properties": {
            "id": { "type": ["string", "null"] }, "name": { "type": "string" }, "url": { "type": "string" },
            "username": { "type": "string" }, "password": { "type": ["string", "null"] },
            "sdk_password": { "type": ["string", "null"] }, "ca_pem": { "type": ["string", "null"] },
            "enabled": { "type": "boolean" }, "read_only": { "type": "boolean" },
            "screenshot_profile": { "type": "string", "enum": ["dssl_query", "legacy_path", "v2_bearer"] },
            "operations": { "type": ["array", "null"], "items": { "type": "string" } }
        }
    }));
    map.insert("McpTokenSummary".into(), json!({
        "type": "object",
        "properties": {
            "id": { "type": "string" }, "name": { "type": "string" }, "description": { "type": "string" },
            "token_prefix": { "type": "string" }, "enabled": { "type": "boolean" }, "read_only": { "type": "boolean" },
            "all_servers": { "type": "boolean" }, "allowed_servers": { "type": "array", "items": { "type": "string" } },
            "all_operations": { "type": "boolean" }, "allowed_operations": { "type": "array", "items": { "type": "string" } },
            "expires_at": { "type": ["string", "null"] }
        }
    }));
    map.insert("McpTokenCreateRequest".into(), json!({
        "type": "object", "required": ["name", "all_servers", "all_operations"],
        "properties": {
            "name": { "type": "string", "description": "Понятное название токена." },
            "description": { "type": ["string", "null"] },
            "enabled": { "type": ["boolean", "null"] },
            "read_only": { "type": ["boolean", "null"], "description": "При true запрещает любые операции записи." },
            "all_servers": { "type": "boolean" },
            "allowed_servers": { "type": ["array", "null"], "items": { "type": "string" } },
            "all_operations": { "type": "boolean" },
            "allowed_operations": { "type": ["array", "null"], "items": { "type": "string" } },
            "expires_at": { "type": ["string", "null"], "description": "Необязательный срок истечения RFC3339 (UTC)." }
        }
    }));
    map.insert("McpTokenCreateResponse".into(), json!({
        "type": "object",
        "properties": {
            "id": { "type": "string" },
            "token": { "type": "string", "description": "Секретный токен tmcp_..., показывается один раз." },
            "token_prefix": { "type": "string" }
        }
    }));
    map.insert("TelegramSettingsInput".into(), json!({
        "type": "object",
        "properties": {
            "enabled": { "type": "boolean" },
            "bot_token": { "type": ["string", "null"], "description": "Токен бота от @BotFather." },
            "clear_bot_token": { "type": ["boolean", "null"] },
            "default_chat_id": { "type": ["string", "null"], "description": "ID группы/чата по умолчанию (например -1001234567890)." },
            "default_thread_id": { "type": ["integer", "null"], "description": "ID топика форума (message_thread_id)." },
            "notify_on_success": { "type": "boolean" },
            "notify_on_denied": { "type": "boolean" },
            "notify_on_error": { "type": "boolean" },
            "notify_vms_events": { "type": "boolean" },
            "vms_event_types": { "type": "array", "items": { "type": "string" } },
            "vms_poll_interval_secs": { "type": "integer", "minimum": 5, "maximum": 300 },
            "vms_thread_id": { "type": ["integer", "null"] }
        }
    }));
    map.insert("TelegramRuleInput".into(), json!({
        "type": "object", "required": ["name", "match_kind"],
        "properties": {
            "name": { "type": "string" }, "enabled": { "type": "boolean" },
            "match_kind": { "type": "string", "enum": ["all", "writes", "reads", "denied", "error", "category", "operation"] },
            "categories": { "type": "array", "items": { "type": "string" } },
            "operations": { "type": "array", "items": { "type": "string" } },
            "match_servers": { "type": "array", "items": { "type": "string" } },
            "match_tokens": { "type": "array", "items": { "type": "string" } },
            "include_success": { "type": "boolean" }, "include_denied": { "type": "boolean" }, "include_errors": { "type": "boolean" },
            "chat_id": { "type": ["string", "null"] },
            "thread_id": { "type": ["integer", "null"], "description": "null = топик по умолчанию, 0 = корень чата, >0 = топик форума." },
            "priority": { "type": "integer" }
        }
    }));
    map.insert("TelegramTestRequest".into(), json!({
        "type": "object",
        "properties": { "bot_token": { "type": ["string", "null"] }, "chat_id": { "type": ["string", "null"] }, "thread_id": { "type": ["integer", "null"] } }
    }));
    map.insert(
        "AdminUserCreateRequest".into(),
        json!({
            "type": "object", "required": ["username", "password", "role"],
            "properties": {
                "username": { "type": "string" }, "display_name": { "type": ["string", "null"] },
                "role": { "type": "string", "enum": ["superadmin", "admin", "viewer"] },
                "password": { "type": "string", "format": "password", "minLength": 8 },
                "enabled": { "type": ["boolean", "null"] }
            }
        }),
    );
    map.insert(
        "AdminUserUpdateRequest".into(),
        json!({
            "type": "object",
            "properties": {
                "display_name": { "type": ["string", "null"] },
                "role": { "type": ["string", "null"], "enum": ["superadmin", "admin", "viewer"] },
                "password": { "type": ["string", "null"], "format": "password" },
                "enabled": { "type": ["boolean", "null"] }
            }
        }),
    );
    map.insert(
        "ConfigBundle".into(),
        json!({
            "type": "object",
            "required": ["format", "version", "registry_settings", "servers", "telegram"],
            "properties": {
                "format": { "type": "string", "enum": ["trassir_mcp.config.v1"] },
                "version": { "type": "integer", "enum": [1] },
                "exported_at": { "type": "string" },
                "includes_secrets": { "type": "boolean" },
                "registry_settings": { "type": "object", "properties": { "log_level": { "type": "string" } } },
                "servers": { "type": "array", "items": { "type": "object" } },
                "telegram": { "type": "object" },
                "mcp_tokens": { "type": "array", "items": { "type": "object" } }
            }
        }),
    );
    map.insert(
        "ConfigImportRequest".into(),
        json!({
            "type": "object",
            "required": ["bundle"],
            "properties": {
                "mode": { "type": "string", "enum": ["merge", "replace"], "description": "merge (по умолчанию) — объединить; replace — очистить и заменить весь реестр." },
                "dry_run": { "type": "boolean", "description": "Только проверить без сохранения в БД." },
                "recreate_missing_tokens": { "type": "boolean", "description": "Выпустить новые токены tmcp_..., если файл экспортирован без секретов." },
                "bundle": { "$ref": "#/components/schemas/ConfigBundle" }
            }
        }),
    );
    map.insert(
        "SchedulerJobInput".into(),
        json!({
            "type": "object",
            "required": ["name", "action_kind", "schedule_kind"],
            "properties": {
                "name": { "type": "string" },
                "description": { "type": "string" },
                "action_kind": {
                    "type": "string",
                    "enum": [
                        "fleet_health_watch",
                        "camera_inventory_diff",
                        "vms_events_watcher",
                        "trassir_vms_config_backup",
                        "mcp_registry_maintenance",
                        "vms_user_security_audit"
                    ]
                },
                "enabled": { "type": "boolean" },
                "schedule_kind": { "type": "string", "enum": ["interval", "cron"] },
                "interval_secs": { "type": ["integer", "null"], "minimum": 5 },
                "cron_expr": { "type": ["string", "null"], "description": "5-польное выражение cron (мин час день мес день_нед)." },
                "tz_offset_mins": { "type": "integer", "description": "Смещение от UTC в минутах (по умолчанию 180 для MSK)." },
                "server_ids": { "type": "array", "items": { "type": "string" } },
                "params": { "type": "object" },
                "cooldown_secs": { "type": "integer" },
                "timeout_secs": { "type": "integer" },
                "notify_telegram": { "type": "boolean" },
                "telegram_chat_id": { "type": ["string", "null"] },
                "telegram_thread_id": { "type": ["integer", "null"] }
            }
        }),
    );
    map.insert(
        "ErrorResponse".into(),
        json!({
            "type": "object", "required": ["error"],
            "properties": { "error": { "type": "string" } }
        }),
    );
    Value::Object(map)
}

/// Строит подробную OpenAPI 3.1.0 спецификацию REST API панели администратора на русском языке.
pub fn build_admin_openapi_spec(origin: &str) -> Value {
    let err_val = error_responses();
    let err = err_val.as_object().expect("error object");
    let mut paths = Map::new();
    add_admin_auth_and_servers_paths(&mut paths, err);
    add_admin_tokens_and_tg_paths(&mut paths, err);
    add_admin_users_and_docs_paths(&mut paths, err);
    add_admin_scheduler_paths(&mut paths, err);

    json!({
        "openapi": "3.1.0",
        "jsonSchemaDialect": "https://json-schema.org/draft/2020-12/schema",
        "info": {
            "title": "TRASSIR MCP — API панели администратора",
            "version": env!("CARGO_PKG_VERSION"),
            "summary": "Административный REST API для управления серверами VMS, токенами MCP, Telegram-уведомлениями и учётными записями администраторов.",
            "description": "Закрытый локальный REST API веб-панели TRASSIR MCP.\n\n### Аутентификация\n1. По логину и паролю (`POST /api/auth/login`) -> Bearer-токен сессии `adm_...` на 12 часов.\n2. По резервному 43-символьному CLI-токену (`trassir_mcp admin token ...`) с правами `superadmin`.\n\n### Роли\n- `superadmin` — полный доступ, включая управление администраторами.\n- `admin` — управление серверами, токенами MCP и правилами Telegram.\n- `viewer` — только чтение конфигурации и журнала аудита."
        },
        "servers": [
            { "url": origin, "description": "Локальная панель администратора TRASSIR MCP" }
        ],
        "tags": [
            { "name": "Авторизация", "description": "Вход, профиль, смена пароля и выход." },
            { "name": "Серверы VMS", "description": "Регистрация узлов TRASSIR, проверка подключения и права на действия." },
            { "name": "Токены MCP", "description": "Выпуск, ограничение по серверам и действиям, ротация и отзыв токенов MCP." },
            { "name": "Уведомления Telegram", "description": "Бот, группа, топики (message_thread_id), правила по действиям, тест и события VMS." },
            { "name": "Администраторы", "description": "Управление пользователями веб-панели (только superadmin)." },
            { "name": "Резервная копия", "description": "Экспорт и импорт настроек trassir_mcp (серверы, токены, Telegram) в JSON." },
            { "name": "Планировщик и снимки", "description": "Фоновые задачи мониторинга/бэкапа VMS, история запусков, кэш опросов и снимки конфигураций." },
            { "name": "Журнал и OpenAPI", "description": "Журнал аудита и спецификации OpenAPI 3.1.0 на русском." }
        ],
        "security": [{ "bearerAuth": [] }],
        "paths": Value::Object(paths),
        "components": {
            "securitySchemes": {
                "bearerAuth": bearer_security_scheme(
                    "Сессионный токен adm_... (из POST /api/auth/login) или резервный 43-символьный CLI-токен.",
                    "Bearer <adm_... | CLI token>"
                )
            },
            "schemas": admin_schemas()
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_and_admin_openapi_specs_are_russian_and_complete() {
        let fake_tool = Tool::new(
            "server_health",
            "Проверить состояние сервера",
            std::sync::Arc::new(serde_json::Map::new()),
        );
        let mcp = build_mcp_openapi_spec(
            vec![fake_tool],
            Some("http://127.0.0.1:8766"),
            Some(&["dom25".into()]),
            Some("Охрана"),
        );
        assert_eq!(mcp["openapi"], "3.1.0");
        assert!(mcp["paths"]["/mcp"]["post"]["summary"]
            .as_str()
            .unwrap()
            .contains("MCP"));
        assert!(mcp["paths"]["/tools/server_health"]["post"]["description"]
            .as_str()
            .unwrap()
            .contains("dom25"));

        let admin = build_admin_openapi_spec("http://127.0.0.1:8765");
        assert_eq!(admin["openapi"], "3.1.0");
        assert!(admin["paths"]["/api/tokens"]["post"].is_object());
        assert!(admin["paths"]["/api/telegram/rules"]["post"].is_object());
        assert!(admin["paths"]["/api/admin-users"]["post"].is_object());
        assert!(admin["paths"]["/api/scheduler/jobs"]["get"].is_object());
        assert!(admin["paths"]["/api/scheduler/jobs/{id}/run"]["post"].is_object());
    }
}
