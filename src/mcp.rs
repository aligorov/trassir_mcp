use crate::{
    analytics::{AnalyticsProfile, EventsQuery},
    inventory,
    policy::{Operation, Policy, DENIED},
    registry::{Registry, Snapshot},
    trassir::{EventStream, HealthSetting, TrassirManager},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use rmcp::{
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{CallToolResult, ContentBlock, ListToolsResult},
    schemars, tool, tool_handler, tool_router, ServerHandler,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{task::JoinSet, time::timeout};

const REGISTRY_UNAVAILABLE: &str = "Не удалось загрузить актуальный реестр серверов из PostgreSQL.";
const MAX_FLEET_NODES: usize = 16;
const FLEET_PARALLELISM: usize = 4;
const FLEET_NODE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SEARCH_RESULTS: usize = 100;
const MAX_SCREENSHOTS: usize = 4;
const MAX_BATCH_IMAGE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct TrassirMcpServer {
    registry: Registry,
    tool_router: ToolRouter<Self>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ServerInput {
    /// Идентификатор из list_servers.
    server_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SettingInput {
    server_id: String,
    field: HealthSetting,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UserListInput {
    server_id: String,
    after: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct UserDetailsInput {
    server_id: String,
    user_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ChannelInput {
    server_id: String,
    /// Точное значение guid из list_channels.
    channel_guid: String,
    /// Поле server_guid исходного сервера сетевого канала, если нужно уточнение.
    source_server_guid: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct LocalChannelInput {
    server_id: String,
    channel_guid: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ScreenshotInput {
    server_id: String,
    channel_guid: String,
    /// Время кадра по правилам TRASSIR. Пример: 2025-04-20T18:30:00.
    timestamp: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct EventsInput {
    server_id: String,
    /// Точное значение поля type, например Motion Start.
    event_type: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct PollInput {
    server_id: String,
    cursor: Option<String>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TableInput {
    server_id: String,
    table: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum AnalyticsQueryId {
    EventsByChannel,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct AnalyticsQueryInput {
    server_id: String,
    query_id: AnalyticsQueryId,
    query: EventsQuery,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum AnalyticsModule {
    Events,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct AnalyticsSearchInput {
    server_id: String,
    module: AnalyticsModule,
    query: EventsQuery,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TreeInput {
    server_id: String,
    root_guid: Option<String>,
    class: Option<String>,
    max_depth: Option<usize>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct FleetInput {
    /// Без списка проверяются первые доступные узлы. За раз можно указать до 16.
    server_ids: Option<Vec<String>>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SearchInput {
    /// Подстрока имени или GUID канала без учёта регистра.
    query: String,
    server_ids: Option<Vec<String>>,
    limit: Option<usize>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct BatchScreenshotInput {
    /// От одного до четырёх запросов. Индекс связывает кадр с его запросом.
    items: Vec<ScreenshotInput>,
}

impl TrassirMcpServer {
    pub fn new(registry: Registry) -> Self {
        Self {
            registry,
            tool_router: Self::tool_router(),
        }
    }

    async fn snapshot(&self) -> Result<Snapshot, String> {
        self.registry
            .load()
            .await
            .map_err(|_| REGISTRY_UNAVAILABLE.to_owned())
    }

    async fn manager_for(
        &self,
        operation: Operation,
        server: &str,
    ) -> Result<TrassirManager, String> {
        let Snapshot {
            manager, policy, ..
        } = self.snapshot().await?;
        policy.require_node(operation, server)?;
        Ok(manager)
    }

    async fn analytics_for(
        &self,
        operation: Operation,
        server: &str,
    ) -> Result<AnalyticsProfile, String> {
        let Snapshot {
            policy,
            mut analytics,
            ..
        } = self.snapshot().await?;
        policy.require_node(operation, server)?;
        analytics
            .remove(server)
            .ok_or_else(|| "Нет подтверждённого профиля аналитики для этого узла.".to_owned())
    }

    async fn poll(
        &self,
        operation: Operation,
        stream: EventStream,
        input: PollInput,
    ) -> Result<CallToolResult, String> {
        self.manager_for(operation, &input.server_id)
            .await?
            .poll_events(&input.server_id, stream, input.cursor.as_deref())
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    async fn visible_tools(
        &self,
        request: Option<rmcp::model::PaginatedRequestParams>,
    ) -> Result<ListToolsResult, rmcp::ErrorData> {
        if request.is_some_and(|params| params.cursor.is_some()) {
            return Err(rmcp::ErrorData::invalid_params("Неизвестный курсор.", None));
        }
        let Snapshot { policy, .. } = self
            .snapshot()
            .await
            .map_err(|reason| rmcp::ErrorData::internal_error(reason, None))?;
        let tools = self
            .tool_router
            .list_all()
            .into_iter()
            .filter(|tool| {
                let name: &str = &tool.name;
                matches!(
                    name,
                    "server_reload_config" | "list_servers" | "server_list"
                ) || Operation::for_tool(name).is_some_and(|action| policy.allows_any_node(action))
            })
            .collect();
        Ok(ListToolsResult::with_all_items(tools))
    }
}

// rmcp converts Err(String) to a tool result with isError=true.
fn sdk_error(error: anyhow::Error) -> String {
    error.to_string()
}

fn json_result(value: Value) -> CallToolResult {
    CallToolResult::success(vec![ContentBlock::text(value.to_string())])
}

fn image_content(bytes: &[u8]) -> ContentBlock {
    ContentBlock::image(STANDARD.encode(bytes), "image/jpeg")
}

fn fleet_nodes(
    manager: &TrassirManager,
    policy: &Policy,
    operation: Operation,
    requested: Option<Vec<String>>,
) -> Result<(Vec<String>, bool), String> {
    let Some(mut requested) = requested else {
        let mut nodes: Vec<_> = manager
            .list_servers()
            .into_iter()
            .filter(|node| policy.has_operation(operation, &node.id))
            .take(MAX_FLEET_NODES + 1)
            .map(|node| node.id.clone())
            .collect();
        let truncated = nodes.len() > MAX_FLEET_NODES;
        nodes.truncate(MAX_FLEET_NODES);
        return Ok((nodes, truncated));
    };
    if requested.is_empty() || requested.len() > MAX_FLEET_NODES {
        return Err(format!("Укажите от 1 до {MAX_FLEET_NODES} серверов."));
    }
    // Validate the entire selection before sending SDK requests.
    if requested
        .iter()
        .any(|id| !policy.has_operation(operation, id))
    {
        return Err(DENIED.to_owned());
    }
    requested.sort_unstable();
    requested.dedup();
    Ok((requested, false))
}

async fn read_fleet(
    manager: &TrassirManager,
    nodes: Vec<String>,
    operation: Operation,
) -> Result<Vec<(String, Result<Value, String>)>, String> {
    let mut results = Vec::with_capacity(nodes.len());
    for group in nodes.chunks(FLEET_PARALLELISM) {
        let mut tasks = JoinSet::new();
        for node in group {
            let manager = manager.clone();
            let id = node.clone();
            tasks.spawn(async move {
                let response = timeout(FLEET_NODE_TIMEOUT, async {
                    match operation {
                        Operation::Health => manager.health(&id).await,
                        _ => manager.channels(&id).await.map(Value::Array),
                    }
                })
                .await;
                let result = match response {
                    Ok(result) => result.map_err(sdk_error),
                    Err(_) => Err("Истекло время запроса к серверу.".to_owned()),
                };
                (id, result)
            });
        }
        while let Some(result) = tasks.join_next().await {
            results.push(result.map_err(|_| "Не удалось завершить запрос парка.")?);
        }
    }
    results.sort_unstable_by(|left, right| left.0.cmp(&right.0));
    Ok(results)
}

fn channel_by_guid(
    channels: Vec<Value>,
    guid: &str,
    source_server: Option<&str>,
) -> Result<Value, String> {
    let mut matches = channels.into_iter().filter(|channel| {
        channel.get("guid").and_then(Value::as_str) == Some(guid)
            && source_server.is_none_or(|source| {
                channel.get("server_guid").and_then(Value::as_str) == Some(source)
            })
    });
    let channel = matches
        .next()
        .ok_or("Канал с указанным GUID не найден среди доступных каналов.")?;
    if matches.next().is_some() {
        return Err(
            "Найдено несколько каналов с этим GUID. Сверьте source_server_guid со списком каналов."
                .to_owned(),
        );
    }
    Ok(channel)
}

#[tool_router]
impl TrassirMcpServer {
    #[tool(
        description = "Серверы TRASSIR, включённые в реестр PostgreSQL.",
        annotations(read_only_hint = true)
    )]
    async fn list_servers(&self) -> Result<CallToolResult, String> {
        let Snapshot {
            manager, policy, ..
        } = self.snapshot().await?;
        let servers: Vec<_> = manager
            .list_servers()
            .into_iter()
            .filter(|s| policy.has_operation(Operation::ListServers, &s.id))
            .map(|s| json!({ "id": s.id, "name": s.name, "url": s.url, "read_only": s.read_only }))
            .collect();
        Ok(json_result(json!({ "servers": servers })))
    }

    #[tool(
        description = "Получить показатели здоровья выбранного сервера TRASSIR.",
        annotations(read_only_hint = true)
    )]
    async fn check_server_health(
        &self,
        Parameters(input): Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        let health = self
            .manager_for(Operation::Health, &input.server_id)
            .await?
            .health(&input.server_id)
            .await
            .map_err(sdk_error)?;
        Ok(json_result(health))
    }

    #[tool(
        description = "Прочитать дерево объектов выбранного сервера TRASSIR.",
        annotations(read_only_hint = true)
    )]
    async fn get_objects(
        &self,
        Parameters(input): Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        let objects = self
            .manager_for(Operation::Objects, &input.server_id)
            .await?
            .objects(&input.server_id)
            .await
            .map_err(sdk_error)?;
        Ok(json_result(Value::Array(objects)))
    }

    #[tool(
        description = "Список видеоканалов, видимых пользователю TRASSIR.",
        annotations(read_only_hint = true)
    )]
    async fn list_channels(
        &self,
        Parameters(input): Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        let Snapshot {
            manager, policy, ..
        } = self.snapshot().await?;
        policy.require_channel_list(Operation::ListChannels, &input.server_id)?;
        let mut channels = manager
            .channels(&input.server_id)
            .await
            .map_err(sdk_error)?;
        policy.filter_channels(Operation::ListChannels, &input.server_id, &mut channels);
        Ok(json_result(
            json!({ "channels": channels, "count": channels.len() }),
        ))
    }

    #[tool(
        description = "Найти одну запись из списка каналов по точному GUID.",
        annotations(read_only_hint = true)
    )]
    async fn get_channel_info(
        &self,
        Parameters(input): Parameters<ChannelInput>,
    ) -> Result<CallToolResult, String> {
        let Snapshot {
            manager, policy, ..
        } = self.snapshot().await?;
        policy.require_channel_lookup(
            &input.server_id,
            &input.channel_guid,
            input.source_server_guid.as_deref(),
        )?;
        let mut channels = manager
            .channels(&input.server_id)
            .await
            .map_err(sdk_error)?;
        policy.filter_channels(Operation::ChannelInfo, &input.server_id, &mut channels);
        channel_by_guid(
            channels,
            &input.channel_guid,
            input.source_server_guid.as_deref(),
        )
        .map(json_result)
    }

    #[tool(
        description = "Получить JPEG-кадр видеоканала по его GUID и необязательному времени.",
        annotations(read_only_hint = true)
    )]
    async fn get_screenshot(
        &self,
        Parameters(input): Parameters<ScreenshotInput>,
    ) -> Result<CallToolResult, String> {
        let manager = self
            .manager_for(Operation::Screenshot, &input.server_id)
            .await?;
        let bytes = capture_unambiguous(&manager, &input).await?;
        Ok(CallToolResult::success(vec![image_content(&bytes)]))
    }

    #[tool(
        description = "Последние события TRASSIR (до 100) с необязательным точным фильтром по типу.",
        annotations(read_only_hint = true)
    )]
    async fn get_events(
        &self,
        Parameters(input): Parameters<EventsInput>,
    ) -> Result<CallToolResult, String> {
        let mut events = self
            .manager_for(Operation::Events, &input.server_id)
            .await?
            .recent_events(&input.server_id)
            .await
            .map_err(sdk_error)?;
        if let Some(event_type) = input.event_type {
            events.retain(|event| {
                event.get("type").and_then(Value::as_str) == Some(event_type.as_str())
            });
        }
        Ok(json_result(Value::Array(events)))
    }

    #[tool(
        description = "Следующая страница событий общего журнала узла. Сохраните курсор и проверяйте признак возможного пропуска.",
        annotations(read_only_hint = true)
    )]
    async fn events_poll(
        &self,
        Parameters(input): Parameters<PollInput>,
    ) -> Result<CallToolResult, String> {
        self.poll(Operation::SystemPoll, EventStream::System, input)
            .await
    }

    #[tool(
        description = "Следующая страница событий AutoTRASSIR на узле с включённым профилем.",
        annotations(read_only_hint = true)
    )]
    async fn lpr_events_poll(
        &self,
        Parameters(input): Parameters<PollInput>,
    ) -> Result<CallToolResult, String> {
        self.poll(Operation::LprPoll, EventStream::Lpr, input).await
    }

    #[tool(
        description = "Следующая страница событий ActivePOS на узле с включённым профилем.",
        annotations(read_only_hint = true)
    )]
    async fn pos_events_poll(
        &self,
        Parameters(input): Parameters<PollInput>,
    ) -> Result<CallToolResult, String> {
        self.poll(Operation::PosPoll, EventStream::Pos, input).await
    }

    #[tool(
        description = "Список разрешённых представлений аналитического PostgreSQL.",
        annotations(read_only_hint = true)
    )]
    async fn pg_list_tables(
        &self,
        Parameters(input): Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        self.analytics_for(Operation::ListAnalytics, &input.server_id)
            .await?
            .list_tables()
            .await
            .map(json_result)
    }

    #[tool(
        description = "Проверить колонки согласованного представления аналитики.",
        annotations(read_only_hint = true)
    )]
    async fn pg_describe_table(
        &self,
        Parameters(input): Parameters<TableInput>,
    ) -> Result<CallToolResult, String> {
        self.analytics_for(Operation::DescribeAnalytics, &input.server_id)
            .await?
            .describe_table(&input.table)
            .await
            .map(json_result)
    }

    #[tool(
        description = "Выполнить именованный запрос PostgreSQL с параметрами. Доступен events_by_channel.",
        annotations(read_only_hint = true)
    )]
    async fn pg_query_readonly(
        &self,
        Parameters(input): Parameters<AnalyticsQueryInput>,
    ) -> Result<CallToolResult, String> {
        match input.query_id {
            AnalyticsQueryId::EventsByChannel => self
                .analytics_for(Operation::QueryAnalytics, &input.server_id)
                .await?
                .events(&input.server_id, &input.query)
                .await
                .map(json_result),
        }
    }

    #[tool(
        description = "Найти исторические записи модуля events по камере и диапазону UTC.",
        annotations(read_only_hint = true)
    )]
    async fn pg_search_analytics(
        &self,
        Parameters(input): Parameters<AnalyticsSearchInput>,
    ) -> Result<CallToolResult, String> {
        match input.module {
            AnalyticsModule::Events => self
                .analytics_for(Operation::SearchAnalytics, &input.server_id)
                .await?
                .events(&input.server_id, &input.query)
                .await
                .map(json_result),
        }
    }

    #[tool(
        description = "Список доступных узлов TRASSIR из PostgreSQL.",
        annotations(read_only_hint = true)
    )]
    async fn server_list(&self) -> Result<CallToolResult, String> {
        self.list_servers().await
    }

    #[tool(
        description = "Показатели здоровья одного узла TRASSIR.",
        annotations(read_only_hint = true)
    )]
    async fn server_health(
        &self,
        input: Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        self.check_server_health(input).await
    }

    #[tool(
        description = "Прочитать один разрешённый показатель settings/health на поддерживаемой сборке VMS.",
        annotations(read_only_hint = true)
    )]
    async fn settings_get(
        &self,
        Parameters(input): Parameters<SettingInput>,
    ) -> Result<CallToolResult, String> {
        let value = self
            .manager_for(Operation::Settings, &input.server_id)
            .await?
            .health_setting(&input.server_id, input.field)
            .await
            .map_err(sdk_error)?;
        Ok(json_result(value))
    }

    #[tool(
        description = "Список разрешённых учётных записей VMS, с продолжением по идентификатору.",
        annotations(read_only_hint = true)
    )]
    async fn user_list(
        &self,
        Parameters(input): Parameters<UserListInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::ListUsers, &input.server_id)
            .await?
            .user_list(
                &input.server_id,
                input.after.as_deref(),
                input.limit.unwrap_or(10),
            )
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Прочитать отображаемое имя и доступный идентификатор группы учётной записи VMS.",
        annotations(read_only_hint = true)
    )]
    async fn user_get_details(
        &self,
        Parameters(input): Parameters<UserDetailsInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::UserDetails, &input.server_id)
            .await?
            .user_get_details(&input.server_id, &input.user_id)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Перечитать настройки PostgreSQL и вернуть применённую ревизию.",
        annotations(read_only_hint = true)
    )]
    async fn server_reload_config(&self) -> Result<CallToolResult, String> {
        let Snapshot { policy, .. } = self.snapshot().await?;
        Ok(json_result(json!({"revision": policy.revision})))
    }

    #[tool(
        description = "Локальные и сетевые каналы, доступные вызывающему.",
        annotations(read_only_hint = true)
    )]
    async fn channel_list(&self, input: Parameters<ServerInput>) -> Result<CallToolResult, String> {
        self.list_channels(input).await
    }

    #[tool(
        description = "Прочитать настройку выбора потока детектора у однозначного локального канала.",
        annotations(read_only_hint = true)
    )]
    async fn channel_get_settings(
        &self,
        Parameters(input): Parameters<LocalChannelInput>,
    ) -> Result<CallToolResult, String> {
        let manager = self
            .manager_for(Operation::ChannelSettings, &input.server_id)
            .await?;
        require_local_channel(&manager, &input.server_id, &input.channel_guid).await?;
        manager
            .channel_get_settings(&input.server_id, &input.channel_guid)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Список объектов IP Device и связанных каналов из дерева SDK.",
        annotations(read_only_hint = true)
    )]
    async fn ip_device_list(
        &self,
        Parameters(input): Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::DeviceList, &input.server_id)
            .await?
            .ip_device_list(&input.server_id)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Семейства подключения IP-устройств, которые показывает VMS.",
        annotations(read_only_hint = true)
    )]
    async fn ip_device_drivers(
        &self,
        Parameters(input): Parameters<ServerInput>,
    ) -> Result<CallToolResult, String> {
        self.manager_for(Operation::DeviceDrivers, &input.server_id)
            .await?
            .ip_device_drivers(&input.server_id)
            .await
            .map(json_result)
            .map_err(sdk_error)
    }

    #[tool(
        description = "Дерево объектов SDK с фильтром корня, класса и глубины.",
        annotations(read_only_hint = true)
    )]
    async fn object_tree(
        &self,
        Parameters(input): Parameters<TreeInput>,
    ) -> Result<CallToolResult, String> {
        let objects = self
            .manager_for(Operation::Objects, &input.server_id)
            .await?
            .objects(&input.server_id)
            .await
            .map_err(sdk_error)?;
        inventory::object_tree(
            objects,
            input.root_guid.as_deref(),
            input.class.as_deref(),
            input.max_depth,
        )
        .map(json_result)
    }

    #[tool(
        description = "JPEG-кадр по GUID. Укажите узел, на котором GUID адресуется однозначно.",
        annotations(read_only_hint = true)
    )]
    async fn channel_screenshot(
        &self,
        input: Parameters<ScreenshotInput>,
    ) -> Result<CallToolResult, String> {
        self.get_screenshot(input).await
    }

    #[tool(
        description = "Получить до четырёх JPEG либо отдельные причины отказа.",
        annotations(read_only_hint = true)
    )]
    async fn channel_batch_screenshots(
        &self,
        Parameters(input): Parameters<BatchScreenshotInput>,
    ) -> Result<CallToolResult, String> {
        if !(1..=MAX_SCREENSHOTS).contains(&input.items.len()) {
            return Err(format!("Укажите от 1 до {MAX_SCREENSHOTS} кадров."));
        }
        let mut contents = Vec::new();
        let mut outcomes = Vec::new();
        let mut used_bytes = 0;
        for (index, item) in input.items.iter().enumerate() {
            let result = match self
                .manager_for(Operation::Screenshot, &item.server_id)
                .await
            {
                Ok(manager) => {
                    match timeout(FLEET_NODE_TIMEOUT, capture_unambiguous(&manager, item)).await {
                        Ok(result) => result,
                        Err(_) => Err("Истекло время запроса кадра.".to_owned()),
                    }
                }
                Err(error) => Err(error),
            };
            match result {
                Ok(bytes) if used_bytes + bytes.len() <= MAX_BATCH_IMAGE_BYTES => {
                    used_bytes += bytes.len();
                    contents.push(image_content(&bytes));
                    outcomes.push(
                        json!({"item": index, "status":"ok", "content_index":contents.len()}),
                    );
                }
                Ok(_) => outcomes.push(
                    json!({"item": index, "status":"error", "error":"Превышен размер пакета."}),
                ),
                Err(error) => {
                    outcomes.push(json!({"item": index, "status":"error", "error":error}))
                }
            }
        }
        contents.insert(0, ContentBlock::text(json!({"items":outcomes}).to_string()));
        Ok(CallToolResult::success(contents))
    }

    #[tool(
        description = "Сводка здоровья парка с отдельным результатом для каждого узла.",
        annotations(read_only_hint = true)
    )]
    async fn fleet_health_summary(
        &self,
        Parameters(input): Parameters<FleetInput>,
    ) -> Result<CallToolResult, String> {
        let Snapshot {
            manager, policy, ..
        } = self.snapshot().await?;
        let (nodes, truncated) =
            fleet_nodes(&manager, &policy, Operation::Health, input.server_ids)?;
        let results = read_fleet(&manager, nodes, Operation::Health).await?;
        let reachable = results.iter().filter(|(_, result)| result.is_ok()).count();
        let unavailable = results.len() - reachable;
        let servers: Vec<_> = results
            .into_iter()
            .map(|(id, result)| match result {
                Ok(health) => json!({"server_id": id, "status": "ok", "health": health}),
                Err(error) => json!({"server_id":id,"status":"error","error":error}),
            })
            .collect();
        Ok(json_result(json!({
            "servers":servers,"reachable":reachable,"unavailable":unavailable,
            "truncated_nodes":truncated
        })))
    }

    #[tool(
        description = "Поиск доступных камер в парке по имени или GUID.",
        annotations(read_only_hint = true)
    )]
    async fn fleet_search(
        &self,
        Parameters(input): Parameters<SearchInput>,
    ) -> Result<CallToolResult, String> {
        let query = input.query.trim();
        let limit = input.limit.unwrap_or(MAX_SEARCH_RESULTS);
        if query.is_empty() || query.len() > 256 || !(1..=MAX_SEARCH_RESULTS).contains(&limit) {
            return Err(format!(
                "Введите строку поиска и предел от 1 до {MAX_SEARCH_RESULTS}."
            ));
        }
        let query = query.to_lowercase();
        let Snapshot {
            manager, policy, ..
        } = self.snapshot().await?;
        let (nodes, truncated_nodes) =
            fleet_nodes(&manager, &policy, Operation::ListChannels, input.server_ids)?;
        let results = read_fleet(&manager, nodes, Operation::ListChannels).await?;
        let mut matches = Vec::new();
        let mut errors = Vec::new();
        let mut truncated_results = false;
        for (id, result) in results {
            let mut channels = match result {
                Ok(Value::Array(channels)) => channels,
                Err(error) => {
                    errors.push(json!({"server_id": id, "error":error}));
                    continue;
                }
                Ok(_) => return Err("Получен некорректный список каналов.".to_owned()),
            };
            policy.filter_channels(Operation::ListChannels, &id, &mut channels);
            for channel in channels {
                let found = ["guid", "name"].iter().any(|key| {
                    channel
                        .get(key)
                        .and_then(Value::as_str)
                        .is_some_and(|value| value.to_lowercase().contains(&query))
                });
                if found {
                    if matches.len() >= limit {
                        truncated_results = true;
                        break;
                    }
                    matches.push(json!({"server_id":id,"channel":channel}));
                }
            }
        }
        Ok(json_result(json!({
            "matches":matches,"errors":errors,"truncated_nodes":truncated_nodes,
            "truncated_results":truncated_results
        })))
    }
}

async fn capture_unambiguous(
    manager: &TrassirManager,
    input: &ScreenshotInput,
) -> Result<Vec<u8>, String> {
    require_local_channel(manager, &input.server_id, &input.channel_guid).await?;
    manager
        .screenshot(
            &input.server_id,
            &input.channel_guid,
            input.timestamp.as_deref(),
        )
        .await
        .map_err(sdk_error)
}

async fn require_local_channel(
    manager: &TrassirManager,
    server_id: &str,
    channel_guid: &str,
) -> Result<(), String> {
    let channels = manager.channels(server_id).await.map_err(sdk_error)?;
    let channel = channel_by_guid(channels, channel_guid, None)?;
    if channel.get("server_guid").is_some() {
        return Err("Укажите узел, на котором канал виден как локальный.".to_owned());
    }
    Ok(())
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for TrassirMcpServer {
    fn get_info(&self) -> rmcp::model::ServerConfig {
        let capabilities = rmcp::model::ServerCapabilities::builder()
            .enable_tools()
            .enable_resources()
            .enable_prompts()
            .build();
        rmcp::model::ServerConfig::new(capabilities).with_instructions(
            "Получите server_id через list_servers. Справочники и сценарии доступны через ресурсы и подсказки MCP.",
        )
    }

    async fn list_tools(
        &self,
        request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListToolsResult, rmcp::ErrorData> {
        self.visible_tools(request).await
    }

    async fn list_resources(
        &self,
        request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListResourcesResult, rmcp::ErrorData> {
        crate::reference::resources(request)
    }

    async fn read_resource(
        &self,
        request: rmcp::model::ReadResourceRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ReadResourceResponse, rmcp::ErrorData> {
        crate::reference::read(&request.uri)
    }

    async fn list_prompts(
        &self,
        request: Option<rmcp::model::PaginatedRequestParams>,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::ListPromptsResult, rmcp::ErrorData> {
        crate::reference::prompts(request)
    }

    async fn get_prompt(
        &self,
        request: rmcp::model::GetPromptRequestParams,
        _context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::GetPromptResponse, rmcp::ErrorData> {
        crate::reference::prompt(request)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_lookup_requires_unambiguous_guid() {
        let channels = vec![
            json!({ "guid": "camera", "name": "Касса" }),
            json!({ "guid": "camera", "name": "Вход", "server_guid": "remote" }),
        ];
        assert!(channel_by_guid(channels.clone(), "camera", None).is_err());
        assert!(channel_by_guid(channels.clone(), "Касса", None).is_err());
        assert!(channel_by_guid(channels.clone(), "camera", Some("absent")).is_err());
        let remote = channel_by_guid(channels, "camera", Some("remote")).unwrap();
        assert_eq!(remote["name"], "Вход");
    }
}
