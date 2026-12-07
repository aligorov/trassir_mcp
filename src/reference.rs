//! Public, build-time documentation and operator workflows supplied through MCP.
use rmcp::{
    model::{
        GetPromptRequestParams, GetPromptResponse, GetPromptResult, ListPromptsResult,
        ListResourcesResult, PaginatedRequestParams, Prompt, PromptMessage, ReadResourceResponse,
        ReadResourceResult, Resource, ResourceContents, Role,
    },
    ErrorData,
};

const MARKDOWN: &str = "text/markdown";

struct Document {
    uri: &'static str,
    name: &'static str,
    title: &'static str,
    body: &'static str,
}

const DOCUMENTS: [Document; 2] = [
    Document {
        uri: "trassir://docs/sdk-reference",
        name: "sdk-reference",
        title: "Справочник TRASSIR SDK",
        body: include_str!("../docs/sdk-reference.md"),
    },
    Document {
        uri: "trassir://docs/python-scripting",
        name: "python-scripting",
        title: "Скрипты Python для TRASSIR",
        body: include_str!("../docs/python-scripting.md"),
    },
];

struct Workflow {
    name: &'static str,
    description: &'static str,
    instructions: &'static str,
}

const WORKFLOWS: [Workflow; 2] = [
    Workflow {
        name: "onboard_operator",
        description: "Знакомство оператора с доступными серверами, каналами и справочниками.",
        instructions: "Вызови list_servers и покажи оператору имена и идентификаторы доступных узлов. \
            Предложи выбрать узел. После выбора получи check_server_health и list_channels с его server_id. \
            Покажи число доступных каналов. По просьбе оператора уточни канал через get_channel_info, используя \
            channel_guid и, при неоднозначности, source_server_guid из списка. Объясни доступные действия по \
            trassir://docs/sdk-reference. Если реестр пуст или доступ отклонён, сообщи результат.",
    },
    Workflow {
        name: "audit_server_fleet",
        description: "Сводка доступности и состояния зарегистрированных узлов TRASSIR.",
        instructions: "Получи список доступных узлов через list_servers. Для каждого в пределах запроса \
            оператора вызови check_server_health и list_channels с его server_id. Составь таблицу по узлам \
            с возвращёнными индикаторами здоровья и числом видимых каналов. Для отсутствующего показателя \
            укажи «нет данных». Для отклонённого или неудачного вызова укажи причину по этому узлу и \
            продолжи остальные проверки. Если узлов нет, сообщи о пустом реестре.",
    },
];

fn check_first_page(request: Option<PaginatedRequestParams>) -> Result<(), ErrorData> {
    if request.is_some_and(|params| params.cursor.is_some()) {
        return Err(ErrorData::invalid_params("Unknown catalog cursor", None));
    }
    Ok(())
}

pub fn resources(
    request: Option<PaginatedRequestParams>,
) -> Result<ListResourcesResult, ErrorData> {
    check_first_page(request)?;
    let items = DOCUMENTS
        .iter()
        .map(|doc| {
            Resource::new(doc.uri, doc.name)
                .with_title(doc.title)
                .with_mime_type(MARKDOWN)
                .with_size(doc.body.len() as u64)
        })
        .collect();
    Ok(ListResourcesResult::with_all_items(items))
}

pub fn read(uri: &str) -> Result<ReadResourceResponse, ErrorData> {
    let doc = DOCUMENTS
        .iter()
        .find(|doc| doc.uri == uri)
        .ok_or_else(|| ErrorData::resource_not_found("Unknown reference URI", None))?;
    Ok(ReadResourceResult::new(vec![
        ResourceContents::text(doc.body, doc.uri).with_mime_type(MARKDOWN)
    ])
    .into())
}

pub fn prompts(request: Option<PaginatedRequestParams>) -> Result<ListPromptsResult, ErrorData> {
    check_first_page(request)?;
    Ok(ListPromptsResult::with_all_items(
        WORKFLOWS
            .iter()
            .map(|workflow| Prompt::new(workflow.name, Some(workflow.description), None))
            .collect(),
    ))
}

pub fn prompt(request: GetPromptRequestParams) -> Result<GetPromptResponse, ErrorData> {
    let workflow = WORKFLOWS
        .iter()
        .find(|workflow| workflow.name == request.name)
        .ok_or_else(|| ErrorData::invalid_params("Unknown workflow", None))?;
    if request.arguments.is_some_and(|args| !args.is_empty()) {
        return Err(ErrorData::invalid_params(
            "This workflow takes no arguments",
            None,
        ));
    }
    Ok(GetPromptResult::new(vec![PromptMessage::new_text(
        Role::User,
        workflow.instructions,
    )])
    .with_description(workflow.description)
    .into())
}
