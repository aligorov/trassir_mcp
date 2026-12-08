use crate::{
    admin::{record_audit, ROLE as ADMIN_ROLE},
    config::{now_unix_secs, ConfigDb, ServerConfig},
    config_backup::export_bundle,
    telegram::{
        build_telegram_client, escape_html, format_vms_event_message, send_telegram_message,
        send_telegram_photo,
    },
    trassir::{ExportVmsConfigParams, TrassirManager},
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use reqwest::Client as HttpClient;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, Semaphore};
use tokio::time::{sleep, timeout};
use tokio_postgres::Client as PgClient;

const TICK_INTERVAL: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_JOBS: usize = 2;
const LEGACY_POLLER_TICK_SECS: u64 = 15;

pub(crate) const ALLOWED_ACTION_KINDS: &[&str] = &[
    "fleet_health_watch",
    "camera_inventory_diff",
    "vms_events_watcher",
    "trassir_vms_config_backup",
    "mcp_registry_maintenance",
    "vms_user_security_audit",
];

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchedulerJob {
    pub id: String,
    pub slug: Option<String>,
    pub name: String,
    pub description: String,
    pub action_kind: String,
    pub enabled: bool,
    pub schedule_kind: String,
    pub interval_secs: Option<i32>,
    pub cron_expr: Option<String>,
    pub tz_offset_mins: i32,
    pub server_ids: Vec<String>,
    pub params: Value,
    pub cooldown_secs: i32,
    pub timeout_secs: i32,
    pub notify_telegram: bool,
    pub telegram_chat_id: Option<String>,
    pub telegram_thread_id: Option<i64>,
    pub next_run_at: String,
    pub last_run_at: Option<String>,
    pub last_status: Option<String>,
    pub last_summary: String,
    pub last_error: String,
    pub last_duration_ms: Option<i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SchedulerRun {
    pub id: i64,
    pub job_id: String,
    pub job_name: String,
    pub action_kind: String,
    pub trigger_kind: String,
    pub started_at: String,
    pub finished_at: Option<String>,
    pub status: String,
    pub summary: String,
    pub details: Value,
    pub duration_ms: Option<i32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VmsConfigSnapshotMeta {
    pub id: String,
    pub server_id: String,
    pub sha256_hex: String,
    pub diff_summary: String,
    pub created_at: String,
    pub size_bytes: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RegistrySnapshotMeta {
    pub id: String,
    pub sha256_hex: String,
    pub includes_secrets: bool,
    pub created_at: String,
    pub size_bytes: i32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerPollStatusDto {
    pub server_id: String,
    pub health_ok: Option<bool>,
    pub health: Option<Value>,
    pub health_error: Option<String>,
    pub health_polled_at: Option<String>,
    pub health_duration_ms: Option<i32>,
    pub channels_count: Option<i32>,
    pub channels_error: Option<String>,
    pub channels_polled_at: Option<String>,
    pub objects_count: Option<i32>,
    pub objects_error: Option<String>,
    pub objects_polled_at: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RunJobOutcome {
    pub ok: bool,
    pub run_id: Option<i64>,
    pub status: String,
    pub summary: String,
    pub details: Value,
    pub duration_ms: i32,
}

#[derive(Debug)]
pub(crate) enum CheckServerError {
    Busy,
    InvalidConfig,
    Timeout,
    Upstream,
}

#[derive(Clone)]
struct ClaimedJob {
    id: String,
    name: String,
    action_kind: String,
    schedule_kind: String,
    interval_secs: Option<i32>,
    cron_expr: Option<String>,
    tz_offset_mins: i32,
    server_ids: Vec<String>,
    params: Value,
    cooldown_secs: i32,
    timeout_secs: i32,
    notify_telegram: bool,
    telegram_chat_id: Option<String>,
    telegram_thread_id: Option<i64>,
}

struct ManagerState {
    configs: HashMap<String, ServerConfig>,
    enabled_ids: Vec<String>,
    manager: TrassirManager,
}

#[derive(Clone)]
struct TelegramTargetCfg {
    enabled: bool,
    notify_vms_events: bool,
    bot_token: String,
    default_chat_id: String,
    default_thread_id: Option<i64>,
    vms_thread_id: Option<i64>,
    vms_event_types: Vec<String>,
}

#[derive(Clone)]
pub(crate) struct SchedulerHandle {
    db: ConfigDb,
    manager_state: Arc<Mutex<Option<ManagerState>>>,
    last_manual_check: Arc<Mutex<Option<Instant>>>,
    tg_client: Option<HttpClient>,
    run_gate: Arc<Semaphore>,
    wake: Arc<Notify>,
}

impl SchedulerHandle {
    pub fn new(db: ConfigDb) -> Self {
        Self {
            db,
            manager_state: Arc::new(Mutex::new(None)),
            last_manual_check: Arc::new(Mutex::new(None)),
            tg_client: build_telegram_client().ok(),
            run_gate: Arc::new(Semaphore::new(MAX_CONCURRENT_JOBS)),
            wake: Arc::new(Notify::new()),
        }
    }

    pub fn wake(&self) {
        self.wake.notify_one();
    }

    pub fn spawn_background(&self) {
        let handle = self.clone();
        tokio::spawn(async move {
            sleep(Duration::from_secs(2)).await;
            let mut legacy_last_ts: HashMap<String, String> = HashMap::new();
            let mut next_legacy_poll = Instant::now();
            loop {
                let mut wait_for = TICK_INTERVAL;
                match handle.db.connect(ADMIN_ROLE).await {
                    Ok(pg) => {
                        if schema_installed(&pg).await {
                            handle.run_due_cycle(&pg).await;
                        } else if has_telegram_secret_fn(&pg).await {
                            if Instant::now() >= next_legacy_poll {
                                let interval = handle
                                    .run_legacy_vms_tick(&pg, &mut legacy_last_ts)
                                    .await
                                    .clamp(5, 300);
                                next_legacy_poll = Instant::now() + Duration::from_secs(interval);
                            }
                            wait_for = next_legacy_poll
                                .saturating_duration_since(Instant::now())
                                .min(TICK_INTERVAL)
                                .max(Duration::from_secs(1));
                        }
                    }
                    Err(err) => {
                        tracing::debug!(error = %err, "scheduler db connect skipped");
                    }
                }
                tokio::select! {
                    _ = sleep(wait_for) => {}
                    _ = handle.wake.notified() => {}
                }
            }
        });
    }

    pub async fn check_server_health_persistent(
        &self,
        id: &str,
        single_row: &tokio_postgres::Row,
    ) -> std::result::Result<Value, CheckServerError> {
        let cfg =
            ServerConfig::from_row(single_row).map_err(|_| CheckServerError::InvalidConfig)?;
        {
            let mut last_check = self
                .last_manual_check
                .try_lock()
                .map_err(|_| CheckServerError::Busy)?;
            if last_check.is_some_and(|last| last.elapsed() < Duration::from_secs(5)) {
                return Err(CheckServerError::Busy);
            }
            *last_check = Some(Instant::now());
        }

        let manager = {
            let mut guard = self.manager_state.lock().await;
            let mut configs = guard
                .as_ref()
                .map(|s| s.configs.clone())
                .unwrap_or_default();
            let mut enabled_ids = guard
                .as_ref()
                .map(|s| s.enabled_ids.clone())
                .unwrap_or_default();
            configs.insert(id.to_owned(), cfg.clone());
            let next_mgr = match guard.as_ref() {
                Some(prev) => prev.manager.reconfigured(configs.clone()),
                None => TrassirManager::new(configs.clone()),
            }
            .map_err(|_| CheckServerError::InvalidConfig)?;
            let is_enabled = single_row.try_get::<_, bool>("enabled").unwrap_or(true);
            if is_enabled && !enabled_ids.iter().any(|x| x == id) {
                enabled_ids.push(id.to_owned());
                enabled_ids.sort();
            } else if !is_enabled {
                enabled_ids.retain(|x| x != id);
            }
            *guard = Some(ManagerState {
                configs,
                enabled_ids,
                manager: next_mgr.clone(),
            });
            next_mgr
        };

        let started = Instant::now();
        let res = timeout(Duration::from_secs(12), manager.health(id)).await;
        let duration_ms = i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);

        match res {
            Err(_) => {
                self.record_poll_health_if_installed(
                    id,
                    false,
                    "",
                    Some("Регистратор не ответил вовремя"),
                    duration_ms,
                )
                .await;
                Err(CheckServerError::Timeout)
            }
            Ok(Err(err)) => {
                let short = short_err(&err);
                self.record_poll_health_if_installed(id, false, "", Some(&short), duration_ms)
                    .await;
                Err(CheckServerError::Upstream)
            }
            Ok(Ok(health)) => {
                self.record_poll_health_if_installed(
                    id,
                    true,
                    &health.to_string(),
                    None,
                    duration_ms,
                )
                .await;
                Ok(health)
            }
        }
    }

    async fn record_poll_health_if_installed(
        &self,
        server_id: &str,
        ok: bool,
        health_json: &str,
        error: Option<&str>,
        duration_ms: i32,
    ) {
        let Ok(pg) = self.db.connect(ADMIN_ROLE).await else {
            return;
        };
        if !schema_installed(&pg).await {
            return;
        }
        let _ = pg
            .execute(
                "SELECT mcp_admin.upsert_server_poll_health($1, $2, $3, $4, $5)",
                &[&server_id, &ok, &health_json, &error, &duration_ms],
            )
            .await;
    }

    pub async fn run_job_now(&self, id: &str) -> Result<RunJobOutcome> {
        let pg = self
            .db
            .connect(ADMIN_ROLE)
            .await
            .context("Не удалось подключиться к PostgreSQL")?;
        ensure!(
            schema_installed(&pg).await,
            "Схема планировщика не применена"
        );
        let row = pg
            .query_opt(
                "SELECT * FROM mcp_admin.claim_scheduler_job_by_id($1)",
                &[&id],
            )
            .await
            .context("Не удалось поставить задачу в выполнение")?
            .ok_or_else(|| anyhow!("Задача уже выполняется или не найдена"))?;
        let job = parse_claimed_job(&row)?;
        let outcome = self.execute_claimed_job(&pg, job, "manual").await;
        Ok(outcome)
    }

    async fn run_due_cycle(&self, pg: &PgClient) {
        let rows = match pg
            .query(
                "SELECT * FROM mcp_admin.claim_due_scheduler_jobs($1)",
                &[&(MAX_CONCURRENT_JOBS as i32 * 2)],
            )
            .await
        {
            Ok(rows) => rows,
            Err(err) => {
                tracing::warn!(error = %err, "claim_due_scheduler_jobs failed");
                return;
            }
        };
        if rows.is_empty() {
            return;
        }
        let mut tasks = Vec::with_capacity(rows.len());
        for row in rows {
            let Ok(job) = parse_claimed_job(&row) else {
                continue;
            };
            let handle = self.clone();
            tasks.push(tokio::spawn(async move {
                let _permit = handle.run_gate.acquire().await;
                match handle.db.connect(ADMIN_ROLE).await {
                    Ok(job_pg) => {
                        let _ = handle.execute_claimed_job(&job_pg, job, "schedule").await;
                    }
                    Err(err) => {
                        tracing::warn!(error = %err, "scheduler job failed to connect to pg");
                    }
                }
            }));
        }
        for task in tasks {
            let _ = task.await;
        }
    }

    async fn execute_claimed_job(
        &self,
        pg: &PgClient,
        job: ClaimedJob,
        trigger_kind: &str,
    ) -> RunJobOutcome {
        let started = Instant::now();
        let run_id = pg
            .query_one(
                "SELECT mcp_admin.start_scheduler_run($1, $2)",
                &[&job.id, &trigger_kind],
            )
            .await
            .ok()
            .and_then(|r| r.try_get::<_, i64>(0).ok());

        let timeout_secs = u64::try_from(job.timeout_secs.clamp(5, 600)).unwrap_or(60);
        let outcome = match timeout(
            Duration::from_secs(timeout_secs),
            self.dispatch_job(pg, &job, trigger_kind),
        )
        .await
        {
            Ok(Ok(mut out)) => {
                out.run_id = run_id;
                out
            }
            Ok(Err(err)) => {
                let msg = short_err(&err);
                RunJobOutcome {
                    ok: false,
                    run_id,
                    status: "error".into(),
                    summary: msg.clone(),
                    details: json!({ "error": msg }),
                    duration_ms: 0,
                }
            }
            Err(_) => RunJobOutcome {
                ok: false,
                run_id,
                status: "error".into(),
                summary: format!("Превышен таймаут задачи ({timeout_secs} с)"),
                details: json!({ "timeout_secs": timeout_secs }),
                duration_ms: 0,
            },
        };

        let duration_ms = i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);
        let now_epoch = now_unix_secs();
        let next_run_epoch = compute_next_run_epoch(
            &job.schedule_kind,
            job.interval_secs,
            job.cron_expr.as_deref(),
            job.tz_offset_mins,
            now_epoch,
        )
        .unwrap_or(now_epoch + 60);

        if let Some(rid) = run_id {
            let details_str = outcome.details.to_string();
            let _ = pg
                .execute(
                    "SELECT mcp_admin.finish_scheduler_run($1, $2, $3, $4, $5, $6, $7)",
                    &[
                        &rid,
                        &job.id,
                        &outcome.status,
                        &outcome.summary,
                        &details_str,
                        &duration_ms,
                        &next_run_epoch,
                    ],
                )
                .await;
        }

        if trigger_kind == "manual" || outcome.status == "error" || outcome.status == "partial" {
            record_audit(
                &self.db,
                "scheduler",
                "scheduler",
                &job.action_kind,
                &job.name,
                &outcome.status,
                &outcome.summary,
            )
            .await;
        }

        RunJobOutcome {
            duration_ms,
            ..outcome
        }
    }

    async fn dispatch_job(
        &self,
        pg: &PgClient,
        job: &ClaimedJob,
        trigger_kind: &str,
    ) -> Result<RunJobOutcome> {
        match job.action_kind.as_str() {
            "fleet_health_watch" => self.action_fleet_health_watch(pg, job, trigger_kind).await,
            "camera_inventory_diff" => {
                self.action_camera_inventory_diff(pg, job, trigger_kind)
                    .await
            }
            "vms_events_watcher" => self.action_vms_events_watcher(pg, job, trigger_kind).await,
            "trassir_vms_config_backup" => {
                self.action_trassir_vms_config_backup(pg, job, trigger_kind)
                    .await
            }
            "mcp_registry_maintenance" => self.action_mcp_registry_maintenance(pg, job).await,
            "vms_user_security_audit" => {
                self.action_vms_user_security_audit(pg, job, trigger_kind)
                    .await
            }
            other => bail!("Неизвестный тип задачи планировщика: {other}"),
        }
    }

    async fn sync_manager(
        &self,
        pg: &PgClient,
    ) -> Result<(TrassirManager, HashMap<String, ServerConfig>, Vec<String>)> {
        let id_rows = pg
            .query("SELECT id FROM mcp_admin.list_servers() ORDER BY id", &[])
            .await
            .context("Не удалось загрузить список серверов")?;
        let mut configs = HashMap::new();
        let mut enabled_ids = Vec::new();
        for row in id_rows {
            let id: String = row.try_get("id")?;
            let Some(crow) = pg
                .query_opt("SELECT * FROM mcp_admin.connection($1)", &[&id])
                .await?
            else {
                continue;
            };
            let enabled: bool = crow.try_get("enabled").unwrap_or(false);
            let Ok(cfg) = ServerConfig::from_row(&crow) else {
                continue;
            };
            if enabled {
                enabled_ids.push(id.clone());
            }
            configs.insert(id, cfg);
        }
        enabled_ids.sort();

        let mut guard = self.manager_state.lock().await;
        let manager = match guard.as_ref() {
            Some(prev) if prev.configs == configs => prev.manager.clone(),
            Some(prev) => prev.manager.reconfigured(configs.clone())?,
            None => TrassirManager::new(configs.clone())?,
        };
        *guard = Some(ManagerState {
            configs: configs.clone(),
            enabled_ids: enabled_ids.clone(),
            manager: manager.clone(),
        });
        Ok((manager, configs, enabled_ids))
    }

    async fn action_fleet_health_watch(
        &self,
        pg: &PgClient,
        job: &ClaimedJob,
        _trigger_kind: &str,
    ) -> Result<RunJobOutcome> {
        let (manager, configs, enabled_ids) = self.sync_manager(pg).await?;
        let targets = select_targets(&enabled_ids, &job.server_ids);
        if targets.is_empty() {
            return Ok(RunJobOutcome {
                ok: true,
                run_id: None,
                status: "skipped".into(),
                summary: "Нет активных серверов для опроса здоровья".into(),
                details: json!({ "servers": [] }),
                duration_ms: 0,
            });
        }

        let min_archive_days = param_f64(&job.params, "min_archive_days", 0.0).max(0.0);
        let max_cpu_load = param_f64(&job.params, "max_cpu_load", 95.0).clamp(1.0, 100.0);
        let fail_threshold = param_u64(&job.params, "fail_threshold", 2).clamp(1, 20);
        let cooldown_secs = i64::from(job.cooldown_secs.max(0));
        let now_epoch = now_unix_secs();

        let mut state_map = load_state_object(pg, &job.id, "servers").await;
        let tg = load_telegram_target(pg).await;

        let mut ok_count = 0usize;
        let mut issue_count = 0usize;
        let mut server_results = Vec::with_capacity(targets.len());

        for sid in &targets {
            let server_name = configs
                .get(sid)
                .map(|c| c.name.as_str())
                .unwrap_or(sid.as_str());
            let started = Instant::now();
            let health_res = timeout(Duration::from_secs(12), manager.health(sid)).await;
            let dur_ms = i32::try_from(started.elapsed().as_millis()).unwrap_or(i32::MAX);

            let mut entry = state_map
                .get(sid)
                .and_then(Value::as_object)
                .cloned()
                .unwrap_or_default();
            let prev_fails = entry.get("fails").and_then(Value::as_u64).unwrap_or(0);
            let prev_alert_epoch = entry
                .get("last_alert_epoch")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            let prev_issue = entry
                .get("active_issue")
                .and_then(Value::as_str)
                .map(str::to_owned);
            let prev_uptime = entry.get("last_uptime").and_then(Value::as_f64);

            let mut current_issue: Option<String> = None;
            let mut rebooted = false;

            match health_res {
                Err(_) => {
                    let msg = "таймаут /health (12 с)".to_owned();
                    let _ = pg
                        .execute(
                            "SELECT mcp_admin.upsert_server_poll_health($1, $2, $3, $4, $5)",
                            &[sid, &false, &"", &Some(&msg), &dur_ms],
                        )
                        .await;
                    current_issue = Some(msg);
                }
                Ok(Err(err)) => {
                    let msg = short_err(&err);
                    let _ = pg
                        .execute(
                            "SELECT mcp_admin.upsert_server_poll_health($1, $2, $3, $4, $5)",
                            &[sid, &false, &"", &Some(&msg), &dur_ms],
                        )
                        .await;
                    current_issue = Some(msg);
                }
                Ok(Ok(health)) => {
                    ok_count += 1;
                    let health_str = health.to_string();
                    let _ = pg
                        .execute(
                            "SELECT mcp_admin.upsert_server_poll_health($1, $2, $3, $4, $5)",
                            &[sid, &true, &health_str, &Option::<&str>::None, &dur_ms],
                        )
                        .await;

                    let mut issues = Vec::new();
                    if let Some(uptime) = health_num(&health, "uptime") {
                        if let Some(prev_up) = prev_uptime {
                            if prev_up > 600.0 && uptime + 60.0 < prev_up {
                                rebooted = true;
                            }
                        }
                        entry.insert("last_uptime".into(), json!(uptime));
                    }
                    if health_num(&health, "database").is_some_and(|v| v <= 0.0) {
                        issues.push("база данных VMS недоступна (database=0)".to_owned());
                    }
                    if health_num(&health, "disks").is_some_and(|v| v <= 0.0) {
                        issues.push("проблема с дисками (disks=0)".to_owned());
                    }
                    if min_archive_days > 0.0 {
                        if let Some(days) = health_num(&health, "disks_stat_main_days") {
                            if days < min_archive_days {
                                issues.push(format!(
                                    "глубина архива {days:.1} дн. ниже порога {min_archive_days:.1} дн."
                                ));
                            }
                        }
                    }
                    if let Some(cpu) = health_num(&health, "cpu_load") {
                        if cpu > max_cpu_load {
                            issues.push(format!("высокая загрузка CPU {cpu:.0}%"));
                        }
                    }
                    if !issues.is_empty() {
                        current_issue = Some(issues.join("; "));
                    }
                }
            }

            if let Some(issue) = &current_issue {
                issue_count += 1;
                let fails = prev_fails + 1;
                entry.insert("fails".into(), json!(fails));
                entry.insert("active_issue".into(), json!(issue));
                let can_alert = fails >= fail_threshold
                    && (prev_alert_epoch == 0 || now_epoch - prev_alert_epoch >= cooldown_secs);
                if can_alert && job.notify_telegram {
                    let msg = format!(
                        "🔴 <b>Проблема здоровья TRASSIR</b>\n<b>Сервер:</b> {} (<code>{}</code>)\n<b>Причина:</b> {}\n<b>Попытка:</b> {}",
                        escape_html(server_name),
                        escape_html(sid),
                        escape_html(issue),
                        fails
                    );
                    if self.send_job_telegram(tg.as_ref(), job, &msg).await.is_ok() {
                        entry.insert("last_alert_epoch".into(), json!(now_epoch));
                        entry.insert("alerted".into(), json!(true));
                    }
                }
            } else {
                let was_alerted = entry
                    .get("alerted")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if was_alerted && prev_issue.is_some() && job.notify_telegram {
                    let msg = format!(
                        "🟢 <b>Сервер TRASSIR восстановлен</b>\n<b>Сервер:</b> {} (<code>{}</code>)",
                        escape_html(server_name),
                        escape_html(sid)
                    );
                    let _ = self.send_job_telegram(tg.as_ref(), job, &msg).await;
                }
                if rebooted && job.notify_telegram {
                    let msg = format!(
                        "🔄 <b>Перезагрузка сервера TRASSIR</b>\n<b>Сервер:</b> {} (<code>{}</code>)",
                        escape_html(server_name),
                        escape_html(sid)
                    );
                    let _ = self.send_job_telegram(tg.as_ref(), job, &msg).await;
                }
                entry.insert("fails".into(), json!(0));
                entry.remove("active_issue");
                entry.insert("alerted".into(), json!(false));
            }

            server_results.push(json!({
                "server_id": sid,
                "ok": current_issue.is_none(),
                "issue": current_issue,
                "duration_ms": dur_ms,
                "rebooted": rebooted,
            }));
            state_map.insert(sid.clone(), Value::Object(entry));
        }

        save_state_object(pg, &job.id, "servers", &state_map).await;
        let status = if issue_count == 0 {
            "ok"
        } else if ok_count > 0 {
            "partial"
        } else {
            "error"
        };
        let summary = format!(
            "Опрошено серверов: {} (в норме: {}, проблем: {})",
            targets.len(),
            targets.len().saturating_sub(issue_count),
            issue_count
        );
        Ok(RunJobOutcome {
            ok: issue_count == 0,
            run_id: None,
            status: status.into(),
            summary,
            details: json!({ "servers": server_results }),
            duration_ms: 0,
        })
    }

    async fn action_camera_inventory_diff(
        &self,
        pg: &PgClient,
        job: &ClaimedJob,
        _trigger_kind: &str,
    ) -> Result<RunJobOutcome> {
        let (manager, configs, enabled_ids) = self.sync_manager(pg).await?;
        let targets: Vec<String> = select_targets(&enabled_ids, &job.server_ids)
            .into_iter()
            .filter(|id| configs.get(id).is_some_and(|c| c.sdk_password.is_some()))
            .collect();
        if targets.is_empty() {
            return Ok(RunJobOutcome {
                ok: true,
                run_id: None,
                status: "skipped".into(),
                summary: "Нет активных серверов с SDK-паролем".into(),
                details: json!({ "servers": [] }),
                duration_ms: 0,
            });
        }

        let include_objects = param_bool(&job.params, "include_objects", true);
        let alert_on_diff = param_bool(&job.params, "alert_on_diff", true);
        let mut baseline_map = load_state_object(pg, &job.id, "inventory").await;
        let tg = load_telegram_target(pg).await;

        let mut ok_count = 0usize;
        let mut total_changes = 0usize;
        let mut results = Vec::with_capacity(targets.len());

        for sid in &targets {
            let server_name = configs
                .get(sid)
                .map(|c| c.name.as_str())
                .unwrap_or(sid.as_str());
            let ch_res = timeout(
                Duration::from_secs(20),
                manager.channels_with_fresh(sid, true),
            )
            .await;

            match ch_res {
                Err(_) => {
                    let msg = "таймаут /channels".to_owned();
                    let _ = pg
                        .execute(
                            "SELECT mcp_admin.upsert_server_poll_channels($1, $2, $3, $4)",
                            &[sid, &"", &Option::<i32>::None, &Some(&msg)],
                        )
                        .await;
                    results.push(json!({ "server_id": sid, "error": msg }));
                }
                Ok(Err(err)) => {
                    let msg = short_err(&err);
                    let _ = pg
                        .execute(
                            "SELECT mcp_admin.upsert_server_poll_channels($1, $2, $3, $4)",
                            &[sid, &"", &Option::<i32>::None, &Some(&msg)],
                        )
                        .await;
                    results.push(json!({ "server_id": sid, "error": msg }));
                }
                Ok(Ok(channels)) => {
                    ok_count += 1;
                    let count = i32::try_from(channels.len()).unwrap_or(i32::MAX);
                    let ch_json = Value::Array(channels.clone()).to_string();
                    let _ = pg
                        .execute(
                            "SELECT mcp_admin.upsert_server_poll_channels($1, $2, $3, $4)",
                            &[sid, &ch_json, &Some(count), &Option::<&str>::None],
                        )
                        .await;

                    let mut current_map = Map::new();
                    for ch in &channels {
                        if let Some(guid) = ch.get("guid").and_then(Value::as_str) {
                            let name = ch
                                .get("name")
                                .and_then(Value::as_str)
                                .unwrap_or(guid)
                                .to_owned();
                            current_map.insert(guid.to_owned(), json!(name));
                        }
                    }

                    let mut added = Vec::new();
                    let mut removed = Vec::new();
                    if let Some(prev_obj) = baseline_map.get(sid).and_then(Value::as_object) {
                        for (guid, val) in &current_map {
                            if !prev_obj.contains_key(guid) {
                                added.push(format!(
                                    "{} (<code>{}</code>)",
                                    escape_html(val.as_str().unwrap_or(guid)),
                                    escape_html(guid)
                                ));
                            }
                        }
                        for (guid, val) in prev_obj {
                            if !current_map.contains_key(guid) {
                                removed.push(format!(
                                    "{} (<code>{}</code>)",
                                    escape_html(val.as_str().unwrap_or(guid)),
                                    escape_html(guid)
                                ));
                            }
                        }
                    }

                    baseline_map.insert(sid.clone(), Value::Object(current_map));
                    let changed = added.len() + removed.len();
                    total_changes += changed;

                    if changed > 0 && alert_on_diff && job.notify_telegram {
                        let mut lines = vec![format!(
                            "📷 <b>Изменение инвентаря камер TRASSIR</b>\n<b>Сервер:</b> {} (<code>{}</code>)",
                            escape_html(server_name),
                            escape_html(sid)
                        )];
                        if !added.is_empty() {
                            lines.push(format!(
                                "➕ <b>Добавлено ({}):</b> {}",
                                added.len(),
                                added
                                    .iter()
                                    .take(10)
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ));
                        }
                        if !removed.is_empty() {
                            lines.push(format!(
                                "➖ <b>Удалено ({}):</b> {}",
                                removed.len(),
                                removed
                                    .iter()
                                    .take(10)
                                    .cloned()
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            ));
                        }
                        let _ = self
                            .send_job_telegram(tg.as_ref(), job, &lines.join("\n"))
                            .await;
                    }

                    let mut obj_count_out = None;
                    if include_objects {
                        match timeout(
                            Duration::from_secs(20),
                            manager.objects_with_fresh(sid, true),
                        )
                        .await
                        {
                            Ok(Ok(objects)) => {
                                let oc = i32::try_from(objects.len()).unwrap_or(i32::MAX);
                                let obj_json = Value::Array(objects).to_string();
                                let _ = pg
                                    .execute(
                                        "SELECT mcp_admin.upsert_server_poll_objects($1, $2, $3, $4)",
                                        &[sid, &obj_json, &Some(oc), &Option::<&str>::None],
                                    )
                                    .await;
                                obj_count_out = Some(oc);
                            }
                            Ok(Err(err)) => {
                                let msg = short_err(&err);
                                let _ = pg
                                    .execute(
                                        "SELECT mcp_admin.upsert_server_poll_objects($1, $2, $3, $4)",
                                        &[sid, &"", &Option::<i32>::None, &Some(&msg)],
                                    )
                                    .await;
                            }
                            Err(_) => {
                                let msg = "таймаут /objects/".to_owned();
                                let _ = pg
                                    .execute(
                                        "SELECT mcp_admin.upsert_server_poll_objects($1, $2, $3, $4)",
                                        &[sid, &"", &Option::<i32>::None, &Some(&msg)],
                                    )
                                    .await;
                            }
                        }
                    }

                    results.push(json!({
                        "server_id": sid,
                        "channels": count,
                        "objects": obj_count_out,
                        "added": added.len(),
                        "removed": removed.len(),
                    }));
                }
            }
        }

        save_state_object(pg, &job.id, "inventory", &baseline_map).await;
        let status = if ok_count == targets.len() {
            "ok"
        } else if ok_count > 0 {
            "partial"
        } else {
            "error"
        };
        let summary = format!(
            "Обновлено серверов: {}/{}, изменений камер: {}",
            ok_count,
            targets.len(),
            total_changes
        );
        Ok(RunJobOutcome {
            ok: ok_count == targets.len(),
            run_id: None,
            status: status.into(),
            summary,
            details: json!({ "servers": results }),
            duration_ms: 0,
        })
    }

    async fn action_vms_events_watcher(
        &self,
        pg: &PgClient,
        job: &ClaimedJob,
        _trigger_kind: &str,
    ) -> Result<RunJobOutcome> {
        let tg = load_telegram_target(pg).await;
        let use_tg_settings = param_bool(&job.params, "use_telegram_settings", true);
        let Some(ref tg_cfg) = tg else {
            return Ok(RunJobOutcome {
                ok: true,
                run_id: None,
                status: "skipped".into(),
                summary: "Telegram не настроен (отключён или нет bot_token/chat_id)".into(),
                details: json!({}),
                duration_ms: 0,
            });
        };
        if !tg_cfg.enabled || (use_tg_settings && !tg_cfg.notify_vms_events) {
            return Ok(RunJobOutcome {
                ok: true,
                run_id: None,
                status: "skipped".into(),
                summary: "Поток событий VMS выключен в настройках Telegram".into(),
                details: json!({}),
                duration_ms: 0,
            });
        }

        let (manager, configs, enabled_ids) = self.sync_manager(pg).await?;
        let targets: Vec<String> = select_targets(&enabled_ids, &job.server_ids)
            .into_iter()
            .filter(|id| configs.get(id).is_some_and(|c| c.sdk_password.is_some()))
            .collect();
        if targets.is_empty() {
            return Ok(RunJobOutcome {
                ok: true,
                run_id: None,
                status: "skipped".into(),
                summary: "Нет активных серверов с SDK-паролем".into(),
                details: json!({}),
                duration_ms: 0,
            });
        }

        let param_types: Vec<String> = job
            .params
            .get("event_types")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(|s| s.trim().to_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default();
        let filters: HashSet<String> = if !param_types.is_empty() {
            param_types.into_iter().collect()
        } else {
            tg_cfg
                .vms_event_types
                .iter()
                .map(|s| s.to_lowercase())
                .collect()
        };
        let attach_screenshot = param_bool(&job.params, "attach_screenshot", false);
        let max_per_tick = usize::try_from(param_u64(&job.params, "max_messages_per_tick", 5))
            .unwrap_or(5)
            .clamp(1, 20);

        let mut cursors = load_state_object(pg, &job.id, "last_ts").await;
        let mut total_forwarded = 0usize;
        let mut servers_checked = 0usize;

        for sid in &targets {
            let server_name = configs
                .get(sid)
                .map(|c| c.name.as_str())
                .unwrap_or(sid.as_str());
            let Ok(Ok(events)) = timeout(Duration::from_secs(8), manager.recent_events(sid)).await
            else {
                continue;
            };
            servers_checked += 1;
            let newest = events
                .iter()
                .filter_map(|e| e.get("timestamp").and_then(Value::as_str))
                .max()
                .map(str::to_owned);
            let Some(prev_ts) = cursors.get(sid).and_then(Value::as_str).map(str::to_owned) else {
                if let Some(ts) = newest {
                    cursors.insert(sid.clone(), json!(ts));
                }
                continue;
            };

            let mut matched: Vec<&Value> = events
                .iter()
                .filter(|ev| {
                    let Some(ts) = ev.get("timestamp").and_then(Value::as_str) else {
                        return false;
                    };
                    if ts <= prev_ts.as_str() {
                        return false;
                    }
                    let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
                    let lower = ev_type.to_lowercase();
                    filters.is_empty() || filters.iter().any(|f| lower.contains(f.as_str()))
                })
                .collect();
            matched.sort_by_key(|ev| ev.get("timestamp").and_then(Value::as_str).unwrap_or(""));

            if !matched.is_empty() {
                let channel_names = load_channel_name_map(pg, sid).await;
                let chat_id = job
                    .telegram_chat_id
                    .as_deref()
                    .unwrap_or(&tg_cfg.default_chat_id);
                let thread_id = job
                    .telegram_thread_id
                    .or(tg_cfg.vms_thread_id)
                    .or(tg_cfg.default_thread_id);

                let (send_individual, overflow) = if matched.len() > max_per_tick {
                    (max_per_tick.saturating_sub(1), &matched[max_per_tick - 1..])
                } else {
                    (matched.len(), &[][..])
                };

                for ev in &matched[..send_individual] {
                    let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
                    let raw_origin = ev.get("origin").and_then(Value::as_str);
                    let origin_label = raw_origin.map(|o| {
                        channel_names
                            .get(o)
                            .map(|n| format!("{n} ({o})"))
                            .unwrap_or_else(|| o.to_owned())
                    });
                    let text = format_vms_event_message(
                        sid,
                        server_name,
                        ev_type,
                        origin_label.as_deref(),
                        ev.get("username").and_then(Value::as_str),
                        ev.get("ip_address").and_then(Value::as_str),
                        ev.get("timestamp").and_then(Value::as_str),
                    );
                    let mut sent_ok = false;
                    if let Some(ref client) = self.tg_client {
                        let photo_guid = raw_origin.filter(|o| channel_names.contains_key(*o));
                        if attach_screenshot {
                            if let Some(ch_guid) = photo_guid {
                                if let Ok(Ok(jpeg)) = timeout(
                                    Duration::from_secs(5),
                                    manager.screenshot_with_fresh(sid, ch_guid, None, false),
                                )
                                .await
                                {
                                    sent_ok = send_telegram_photo(
                                        client,
                                        &tg_cfg.bot_token,
                                        chat_id,
                                        thread_id,
                                        &jpeg,
                                        &text,
                                    )
                                    .await
                                    .is_ok();
                                }
                            }
                        }
                        if !sent_ok {
                            sent_ok = send_telegram_message(
                                client,
                                &tg_cfg.bot_token,
                                chat_id,
                                thread_id,
                                &text,
                            )
                            .await
                            .is_ok();
                        }
                    }
                    let audit_status = if sent_ok {
                        total_forwarded += 1;
                        "ok"
                    } else {
                        "error"
                    };
                    record_audit(
                        &self.db,
                        "scheduler",
                        "telegram",
                        "vms_event",
                        sid,
                        audit_status,
                        ev_type,
                    )
                    .await;
                }

                if !overflow.is_empty() {
                    let mut counts: BTreeMap<String, usize> = BTreeMap::new();
                    for ev in overflow {
                        let key = ev
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or("Unknown")
                            .to_owned();
                        *counts.entry(key).or_insert(0) += 1;
                    }
                    let breakdown = counts
                        .into_iter()
                        .map(|(k, v)| format!("• <code>{}</code>: {}", escape_html(&k), v))
                        .collect::<Vec<_>>()
                        .join("\n");
                    let digest = format!(
                        "📊 <b>Сводка всплеска событий TRASSIR</b>\n<b>Сервер:</b> {} (<code>{}</code>)\n<b>Свёрнуто событий:</b> {}\n{}",
                        escape_html(server_name),
                        escape_html(sid),
                        overflow.len(),
                        breakdown
                    );
                    if let Some(ref client) = self.tg_client {
                        if send_telegram_message(
                            client,
                            &tg_cfg.bot_token,
                            chat_id,
                            thread_id,
                            &digest,
                        )
                        .await
                        .is_ok()
                        {
                            total_forwarded += overflow.len();
                        }
                    }
                }
            }

            if let Some(ts) = newest {
                if ts > prev_ts {
                    cursors.insert(sid.clone(), json!(ts));
                }
            }
        }

        save_state_object(pg, &job.id, "last_ts", &cursors).await;
        Ok(RunJobOutcome {
            ok: true,
            run_id: None,
            status: "ok".into(),
            summary: format!(
                "Проверено серверов: {}, отправлено событий: {}",
                servers_checked, total_forwarded
            ),
            details: json!({
                "servers_checked": servers_checked,
                "events_forwarded": total_forwarded,
            }),
            duration_ms: 0,
        })
    }

    async fn action_trassir_vms_config_backup(
        &self,
        pg: &PgClient,
        job: &ClaimedJob,
        _trigger_kind: &str,
    ) -> Result<RunJobOutcome> {
        let (manager, configs, enabled_ids) = self.sync_manager(pg).await?;
        let targets: Vec<String> = select_targets(&enabled_ids, &job.server_ids)
            .into_iter()
            .filter(|id| configs.get(id).is_some_and(|c| c.sdk_password.is_some()))
            .collect();
        if targets.is_empty() {
            return Ok(RunJobOutcome {
                ok: true,
                run_id: None,
                status: "skipped".into(),
                summary: "Нет активных серверов с SDK-паролем".into(),
                details: json!({}),
                duration_ms: 0,
            });
        }

        let include_channels = param_bool(&job.params, "include_channels", true);
        let include_ip_devices = param_bool(&job.params, "include_ip_devices", true);
        let include_scripts = param_bool(&job.params, "include_scripts", true);
        let include_users_and_groups = param_bool(&job.params, "include_users_and_groups", false);
        let keep_versions = i32::try_from(param_u64(&job.params, "keep_versions", 14))
            .unwrap_or(14)
            .clamp(1, 100);
        let tg = load_telegram_target(pg).await;

        let mut saved_count = 0usize;
        let mut unchanged_count = 0usize;
        let mut error_count = 0usize;
        let mut report = Vec::with_capacity(targets.len());

        for sid in &targets {
            let server_name = configs
                .get(sid)
                .map(|c| c.name.as_str())
                .unwrap_or(sid.as_str());
            let export_res = manager
                .settings_export(
                    sid,
                    ExportVmsConfigParams {
                        sections: None,
                        include_channels,
                        include_ip_devices,
                        include_scripts,
                        include_users_and_groups,
                        max_channels: 500,
                    },
                )
                .await;

            let doc = match export_res {
                Ok(doc) => doc,
                Err(err) => {
                    error_count += 1;
                    let msg = short_err(&err);
                    report.push(json!({ "server_id": sid, "error": msg }));
                    continue;
                }
            };

            let sha_hex = sha256_canonical_without_keys(&doc, &["exported_at", "health_summary"]);
            let latest_meta = pg
                .query_opt(
                    "SELECT id, sha256_hex FROM mcp_admin.list_vms_config_snapshots($1, 1)",
                    &[sid],
                )
                .await?;
            let prev_matches = latest_meta
                .as_ref()
                .and_then(|r| r.try_get::<_, String>("sha256_hex").ok())
                .is_some_and(|prev| prev == sha_hex);

            if prev_matches {
                unchanged_count += 1;
                report.push(json!({ "server_id": sid, "saved": false, "sha256_hex": sha_hex }));
                continue;
            }

            let diff_summary = if let Some(prev_id) = latest_meta
                .as_ref()
                .and_then(|r| r.try_get::<_, String>("id").ok())
            {
                let prev_payload: Option<String> = pg
                    .query_opt("SELECT mcp_admin.get_vms_config_snapshot($1)", &[&prev_id])
                    .await?
                    .and_then(|r| r.try_get(0).ok());
                if let Some(raw_prev) = prev_payload {
                    serde_json::from_str::<Value>(&raw_prev)
                        .map(|prev_val| summarize_vms_config_diff(&prev_val, &doc))
                        .unwrap_or_else(|_| "Обновление снимка".to_owned())
                } else {
                    "Обновление снимка".to_owned()
                }
            } else {
                "Первичный снимок конфигурации VMS".to_owned()
            };

            let payload_str = doc.to_string();
            pg.query_one(
                "SELECT saved FROM mcp_admin.save_vms_config_snapshot($1, $2, $3, $4, $5)",
                &[sid, &sha_hex, &diff_summary, &payload_str, &keep_versions],
            )
            .await?;

            saved_count += 1;
            report.push(json!({
                "server_id": sid,
                "saved": true,
                "sha256_hex": sha_hex,
                "diff_summary": diff_summary,
            }));

            if job.notify_telegram {
                let msg = format!(
                    "💾 <b>Снимок конфигурации TRASSIR сохранён</b>\n<b>Сервер:</b> {} (<code>{}</code>)\n<b>Изменения:</b> {}\n<b>SHA-256:</b> <code>{}</code>",
                    escape_html(server_name),
                    escape_html(sid),
                    escape_html(&diff_summary),
                    &sha_hex[..12]
                );
                let _ = self.send_job_telegram(tg.as_ref(), job, &msg).await;
            }
        }

        let status = if error_count == 0 {
            "ok"
        } else if saved_count + unchanged_count > 0 {
            "partial"
        } else {
            "error"
        };
        let summary = format!(
            "Серверов: {} (сохранено: {}, без изменений: {}, ошибок: {})",
            targets.len(),
            saved_count,
            unchanged_count,
            error_count
        );
        Ok(RunJobOutcome {
            ok: error_count == 0,
            run_id: None,
            status: status.into(),
            summary,
            details: json!({ "servers": report }),
            duration_ms: 0,
        })
    }

    async fn action_mcp_registry_maintenance(
        &self,
        pg: &PgClient,
        job: &ClaimedJob,
    ) -> Result<RunJobOutcome> {
        let audit_days = i32::try_from(param_u64(&job.params, "audit_retention_days", 90))
            .unwrap_or(90)
            .clamp(1, 3650);
        let runs_days = i32::try_from(param_u64(&job.params, "runs_retention_days", 30))
            .unwrap_or(30)
            .clamp(1, 3650);
        let keep_versions = i32::try_from(param_u64(&job.params, "keep_versions", 14))
            .unwrap_or(14)
            .clamp(1, 100);
        let mut warn_days: Vec<i64> = job
            .params
            .get("warn_days")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_i64)
                    .filter(|&d| d >= 0)
                    .collect()
            })
            .unwrap_or_else(|| vec![7, 1]);
        warn_days.sort_unstable();

        let bundle = export_bundle(&self.db, false).await?;
        let bundle_val = serde_json::to_value(&bundle)?;
        let sha_hex = sha256_canonical_without_keys(&bundle_val, &["exported_at"]);
        let bundle_json = serde_json::to_string(&bundle)?;
        let save_row = pg
            .query_one(
                "SELECT saved, snapshot_id FROM mcp_admin.save_registry_snapshot($1, $2, $3, $4)",
                &[&sha_hex, &false, &bundle_json, &keep_versions],
            )
            .await?;
        let snapshot_saved: bool = save_row.try_get("saved")?;
        let snapshot_id: Option<String> = save_row.try_get("snapshot_id")?;

        let maint_row = pg
            .query_one(
                "SELECT * FROM mcp_admin.run_registry_maintenance($1, $2)",
                &[&audit_days, &runs_days],
            )
            .await?;
        let expired_sessions: i32 = maint_row.try_get("expired_sessions")?;
        let pruned_audit: i32 = maint_row.try_get("pruned_audit")?;
        let pruned_runs: i32 = maint_row.try_get("pruned_runs")?;
        let expiring_raw: String = maint_row.try_get("expiring_tokens_json")?;
        let expiring: Vec<Value> = serde_json::from_str(&expiring_raw).unwrap_or_default();

        let mut warned_map = load_state_object(pg, &job.id, "warned_tokens").await;
        let mut new_warnings = Vec::new();
        for tok in &expiring {
            let Some(tid) = tok.get("id").and_then(Value::as_str) else {
                continue;
            };
            let Some(days_left) = tok.get("days_left").and_then(Value::as_i64) else {
                continue;
            };
            let matched_tier = warn_days.iter().copied().find(|&tier| days_left <= tier);
            let Some(tier) = matched_tier else {
                continue;
            };
            let prev_tier = warned_map.get(tid).and_then(Value::as_i64);
            if prev_tier.is_none_or(|prev| tier < prev) {
                warned_map.insert(tid.to_owned(), json!(tier));
                let name = tok.get("name").and_then(Value::as_str).unwrap_or(tid);
                let prefix = tok
                    .get("token_prefix")
                    .and_then(Value::as_str)
                    .unwrap_or("tmcp_");
                let expires_at = tok.get("expires_at").and_then(Value::as_str).unwrap_or("");
                new_warnings.push(format!(
                    "• <b>{}</b> (<code>{}…</code>): осталось {} дн. (до <code>{}</code>)",
                    escape_html(name),
                    escape_html(prefix),
                    days_left,
                    escape_html(expires_at)
                ));
            }
        }
        save_state_object(pg, &job.id, "warned_tokens", &warned_map).await;

        if !new_warnings.is_empty() && job.notify_telegram {
            let tg = load_telegram_target(pg).await;
            let msg = format!(
                "⏳ <b>Истекает срок действия токенов MCP</b>\n{}",
                new_warnings.join("\n")
            );
            let _ = self.send_job_telegram(tg.as_ref(), job, &msg).await;
        }

        let summary = format!(
            "Бэкап реестра: {}, очищено: сессий {}, аудита {}, истории запусков {}; истекающих токенов: {}",
            if snapshot_saved { "сохранён" } else { "без изменений" },
            expired_sessions,
            pruned_audit,
            pruned_runs,
            expiring.len()
        );
        Ok(RunJobOutcome {
            ok: true,
            run_id: None,
            status: "ok".into(),
            summary,
            details: json!({
                "snapshot_saved": snapshot_saved,
                "snapshot_id": snapshot_id,
                "sha256_hex": sha_hex,
                "expired_sessions": expired_sessions,
                "pruned_audit": pruned_audit,
                "pruned_runs": pruned_runs,
                "expiring_tokens": expiring,
            }),
            duration_ms: 0,
        })
    }

    async fn action_vms_user_security_audit(
        &self,
        pg: &PgClient,
        job: &ClaimedJob,
        trigger_kind: &str,
    ) -> Result<RunJobOutcome> {
        let (manager, configs, enabled_ids) = self.sync_manager(pg).await?;
        let targets: Vec<String> = select_targets(&enabled_ids, &job.server_ids)
            .into_iter()
            .filter(|id| configs.get(id).is_some_and(|c| c.sdk_password.is_some()))
            .collect();
        if targets.is_empty() {
            return Ok(RunJobOutcome {
                ok: true,
                run_id: None,
                status: "skipped".into(),
                summary: "Нет активных серверов с SDK-паролем".into(),
                details: json!({}),
                duration_ms: 0,
            });
        }

        let include_collector = param_bool(&job.params, "include_collector", true);
        let limit = usize::try_from(param_u64(&job.params, "limit", 20))
            .unwrap_or(20)
            .clamp(1, 20);
        let max_pages = usize::try_from(param_u64(&job.params, "max_pages", 10))
            .unwrap_or(10)
            .clamp(1, 50);

        let mut baseline = load_state_object(pg, &job.id, "users_baseline").await;
        let tg = load_telegram_target(pg).await;

        let mut ok_count = 0usize;
        let mut total_findings = 0usize;
        let mut results = Vec::with_capacity(targets.len());

        for sid in &targets {
            let server_name = configs
                .get(sid)
                .map(|c| c.name.as_str())
                .unwrap_or(sid.as_str());
            let mut after: Option<String> = None;
            let mut accounts: Vec<Value> = Vec::new();
            let mut auth_events_count = 0usize;
            let mut active_exports_count = 0usize;
            let mut failed = None;

            for page_idx in 0..max_pages {
                let page_res = manager
                    .user_audit_report(
                        sid,
                        after.as_deref(),
                        limit,
                        include_collector && page_idx == 0,
                    )
                    .await;
                match page_res {
                    Ok(val) => {
                        if let Some(arr) = val.get("accounts").and_then(Value::as_array) {
                            accounts.extend(arr.iter().cloned());
                        }
                        if page_idx == 0 {
                            auth_events_count = val
                                .get("auth_and_audit_events")
                                .and_then(Value::as_array)
                                .map_or(0, Vec::len);
                            active_exports_count = val
                                .get("active_export_tasks")
                                .and_then(Value::as_array)
                                .map_or(0, Vec::len);
                        }
                        after = val
                            .get("next_after")
                            .and_then(Value::as_str)
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned);
                        if after.is_none() {
                            break;
                        }
                    }
                    Err(err) => {
                        failed = Some(short_err(&err));
                        break;
                    }
                }
            }

            if let Some(err_msg) = failed {
                results.push(json!({ "server_id": sid, "error": err_msg }));
                continue;
            }
            ok_count += 1;

            let mut user_names: BTreeSet<String> = BTreeSet::new();
            let mut suspended: BTreeSet<String> = BTreeSet::new();
            let mut failed_attempts_sum = 0u64;

            for acc in &accounts {
                let label = acc
                    .get("name")
                    .and_then(Value::as_str)
                    .or_else(|| acc.get("id").and_then(Value::as_str))
                    .unwrap_or("unknown")
                    .to_owned();
                user_names.insert(label.clone());
                for sus_key in [
                    "local_login_suspended_until",
                    "network_login_suspended_until",
                    "sdk_login_suspended_until",
                ] {
                    let is_sus = acc.get(sus_key).is_some_and(|v| {
                        v.as_str().is_some_and(|s| !s.is_empty() && s != "0")
                            || v.as_i64().is_some_and(|n| n > 0)
                    });
                    if is_sus {
                        suspended.insert(label.clone());
                    }
                }
                for cnt_key in [
                    "local_login_attempts_count",
                    "network_login_attempts_count",
                    "sdk_login_attempts_count",
                ] {
                    failed_attempts_sum = failed_attempts_sum.saturating_add(
                        acc.get(cnt_key)
                            .and_then(|v| {
                                v.as_u64()
                                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                            })
                            .unwrap_or(0),
                    );
                }
            }

            let prev_entry = baseline.get(sid).and_then(Value::as_object);
            let mut findings = Vec::new();
            if let Some(prev) = prev_entry {
                let prev_users: BTreeSet<String> = prev
                    .get("users")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let prev_sus: BTreeSet<String> = prev
                    .get("suspended")
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .map(str::to_owned)
                            .collect()
                    })
                    .unwrap_or_default();
                let prev_fails = prev
                    .get("failed_attempts_sum")
                    .and_then(Value::as_u64)
                    .unwrap_or(0);

                let added_users: Vec<_> = user_names.difference(&prev_users).cloned().collect();
                let removed_users: Vec<_> = prev_users.difference(&user_names).cloned().collect();
                let newly_sus: Vec<_> = suspended.difference(&prev_sus).cloned().collect();
                if !added_users.is_empty() {
                    findings.push(format!("новые пользователи: {}", added_users.join(", ")));
                }
                if !removed_users.is_empty() {
                    findings.push(format!(
                        "удалённые пользователи: {}",
                        removed_users.join(", ")
                    ));
                }
                if !newly_sus.is_empty() {
                    findings.push(format!("блокировки входа: {}", newly_sus.join(", ")));
                }
                if failed_attempts_sum > prev_fails {
                    findings.push(format!(
                        "неудачные попытки входа: +{}",
                        failed_attempts_sum - prev_fails
                    ));
                }
            }
            if active_exports_count > 0 {
                findings.push(format!("активные экспорты архива: {active_exports_count}"));
            }
            total_findings += findings.len();

            baseline.insert(
                sid.clone(),
                json!({
                    "users": user_names.iter().cloned().collect::<Vec<_>>(),
                    "suspended": suspended.iter().cloned().collect::<Vec<_>>(),
                    "failed_attempts_sum": failed_attempts_sum,
                }),
            );

            if job.notify_telegram && (!findings.is_empty() || trigger_kind == "manual") {
                let body = if findings.is_empty() {
                    format!(
                        "учёток: {}, заблокировано: {}, событий аудита: {}",
                        accounts.len(),
                        suspended.len(),
                        auth_events_count
                    )
                } else {
                    findings.join("; ")
                };
                let msg = format!(
                    "🔐 <b>Аудит безопасности TRASSIR</b>\n<b>Сервер:</b> {} (<code>{}</code>)\n<b>Итог:</b> {}",
                    escape_html(server_name),
                    escape_html(sid),
                    escape_html(&body)
                );
                let _ = self.send_job_telegram(tg.as_ref(), job, &msg).await;
            }

            results.push(json!({
                "server_id": sid,
                "accounts": accounts.len(),
                "suspended": suspended.len(),
                "failed_attempts_sum": failed_attempts_sum,
                "auth_events": auth_events_count,
                "active_exports": active_exports_count,
                "findings": findings,
            }));
        }

        save_state_object(pg, &job.id, "users_baseline", &baseline).await;
        let status = if ok_count == targets.len() {
            "ok"
        } else if ok_count > 0 {
            "partial"
        } else {
            "error"
        };
        let summary = format!(
            "Аудит серверов: {}/{}, замечаний: {}",
            ok_count,
            targets.len(),
            total_findings
        );
        Ok(RunJobOutcome {
            ok: ok_count == targets.len(),
            run_id: None,
            status: status.into(),
            summary,
            details: json!({ "servers": results }),
            duration_ms: 0,
        })
    }

    async fn send_job_telegram(
        &self,
        tg: Option<&TelegramTargetCfg>,
        job: &ClaimedJob,
        html_text: &str,
    ) -> Result<()> {
        let client = self
            .tg_client
            .as_ref()
            .ok_or_else(|| anyhow!("HTTP client Telegram unavailable"))?;
        let cfg = tg.ok_or_else(|| anyhow!("Telegram settings not loaded"))?;
        ensure!(cfg.enabled, "Telegram notifications disabled");
        let chat_id = job
            .telegram_chat_id
            .as_deref()
            .unwrap_or(&cfg.default_chat_id);
        let thread_id = job.telegram_thread_id.or(cfg.default_thread_id);
        send_telegram_message(client, &cfg.bot_token, chat_id, thread_id, html_text).await
    }

    async fn run_legacy_vms_tick(
        &self,
        pg: &PgClient,
        last_ts: &mut HashMap<String, String>,
    ) -> u64 {
        let Ok(Some(row)) = pg
            .query_opt("SELECT * FROM mcp_admin.telegram_bot_secret()", &[])
            .await
        else {
            return LEGACY_POLLER_TICK_SECS;
        };
        let enabled: bool = row.get("enabled");
        let notify_vms: bool = row.get("notify_vms_events");
        let bot_token: Option<String> = row.get("bot_token");
        let chat_id: Option<String> = row.get("default_chat_id");
        let default_thread: Option<i64> = row.get("default_thread_id");
        let vms_thread: Option<i64> = row.get("vms_thread_id");
        let vms_types: Vec<String> = row.get("vms_event_types");
        let cfg_secs: i32 = row.get("vms_poll_interval_secs");
        let interval_secs =
            u64::try_from(cfg_secs.clamp(5, 300)).unwrap_or(LEGACY_POLLER_TICK_SECS);

        if !(enabled && notify_vms) {
            return interval_secs;
        }
        let (Some(tok), Some(chat), Some(tg_client)) = (
            bot_token.as_deref().filter(|s| !s.is_empty()),
            chat_id.as_deref().filter(|s| !s.is_empty()),
            self.tg_client.as_ref(),
        ) else {
            return interval_secs;
        };

        let Ok((manager, configs, enabled_ids)) = self.sync_manager(pg).await else {
            return interval_secs;
        };
        let filters: HashSet<String> = vms_types.iter().map(|s| s.to_lowercase()).collect();
        let thread_id = vms_thread.or(default_thread);

        for id in enabled_ids {
            let Some(cfg) = configs.get(&id) else {
                continue;
            };
            if cfg.sdk_password.is_none() {
                continue;
            }
            let Ok(Ok(events)) = timeout(Duration::from_secs(6), manager.recent_events(&id)).await
            else {
                continue;
            };
            let newest = events
                .iter()
                .filter_map(|e| e.get("timestamp").and_then(Value::as_str))
                .max()
                .map(str::to_owned);
            let Some(prev_ts) = last_ts.get(&id).cloned() else {
                if let Some(ts) = newest {
                    last_ts.insert(id.clone(), ts);
                }
                continue;
            };
            for ev in &events {
                let Some(ts) = ev.get("timestamp").and_then(Value::as_str) else {
                    continue;
                };
                if ts <= prev_ts.as_str() {
                    continue;
                }
                let ev_type = ev.get("type").and_then(Value::as_str).unwrap_or("");
                let lower = ev_type.to_lowercase();
                if !filters.is_empty() && !filters.iter().any(|f| lower.contains(f.as_str())) {
                    continue;
                }
                let text = format_vms_event_message(
                    &id,
                    &cfg.name,
                    ev_type,
                    ev.get("origin").and_then(Value::as_str),
                    ev.get("username").and_then(Value::as_str),
                    ev.get("ip_address").and_then(Value::as_str),
                    Some(ts),
                );
                let status = if send_telegram_message(tg_client, tok, chat, thread_id, &text)
                    .await
                    .is_ok()
                {
                    "ok"
                } else {
                    "error"
                };
                record_audit(
                    &self.db,
                    "vms-poller",
                    "telegram",
                    "vms_event",
                    &id,
                    status,
                    ev_type,
                )
                .await;
            }
            if let Some(ts) = newest {
                if ts > prev_ts {
                    last_ts.insert(id, ts);
                }
            }
        }
        interval_secs
    }
}

pub(crate) async fn schema_installed(pg: &PgClient) -> bool {
    pg.query_one(
        "SELECT pg_catalog.to_regprocedure('mcp_admin.claim_due_scheduler_jobs(integer)') IS NOT NULL",
        &[],
    )
    .await
    .ok()
    .and_then(|row| row.try_get::<_, bool>(0).ok())
    .unwrap_or(false)
}

async fn has_telegram_secret_fn(pg: &PgClient) -> bool {
    pg.query_one(
        "SELECT pg_catalog.to_regprocedure('mcp_admin.telegram_bot_secret()') IS NOT NULL",
        &[],
    )
    .await
    .ok()
    .and_then(|row| row.try_get::<_, bool>(0).ok())
    .unwrap_or(false)
}

pub(crate) async fn list_poll_statuses(pg: &PgClient) -> HashMap<String, ServerPollStatusDto> {
    let ok = pg
        .query_one(
            "SELECT pg_catalog.to_regprocedure('mcp_admin.list_server_poll_statuses()') IS NOT NULL",
            &[],
        )
        .await
        .ok()
        .and_then(|r| r.try_get::<_, bool>(0).ok())
        .unwrap_or(false);
    if !ok {
        return HashMap::new();
    }
    let Ok(rows) = pg
        .query("SELECT * FROM mcp_admin.list_server_poll_statuses()", &[])
        .await
    else {
        return HashMap::new();
    };
    let mut out = HashMap::with_capacity(rows.len());
    for row in rows {
        let Ok(server_id) = row.try_get::<_, String>("server_id") else {
            continue;
        };
        let health_raw: Option<String> = row.try_get("health_json").ok().flatten();
        let health = health_raw.and_then(|s| serde_json::from_str::<Value>(&s).ok());
        out.insert(
            server_id.clone(),
            ServerPollStatusDto {
                server_id,
                health_ok: row.try_get("health_ok").ok(),
                health,
                health_error: row.try_get("health_error").ok().flatten(),
                health_polled_at: row.try_get("health_polled_at").ok().flatten(),
                health_duration_ms: row.try_get("health_duration_ms").ok().flatten(),
                channels_count: row.try_get("channels_count").ok().flatten(),
                channels_error: row.try_get("channels_error").ok().flatten(),
                channels_polled_at: row.try_get("channels_polled_at").ok().flatten(),
                objects_count: row.try_get("objects_count").ok().flatten(),
                objects_error: row.try_get("objects_error").ok().flatten(),
                objects_polled_at: row.try_get("objects_polled_at").ok().flatten(),
            },
        );
    }
    out
}

pub(crate) fn parse_scheduler_job_row(
    row: &tokio_postgres::Row,
) -> std::result::Result<SchedulerJob, tokio_postgres::Error> {
    let params_raw: String = row.try_get("params_json")?;
    let params = serde_json::from_str(&params_raw).unwrap_or_else(|_| json!({}));
    Ok(SchedulerJob {
        id: row.try_get("id")?,
        slug: row.try_get("slug")?,
        name: row.try_get("name")?,
        description: row.try_get("description")?,
        action_kind: row.try_get("action_kind")?,
        enabled: row.try_get("enabled")?,
        schedule_kind: row.try_get("schedule_kind")?,
        interval_secs: row.try_get("interval_secs")?,
        cron_expr: row.try_get("cron_expr")?,
        tz_offset_mins: row.try_get("tz_offset_mins")?,
        server_ids: row.try_get("server_ids")?,
        params,
        cooldown_secs: row.try_get("cooldown_secs")?,
        timeout_secs: row.try_get("timeout_secs")?,
        notify_telegram: row.try_get("notify_telegram")?,
        telegram_chat_id: row.try_get("telegram_chat_id")?,
        telegram_thread_id: row.try_get("telegram_thread_id")?,
        next_run_at: row.try_get("next_run_at")?,
        last_run_at: row.try_get("last_run_at")?,
        last_status: row.try_get("last_status")?,
        last_summary: row.try_get("last_summary")?,
        last_error: row.try_get("last_error")?,
        last_duration_ms: row.try_get("last_duration_ms")?,
    })
}

fn parse_claimed_job(row: &tokio_postgres::Row) -> Result<ClaimedJob> {
    let params_raw: String = row.try_get("params_json")?;
    let params = serde_json::from_str(&params_raw).unwrap_or_else(|_| json!({}));
    Ok(ClaimedJob {
        id: row.try_get("id")?,
        name: row.try_get("name")?,
        action_kind: row.try_get("action_kind")?,
        schedule_kind: row.try_get("schedule_kind")?,
        interval_secs: row.try_get("interval_secs")?,
        cron_expr: row.try_get("cron_expr")?,
        tz_offset_mins: row.try_get("tz_offset_mins")?,
        server_ids: row.try_get("server_ids")?,
        params,
        cooldown_secs: row.try_get("cooldown_secs")?,
        timeout_secs: row.try_get("timeout_secs")?,
        notify_telegram: row.try_get("notify_telegram")?,
        telegram_chat_id: row.try_get("telegram_chat_id")?,
        telegram_thread_id: row.try_get("telegram_thread_id")?,
    })
}

async fn load_telegram_target(pg: &PgClient) -> Option<TelegramTargetCfg> {
    if !has_telegram_secret_fn(pg).await {
        return None;
    }
    let row = pg
        .query_opt("SELECT * FROM mcp_admin.telegram_bot_secret()", &[])
        .await
        .ok()
        .flatten()?;
    let bot_token = row
        .try_get::<_, Option<String>>("bot_token")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())?;
    let default_chat_id = row
        .try_get::<_, Option<String>>("default_chat_id")
        .ok()
        .flatten()
        .filter(|s| !s.trim().is_empty())?;
    Some(TelegramTargetCfg {
        enabled: row.try_get("enabled").unwrap_or(false),
        notify_vms_events: row.try_get("notify_vms_events").unwrap_or(false),
        bot_token,
        default_chat_id,
        default_thread_id: row.try_get("default_thread_id").ok().flatten(),
        vms_thread_id: row.try_get("vms_thread_id").ok().flatten(),
        vms_event_types: row.try_get("vms_event_types").unwrap_or_default(),
    })
}

async fn load_state_object(pg: &PgClient, job_id: &str, key: &str) -> Map<String, Value> {
    pg.query_opt(
        "SELECT mcp_admin.get_scheduler_state($1, $2)",
        &[&job_id, &key],
    )
    .await
    .ok()
    .flatten()
    .and_then(|r| r.try_get::<_, Option<String>>(0).ok().flatten())
    .and_then(|s| serde_json::from_str::<Value>(&s).ok())
    .and_then(|v| v.as_object().cloned())
    .unwrap_or_default()
}

async fn save_state_object(pg: &PgClient, job_id: &str, key: &str, map: &Map<String, Value>) {
    let raw = Value::Object(map.clone()).to_string();
    let _ = pg
        .execute(
            "SELECT mcp_admin.set_scheduler_state($1, $2, $3)",
            &[&job_id, &key, &raw],
        )
        .await;
}

async fn load_channel_name_map(pg: &PgClient, server_id: &str) -> HashMap<String, String> {
    let raw = pg
        .query_opt(
            "SELECT mcp_admin.read_server_poll_channels($1)",
            &[&server_id],
        )
        .await
        .ok()
        .flatten()
        .and_then(|r| r.try_get::<_, Option<String>>(0).ok().flatten());
    let Some(json_str) = raw else {
        return HashMap::new();
    };
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&json_str) else {
        return HashMap::new();
    };
    let mut out = HashMap::with_capacity(items.len());
    for item in items {
        if let (Some(guid), Some(name)) = (
            item.get("guid").and_then(Value::as_str),
            item.get("name").and_then(Value::as_str),
        ) {
            out.insert(guid.to_owned(), name.to_owned());
        }
    }
    out
}

fn select_targets(enabled_ids: &[String], filter_ids: &[String]) -> Vec<String> {
    if filter_ids.is_empty() {
        return enabled_ids.to_vec();
    }
    let set: HashSet<&str> = filter_ids.iter().map(String::as_str).collect();
    enabled_ids
        .iter()
        .filter(|id| set.contains(id.as_str()))
        .cloned()
        .collect()
}

fn param_bool(params: &Value, key: &str, default: bool) -> bool {
    params.get(key).and_then(Value::as_bool).unwrap_or(default)
}

fn param_u64(params: &Value, key: &str, default: u64) -> u64 {
    params.get(key).and_then(Value::as_u64).unwrap_or(default)
}

fn param_f64(params: &Value, key: &str, default: f64) -> f64 {
    params.get(key).and_then(Value::as_f64).unwrap_or(default)
}

fn health_num(health: &Value, key: &str) -> Option<f64> {
    let val = health.get(key)?;
    val.as_f64()
        .or_else(|| val.as_str().and_then(|s| s.parse::<f64>().ok()))
        .filter(|n| n.is_finite())
}

fn short_err(err: &anyhow::Error) -> String {
    let s = err.to_string();
    let mut out: String = s.chars().take(240).collect();
    if s.chars().count() > 240 {
        out.push('…');
    }
    out
}

fn canonicalize_value(val: &Value, strip_keys: &[&str]) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted = BTreeMap::new();
            for (k, v) in map {
                if !strip_keys.iter().any(|sk| sk == k) {
                    sorted.insert(k.clone(), canonicalize_value(v, &[]));
                }
            }
            let mut out = Map::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(|v| canonicalize_value(v, &[])).collect()),
        other => other.clone(),
    }
}

fn sha256_canonical_without_keys(val: &Value, strip_keys: &[&str]) -> String {
    let normalized = canonicalize_value(val, strip_keys);
    let bytes = serde_json::to_vec(&normalized).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn summarize_vms_config_diff(prev: &Value, curr: &Value) -> String {
    let mut parts = Vec::new();
    let prev_settings = prev.get("settings").and_then(Value::as_object);
    let curr_settings = curr.get("settings").and_then(Value::as_object);
    if let (Some(ps), Some(cs)) = (prev_settings, curr_settings) {
        let mut changed_sections = 0usize;
        for (k, v) in cs {
            if ps.get(k) != Some(v) {
                changed_sections += 1;
            }
        }
        for k in ps.keys() {
            if !cs.contains_key(k) {
                changed_sections += 1;
            }
        }
        if changed_sections > 0 {
            parts.push(format!("разделов настроек: {changed_sections}"));
        }
    }
    for (key, label) in [
        ("channels", "камер"),
        ("ip_devices", "IP-устройств"),
        ("scripts", "скриптов"),
    ] {
        let prev_n = prev.get(key).and_then(Value::as_array).map_or(0, Vec::len);
        let curr_n = curr.get(key).and_then(Value::as_array).map_or(0, Vec::len);
        if prev_n != curr_n {
            parts.push(format!("{label}: {prev_n} → {curr_n}"));
        } else if prev.get(key) != curr.get(key) {
            parts.push(format!("изменены {label}"));
        }
    }
    if parts.is_empty() {
        "Обновление параметров VMS".to_owned()
    } else {
        parts.join(", ")
    }
}

// ---------------------------------------------------------------------------
// Zero-dependency 5-field cron parser & UTC+offset next-run calculator
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct CronField {
    allowed: Vec<bool>,
    is_wildcard: bool,
    min: u32,
}

impl CronField {
    fn parse(expr: &str, min: u32, max: u32, map_seven_to_zero: bool) -> Result<Self> {
        let trimmed = expr.trim();
        ensure!(!trimmed.is_empty(), "Пустое поле cron-выражения");
        let len = usize::try_from(max - min + 1).context("cron range overflow")?;
        let mut allowed = vec![false; len];
        let is_wildcard = trimmed == "*";
        for part in trimmed.split(',') {
            let part = part.trim();
            ensure!(!part.is_empty(), "Некорректный список в cron-выражении");
            let (range_part, step) = match part.split_once('/') {
                Some((r, s)) => {
                    let step = s
                        .parse::<u32>()
                        .ok()
                        .filter(|&v| v > 0 && v <= max - min + 1)
                        .ok_or_else(|| anyhow!("Некорректный шаг cron '{s}'"))?;
                    (r.trim(), step)
                }
                None => (part, 1),
            };
            let (start, end) = if range_part == "*" {
                (min, max)
            } else if let Some((a, b)) = range_part.split_once('-') {
                let a = parse_cron_num(a, min, max, map_seven_to_zero)?;
                let b = parse_cron_num(b, min, max, map_seven_to_zero)?;
                ensure!(a <= b, "Диапазон cron '{range_part}' перевёрнут");
                (a, b)
            } else {
                let single = parse_cron_num(range_part, min, max, map_seven_to_zero)?;
                if step > 1 {
                    (single, max)
                } else {
                    (single, single)
                }
            };
            let mut val = start;
            while val <= end {
                allowed[usize::try_from(val - min).unwrap_or(0)] = true;
                val += step;
            }
        }
        Ok(Self {
            allowed,
            is_wildcard,
            min,
        })
    }

    fn matches(&self, val: u32) -> bool {
        val >= self.min
            && self
                .allowed
                .get(usize::try_from(val - self.min).unwrap_or(usize::MAX))
                .copied()
                .unwrap_or(false)
    }
}

fn parse_cron_num(raw: &str, min: u32, max: u32, map_seven_to_zero: bool) -> Result<u32> {
    let mut n = raw
        .trim()
        .parse::<u32>()
        .map_err(|_| anyhow!("Некорректное число cron '{raw}'"))?;
    if map_seven_to_zero && n == 7 {
        n = 0;
    }
    ensure!(
        (min..=max).contains(&n),
        "Значение cron '{n}' вне диапазона {min}..={max}"
    );
    Ok(n)
}

#[derive(Clone, Debug)]
pub(crate) struct CronSpec {
    minute: CronField,
    hour: CronField,
    dom: CronField,
    month: CronField,
    dow: CronField,
}

impl CronSpec {
    pub fn parse(expr: &str) -> Result<Self> {
        let fields: Vec<&str> = expr.split_whitespace().collect();
        ensure!(
            fields.len() == 5,
            "Cron-выражение должно содержать ровно 5 полей: мин час день мес день_нед"
        );
        Ok(Self {
            minute: CronField::parse(fields[0], 0, 59, false)?,
            hour: CronField::parse(fields[1], 0, 23, false)?,
            dom: CronField::parse(fields[2], 1, 31, false)?,
            month: CronField::parse(fields[3], 1, 12, false)?,
            dow: CronField::parse(fields[4], 0, 6, true)?,
        })
    }

    fn day_matches(&self, month: u32, day: u32, dow: u32) -> bool {
        if !self.month.matches(month) {
            return false;
        }
        match (self.dom.is_wildcard, self.dow.is_wildcard) {
            (true, true) => true,
            (false, true) => self.dom.matches(day),
            (true, false) => self.dow.matches(dow),
            (false, false) => self.dom.matches(day) || self.dow.matches(dow),
        }
    }
}

pub(crate) fn compute_next_run_epoch(
    schedule_kind: &str,
    interval_secs: Option<i32>,
    cron_expr: Option<&str>,
    tz_offset_mins: i32,
    after_epoch: i64,
) -> Result<i64> {
    match schedule_kind {
        "interval" => {
            let secs = interval_secs
                .ok_or_else(|| anyhow!("Для interval требуется interval_secs"))?
                .clamp(5, 604_800);
            Ok(after_epoch + i64::from(secs))
        }
        "cron" => {
            let expr = cron_expr.ok_or_else(|| anyhow!("Для cron требуется cron_expr"))?;
            let spec = CronSpec::parse(expr)?;
            next_cron_epoch(&spec, tz_offset_mins.clamp(-720, 840), after_epoch)
        }
        other => bail!("Неизвестный тип расписания: {other}"),
    }
}

fn next_cron_epoch(spec: &CronSpec, tz_offset_mins: i32, after_epoch: i64) -> Result<i64> {
    let offset_secs = i64::from(tz_offset_mins) * 60;
    let start_local_min = ((after_epoch + offset_secs) / 60) + 1;
    let mut day_idx = start_local_min.div_euclid(1440);
    let mut minute_of_day = u32::try_from(start_local_min.rem_euclid(1440)).unwrap_or(0);

    for _ in 0..(366 * 4 + 2) {
        let (_year, month, day) = civil_from_days(day_idx);
        let dow = u32::try_from((day_idx + 4).rem_euclid(7)).unwrap_or(0);
        if spec.day_matches(month, day, dow) {
            let start_h = minute_of_day / 60;
            let start_m = minute_of_day % 60;
            for h in start_h..24 {
                if !spec.hour.matches(h) {
                    continue;
                }
                let m0 = if h == start_h { start_m } else { 0 };
                for m in m0..60 {
                    if spec.minute.matches(m) {
                        let local_epoch =
                            day_idx * 86_400 + i64::from(h) * 3600 + i64::from(m) * 60;
                        return Ok(local_epoch - offset_secs);
                    }
                }
            }
        }
        day_idx += 1;
        minute_of_day = 0;
    }
    bail!("Не удалось найти следующий запуск по cron-выражению в пределах 4 лет")
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = y + i64::from(m <= 2);
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cron_parser_handles_steps_ranges_tz_and_leap_day() {
        // 2026-06-15T12:10:00Z -> MSK (UTC+3) is 15:10
        let base = 1_781_525_400_i64;
        // Daily at 03:00 MSK -> next day 2026-06-16 03:00 MSK = 00:00 UTC (1_781_568_000)
        let next = compute_next_run_epoch("cron", None, Some("0 3 * * *"), 180, base).unwrap();
        assert_eq!(next, 1_781_568_000);

        // Every 15 minutes
        let next_step =
            compute_next_run_epoch("cron", None, Some("*/15 * * * *"), 0, base).unwrap();
        assert_eq!(next_step, base + 5 * 60);

        // Feb 29 (leap year 2028)
        let next_leap = compute_next_run_epoch("cron", None, Some("0 0 29 2 *"), 0, base).unwrap();
        // 2028-02-29T00:00:00Z = 1_835_395_200? Let's verify civil date roundtrip:
        let (y, m, d) = civil_from_days(next_leap / 86_400);
        assert_eq!((y, m, d), (2028, 2, 29));

        assert!(CronSpec::parse("invalid cron").is_err());
        assert!(CronSpec::parse("60 3 * * *").is_err());
        assert!(CronSpec::parse("0 24 * * *").is_err());
    }

    #[test]
    fn canonical_sha_ignores_volatile_keys() {
        let a = json!({
            "exported_at": "2026-01-01T00:00:00Z",
            "health_summary": { "uptime": 100 },
            "settings": { "b": 2, "a": 1 }
        });
        let b = json!({
            "exported_at": "2026-12-31T23:59:59Z",
            "health_summary": { "uptime": 99999 },
            "settings": { "a": 1, "b": 2 }
        });
        assert_eq!(
            sha256_canonical_without_keys(&a, &["exported_at", "health_summary"]),
            sha256_canonical_without_keys(&b, &["exported_at", "health_summary"])
        );
    }
}
