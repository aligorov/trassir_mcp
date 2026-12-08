mod admin;
mod admin_routes;
mod analytics;
mod cache;
mod config;
mod config_backup;
mod http_mcp;
mod inventory;
mod mcp;
mod openapi;
mod policy;
mod reference;
mod registry;
mod scheduler;
mod telegram;
mod trassir;

use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::{bail, ensure, Context, Result};
use config::ConfigDb;
use mcp::TrassirMcpServer;
use policy::hash_mcp_token;
use registry::{Registry, RegistryLogging};
use rmcp::{transport::stdio, ServiceExt};

const USAGE: &str = "trassir_mcp [--socket-dir /absolute/path] [--port 5432] [--token tmcp_...]\n\
    trassir_mcp serve [--socket-dir DIR] [--port 5432] [--listen 127.0.0.1:8766] [--allowed-hosts CSV] [--allow-any-host]\n\
    trassir_mcp admin <serve|token|user> ...\n\
    PostgreSQL peer authentication; database and service role: trassir_mcp.";

#[derive(Debug, Default, PartialEq)]
struct Bootstrap {
    socket_dir: Option<PathBuf>,
    port: Option<u16>,
    token: Option<String>,
}

impl Bootstrap {
    fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Option<Self>> {
        let mut args = args.into_iter();
        let mut bootstrap = Self::default();
        while let Some(flag) = args.next() {
            match flag.to_str() {
                Some("--help" | "-h") => return Ok(None),
                Some("--socket-dir") if bootstrap.socket_dir.is_none() => {
                    let path = PathBuf::from(args.next().context("--socket-dir requires a path")?);
                    if !path.is_absolute() {
                        bail!("--socket-dir must be an absolute Unix socket directory");
                    }
                    bootstrap.socket_dir = Some(path);
                }
                Some("--port") if bootstrap.port.is_none() => {
                    let port = args
                        .next()
                        .and_then(|value| value.to_str().and_then(|s| s.parse::<u16>().ok()))
                        .filter(|n| *n != 0)
                        .context("--port must be an integer from 1 to 65535")?;
                    bootstrap.port = Some(port);
                }
                Some("--token") if bootstrap.token.is_none() => {
                    let raw = args
                        .next()
                        .context("--token requires a value")?
                        .into_string()
                        .map_err(|_| anyhow::anyhow!("--token must be valid UTF-8"))?;
                    ensure!(
                        hash_mcp_token(&raw).is_some(),
                        "Invalid --token format; expected tmcp_..."
                    );
                    bootstrap.token = Some(raw);
                }
                _ => bail!("unknown or repeated startup option; use --help"),
            }
        }
        Ok(Some(bootstrap))
    }

    fn database(&self) -> Result<ConfigDb> {
        if self.socket_dir.is_none() && self.port.is_none() {
            return Ok(ConfigDb::local());
        }
        ConfigDb::from_socket(
            self.socket_dir
                .clone()
                .unwrap_or_else(|| PathBuf::from("/tmp")),
            self.port.unwrap_or(5432),
        )
    }
}

pub(crate) async fn shutdown_signal() {
    #[cfg(unix)]
    if let Ok(mut signal) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = signal.recv() => {}
        }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|arg| arg == "admin") {
        args.next();
        return admin::run(args).await;
    }
    if args.peek().is_some_and(|arg| arg == "serve") {
        args.next();
        let Some(mut opts) = http_mcp::ServeOptions::parse(args)? else {
            println!("{USAGE}");
            return Ok(());
        };
        let socket_dir = opts.socket_dir.take();
        let port = opts.port.take();
        let db = if socket_dir.is_none() && port.is_none() {
            ConfigDb::local()
        } else {
            ConfigDb::from_socket(
                socket_dir.unwrap_or_else(|| PathBuf::from("/tmp")),
                port.unwrap_or(5432),
            )?
        };
        let snapshot = db
            .load()
            .await
            .context("cannot load PostgreSQL service registry")?;
        let logging = RegistryLogging::init(snapshot.log_level);
        let registry = Registry::new(db, snapshot, logging)?;
        return http_mcp::run(registry, opts, shutdown_signal()).await;
    }

    let Some(bootstrap) = Bootstrap::parse(args)? else {
        println!("{USAGE}");
        return Ok(());
    };
    let env_token = std::env::var("TRASSIR_MCP_TOKEN").ok();
    let stdio_token = bootstrap.token.as_deref().or(env_token.as_deref());
    let stdio_digest = match stdio_token {
        Some(raw) => Some(
            hash_mcp_token(raw).context("Invalid TRASSIR_MCP_TOKEN format; expected tmcp_...")?,
        ),
        None => None,
    };

    let db = bootstrap.database()?;
    let snapshot = db
        .load()
        .await
        .context("cannot load PostgreSQL service registry")?;
    let logging = RegistryLogging::init(snapshot.log_level);
    let registry = Registry::new(db, snapshot, logging)?;
    let server = TrassirMcpServer::new(registry).with_stdio_token(stdio_digest);
    let service = server.serve(stdio()).await?;
    service.waiting().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(args: &[&str]) -> Result<Option<Bootstrap>> {
        Bootstrap::parse(args.iter().map(OsString::from))
    }

    #[test]
    fn socket_bootstrap_accepts_only_local_nonsecret_parameters() {
        let bootstrap = options(&["--port", "5433", "--socket-dir", "/private/tmp"])
            .unwrap()
            .unwrap();
        assert_eq!(bootstrap.port, Some(5433));
        assert_eq!(bootstrap.socket_dir, Some("/private/tmp".into()));
        assert_eq!(options(&[]).unwrap(), Some(Bootstrap::default()));
        assert!(options(&["--help"]).unwrap().is_none());
        let (tok, _, _) = crate::policy::generate_mcp_token().unwrap();
        assert_eq!(
            options(&["--token", &tok]).unwrap().unwrap().token,
            Some(tok)
        );
        for invalid in [
            &["--port", "0"][..],
            &["--port", "65536"],
            &["--socket-dir", "relative"],
            &["--port"],
            &["--token", "bad"],
            &["--password", "test"],
            &["--port", "5432", "--port", "5433"],
        ] {
            assert!(options(invalid).is_err());
        }
    }
}
