mod admin;
mod analytics;
mod config;
mod inventory;
mod mcp;
mod policy;
mod reference;
mod registry;
mod trassir;

use std::ffi::OsString;
use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use config::ConfigDb;
use mcp::TrassirMcpServer;
use registry::{Registry, RegistryLogging};
use rmcp::{transport::stdio, ServiceExt};

const USAGE: &str = "trassir_mcp [--socket-dir /absolute/path] [--port 5432]\n\
    PostgreSQL peer authentication; database and service role: trassir_mcp.";

#[derive(Debug, Default, PartialEq)]
struct Bootstrap {
    socket_dir: Option<PathBuf>,
    port: Option<u16>,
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
                _ => bail!("unknown or repeated startup option; use --help"),
            }
        }
        Ok(Some(bootstrap))
    }

    fn database(self) -> Result<ConfigDb> {
        if self == Self::default() {
            return Ok(ConfigDb::local());
        }
        ConfigDb::from_socket(
            self.socket_dir.unwrap_or_else(|| PathBuf::from("/tmp")),
            self.port.unwrap_or(5432),
        )
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1).peekable();
    if args.peek().is_some_and(|arg| arg == "admin") {
        args.next();
        return admin::run(args).await;
    }
    let Some(bootstrap) = Bootstrap::parse(args)? else {
        println!("{USAGE}");
        return Ok(());
    };
    let db = bootstrap.database()?;
    let snapshot = db
        .load()
        .await
        .context("cannot load PostgreSQL service registry")?;
    let logging = RegistryLogging::init(snapshot.log_level);
    let registry = Registry::new(db, snapshot, logging)?;
    let service = TrassirMcpServer::new(registry).serve(stdio()).await?;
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
        for invalid in [
            &["--port", "0"][..],
            &["--port", "65536"],
            &["--socket-dir", "relative"],
            &["--port"],
            &["--password", "test"],
            &["--port", "5432", "--port", "5433"],
        ] {
            assert!(options(invalid).is_err());
        }
    }
}
