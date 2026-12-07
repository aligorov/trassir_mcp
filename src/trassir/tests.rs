use super::*;
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use std::collections::VecDeque;
use std::sync::Mutex as StdMutex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_rustls::rustls::{pki_types::PrivatePkcs8KeyDer, ServerConfig as TlsConfig};
use tokio_rustls::TlsAcceptor;

struct Reply {
    status: u16,
    content_type: &'static str,
    body: Vec<u8>,
    additional_headers: String,
}

impl Reply {
    fn json(value: serde_json::Value) -> Self {
        Self {
            status: 200,
            content_type: "application/json",
            body: serde_json::to_vec(&value).unwrap(),
            additional_headers: String::new(),
        }
    }
    fn login(sid: &str) -> Self {
        Self::json(serde_json::json!({"sid":sid,"success":1}))
    }
    fn jpeg() -> Self {
        Self {
            status: 200,
            content_type: "image/jpeg",
            body: vec![255, 216, 255, 238, 0, 6, 255, 0, 255, 217],
            additional_headers: String::new(),
        }
    }
}

struct Fixture {
    config: ServerConfig,
    requests: Arc<StdMutex<Vec<String>>>,
    task: JoinHandle<()>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fixture {
    async fn new(replies: Vec<Reply>) -> Self {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca_key = KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let mut leaf_params = CertificateParams::new(vec!["127.0.0.1".into()]).unwrap();
        leaf_params.distinguished_name = rcgen::DistinguishedName::new();
        leaf_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "fixture");
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();
        let tls = TlsConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivatePkcs8KeyDer::from(leaf_key.serialize_der()).into(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let requests = Arc::new(StdMutex::new(Vec::new()));
        let log = requests.clone();
        let config = ServerConfig {
            id: "test".into(),
            name: "Mock".into(),
            url: format!("https://{}", listener.local_addr().unwrap()),
            username: "test-user".into(),
            password: "fixture-user-secret".into(),
            sdk_password: Some("fixture-sdk-secret".into()),
            ca_pem: Some(ca.pem()),
            read_only: true,
            screenshot_profile: ScreenshotProfile::DsslQuery,
        };
        let task = tokio::spawn(async move {
            let mut replies = VecDeque::from(replies);
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let Ok(mut stream) = acceptor.accept(stream).await else {
                    continue;
                };
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap();
                    if n == 0 || raw.len() > 8192 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                if raw.is_empty() {
                    continue;
                }
                log.lock().unwrap().push(String::from_utf8(raw).unwrap());
                let reply = replies.pop_front().unwrap_or_else(|| Reply {
                    status: 500,
                    ..Reply::json(serde_json::json!({}))
                });
                let head = format!("HTTP/1.1 {} fixture\r\nContent-Type: {}\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",reply.status, reply.content_type,reply.body.len(),reply.additional_headers);
                stream.write_all(head.as_bytes()).await.unwrap();
                let _ = stream.write_all(&reply.body).await;
                let _ = stream.shutdown().await;
            }
        });
        Self {
            config,
            requests,
            task,
        }
    }

    fn manager(&self) -> TrassirManager {
        Self::manager_for(&self.config)
    }
    fn manager_for(config: &ServerConfig) -> TrassirManager {
        TrassirManager::new(HashMap::from([(config.id.clone(), config.clone())])).unwrap()
    }
    fn log(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

#[tokio::test]
async fn users_and_sdk_have_distinct_sessions_and_snapshot_does_not_consume_a_cursor() {
    use serde_json::json;
    let fixture = Fixture::new(vec![
        Reply::login("user-sid"),
        Reply::json(json!({"channels":[{"guid":"cam1","name":"Lobby"}]})),
        Reply::json(json!({"disks":"1","channels_online":"2"})),
        Reply::login("sdk-sid"),
        Reply::json(json!([{"guid":"a","class":"Server","name":"Test"}])),
        Reply::json(json!([{"timestamp":"1000","type":"info","origin":"a"}])),
    ])
    .await;
    let manager = fixture.manager();
    assert_eq!(manager.channels("test").await.unwrap()[0]["guid"], "cam1");
    assert_eq!(manager.health("test").await.unwrap()["disks"], "1");
    assert_eq!(manager.objects("test").await.unwrap()[0]["class"], "Server");
    assert_eq!(
        manager.recent_events("test").await.unwrap()[0]["type"],
        "info"
    );
    let log = fixture.log();
    assert_eq!(log.len(), 6);
    assert!(log[0].starts_with("GET /login?username=test-user&password=fixture-user-secret "));
    assert!(log[1].starts_with("GET /channels?sid=user-sid "));
    assert!(log[2].starts_with("GET /health?sid=user-sid "));
    assert!(log[3].starts_with("GET /login?password=fixture-sdk-secret "));
    assert!(log[4].starts_with("GET /objects/?sid=sdk-sid "));
    assert!(log[5].starts_with("GET /events?password=fixture-sdk-secret "));
}

#[tokio::test]
async fn only_a_stale_session_is_replayed_and_login_is_rate_limited() {
    use serde_json::json;
    let fixture = Fixture::new(vec![
        Reply::login("expired"),
        Reply::json(json!({"success":"0","error_code":"no session"})),
        Reply::login("fresh"),
        Reply::json(json!({"channels":[]})),
        Reply::json(json!({"success":0,"error_code":"access denied"})),
        Reply {
            status: 403,
            ..Reply::json(json!({}))
        },
    ])
    .await;
    let manager = fixture.manager();
    let start = Instant::now();
    assert!(manager.channels("test").await.unwrap().is_empty());
    assert!(start.elapsed() >= LOGIN_SPACING);
    assert!(manager.channels("test").await.is_err());
    assert!(manager.channels("test").await.is_err());
    let log = fixture.log();
    assert_eq!(log.len(), 6);
    assert!(log[1].contains("sid=expired"));
    assert!(log[3].contains("sid=fresh"));
    assert_eq!(
        log.iter()
            .filter(|line| line.starts_with("GET /login?"))
            .count(),
        2
    );
}

#[tokio::test]
async fn parallel_readers_and_unchanged_registry_reuse_one_login() {
    use serde_json::json;
    let fixture = Fixture::new(vec![
        Reply::login("user-sid"),
        Reply::json(json!({"channels":[]})),
        Reply::json(json!({"channels":[]})),
        Reply::json(json!({"channels":[]})),
    ])
    .await;
    let manager = fixture.manager();
    let (one, two) = tokio::join!(manager.channels("test"), manager.channels("test"));
    assert!(one.is_ok() && two.is_ok());
    let refreshed = manager
        .reconfigured(HashMap::from([("test".into(), fixture.config.clone())]))
        .unwrap();
    assert!(refreshed.channels("test").await.is_ok());
    let log = fixture.log();
    assert_eq!(
        log.iter()
            .filter(|line| line.starts_with("GET /login?"))
            .count(),
        1
    );
}

#[tokio::test]
async fn screenshot_profiles_preserve_exact_bytes_and_auth_mode() {
    for (profile, target) in [
        (
            ScreenshotProfile::DsslQuery,
            "/screenshot?channel=cam1&timestamp=0&sid=user-sid",
        ),
        (
            ScreenshotProfile::LegacyPath,
            "/screenshot/cam1?timestamp=0&sid=user-sid",
        ),
        (
            ScreenshotProfile::V2Bearer,
            "/api/v2/screenshot?channel=cam1&timestamp=0",
        ),
    ] {
        let fixture = Fixture::new(vec![Reply::login("user-sid"), Reply::jpeg()]).await;
        let mut config = fixture.config.clone();
        config.screenshot_profile = profile;
        assert_eq!(
            Fixture::manager_for(&config)
                .screenshot("test", "cam1", Some("0"))
                .await
                .unwrap(),
            Reply::jpeg().body
        );
        let log = fixture.log();
        assert_eq!(log.len(), 2);
        assert_eq!(log[1].split_whitespace().nth(1).unwrap(), target);
        assert_eq!(
            log[1]
                .to_lowercase()
                .contains("authorization: bearer user-sid"),
            matches!(profile, ScreenshotProfile::V2Bearer)
        );
    }
}

#[tokio::test]
async fn tls_http_and_schema_errors_fail_closed_without_leaking_secrets() {
    use serde_json::json;
    let fixture = Fixture::new(vec![
        Reply {
            status: 500,
            ..Reply::json(json!({"error":"fixture-user-secret"}))
        },
        Reply::login("user-sid"),
        Reply::json(json!({})),
        Reply::json(json!({"success":"0","error_code":"fixture-user-secret"})),
        Reply {
            status: 302,
            additional_headers: "Location: https://127.0.0.1/elsewhere\r\n".into(),
            ..Reply::json(json!({}))
        },
    ])
    .await;
    let mut config = fixture.config.clone();
    config.ca_pem = None;
    let error = Fixture::manager_for(&config)
        .health("test")
        .await
        .unwrap_err()
        .to_string();
    assert!(!error.contains("secret") && !error.contains("https://"));
    assert!(fixture.log().is_empty());
    let manager = fixture.manager();
    let http = manager.recent_events("test").await.unwrap_err().to_string();
    assert!(http.contains("500") && !http.contains("secret"));
    assert!(manager.health("test").await.is_err());
    let logical = manager.channels("test").await.unwrap_err().to_string();
    assert!(!logical.contains("secret"));
    assert!(manager
        .recent_events("test")
        .await
        .unwrap_err()
        .to_string()
        .contains("302"));
    assert_eq!(fixture.log().len(), 5);
}

#[tokio::test]
async fn reject_untrusted_origin_and_oversized_response() {
    let fixture = Fixture::new(vec![Reply {
        body: vec![b'a'; wire::JSON_LIMIT + 1],
        status: 200,
        content_type: "text/plain",
        additional_headers: String::new(),
    }])
    .await;
    for origin in [
        "http://localhost:8080",
        "https://user:pwd@localhost/",
        "https://localhost/settings",
        "https://localhost/?sid=secret",
        "https://localhost/#part",
    ] {
        let mut cfg = fixture.config.clone();
        cfg.url = origin.into();
        assert!(TrassirManager::new(HashMap::from([("test".into(), cfg)])).is_err());
    }
    let manager = fixture.manager();
    assert!(manager.screenshot("test", "../../", None).await.is_err());
    assert!(manager
        .screenshot("test", "camera1", Some("not-a-time"))
        .await
        .is_err());
    assert!(fixture.log().is_empty());
    let error = manager.recent_events("test").await.unwrap_err().to_string();
    assert!(error.contains("size limit"));
}
