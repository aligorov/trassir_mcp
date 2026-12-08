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
    fn mp4() -> Self {
        Self {
            status: 200,
            content_type: "video/mp4",
            body: b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00mp42isom".to_vec(),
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
    assert!(manager.channels_with_fresh("test", true).await.is_err());
    assert!(manager.channels_with_fresh("test", true).await.is_err());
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

#[tokio::test]
async fn legacy_static_rsa_1024_self_signed_cert_requires_exact_pin() {
    use openssl::{
        asn1::{Asn1Integer, Asn1Time},
        bn::BigNum,
        hash::MessageDigest,
        pkey::PKey,
        rsa::Rsa,
        ssl::{SslAcceptor, SslMethod, SslVersion},
        x509::{X509NameBuilder, X509},
    };
    use std::pin::Pin;
    use tokio_openssl::SslStream;

    fn make_self_signed_1024_cert(serial: u32) -> (PKey<openssl::pkey::Private>, X509) {
        let rsa = Rsa::generate(1024).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "TRASSIR").unwrap();
        let name = name.build();
        let mut builder = X509::builder().unwrap();
        builder.set_version(2).unwrap();
        let serial_bn = BigNum::from_u32(serial).unwrap();
        let serial_asn1 = Asn1Integer::from_bn(&serial_bn).unwrap();
        builder.set_serial_number(&serial_asn1).unwrap();
        builder.set_subject_name(&name).unwrap();
        builder.set_issuer_name(&name).unwrap();
        builder.set_pubkey(&pkey).unwrap();
        builder
            .set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        builder
            .set_not_after(&Asn1Time::days_from_now(365).unwrap())
            .unwrap();
        builder.sign(&pkey, MessageDigest::sha256()).unwrap();
        (pkey, builder.build())
    }

    let (pkey, cert) = make_self_signed_1024_cert(1);
    let cert_pem = String::from_utf8(cert.to_pem().unwrap()).unwrap();
    let (_, other_cert) = make_self_signed_1024_cert(2);
    let other_pem = String::from_utf8(other_cert.to_pem().unwrap()).unwrap();

    let mut acceptor_builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
    acceptor_builder
        .set_min_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    acceptor_builder
        .set_max_proto_version(Some(SslVersion::TLS1_2))
        .unwrap();
    acceptor_builder
        .set_cipher_list("AES256-GCM-SHA384:@SECLEVEL=0")
        .unwrap();
    acceptor_builder.set_private_key(&pkey).unwrap();
    acceptor_builder.set_certificate(&cert).unwrap();
    let acceptor = Arc::new(acceptor_builder.build());

    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let requests = Arc::new(StdMutex::new(Vec::new()));
    let log = requests.clone();

    let replies = Arc::new(StdMutex::new(VecDeque::from([
        Reply::login("legacy-sid"),
        Reply::json(serde_json::json!({"uptime":"123","channels_online":"2"})),
        Reply::jpeg(),
    ])));
    let replies_ref = replies.clone();

    let task = tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            let acceptor = acceptor.clone();
            let log = log.clone();
            let replies_ref = replies_ref.clone();
            tokio::spawn(async move {
                let ssl = openssl::ssl::Ssl::new(acceptor.context()).unwrap();
                let mut stream = SslStream::new(ssl, tcp).unwrap();
                if Pin::new(&mut stream).accept().await.is_err() {
                    return;
                }
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 || raw.len() > 8192 {
                        break;
                    }
                    raw.extend_from_slice(&buf[..n]);
                }
                if raw.is_empty() {
                    return;
                }
                log.lock().unwrap().push(String::from_utf8(raw).unwrap());
                let reply = replies_ref
                    .lock()
                    .unwrap()
                    .pop_front()
                    .unwrap_or_else(|| Reply::json(serde_json::json!({})));
                let head = format!(
                    "HTTP/1.1 {} legacy\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    reply.status,
                    reply.content_type,
                    reply.body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&reply.body).await;
                let _ = stream.shutdown().await;
            });
        }
    });

    let base_config = ServerConfig {
        id: "legacy".into(),
        name: "Legacy".into(),
        url: format!("https://127.0.0.1:{port}"),
        username: "admin".into(),
        password: "secret".into(),
        sdk_password: None,
        ca_pem: None,
        read_only: true,
        screenshot_profile: ScreenshotProfile::DsslQuery,
    };

    // Without ca_pem: must fail closed before sending HTTP bytes.
    assert!(Fixture::manager_for(&base_config)
        .health("legacy")
        .await
        .is_err());
    assert!(requests.lock().unwrap().is_empty());

    // With a different cert in ca_pem: must fail closed before sending HTTP bytes.
    let mut wrong_pin = base_config.clone();
    wrong_pin.ca_pem = Some(other_pem);
    let wrong_err = Fixture::manager_for(&wrong_pin)
        .health("legacy")
        .await
        .unwrap_err()
        .to_string();
    assert!(
        wrong_err.contains("certificate verification failed"),
        "unexpected error: {wrong_err}"
    );
    assert!(requests.lock().unwrap().is_empty());

    // Probing the peer certificate over TLS 1.2 RSA-1024 yields valid PEM without HTTP bytes.
    let probed = super::probe_peer_certificate(&reqwest::Url::parse(&base_config.url).unwrap())
        .await
        .expect("probe_peer_certificate must extract 1024-bit RSA self-signed cert");
    assert_eq!(probed.subject, "CN=TRASSIR");
    assert_eq!(probed.chain_len, 1);
    assert!(!probed.sha256.is_empty());
    assert_eq!(probed.ca_pem.trim(), cert_pem.trim());
    assert!(requests.lock().unwrap().is_empty());

    // With the exact server certificate in ca_pem: static RSA 1024-bit succeeds.
    let mut pinned = base_config;
    pinned.ca_pem = Some(probed.ca_pem);
    let manager = Fixture::manager_for(&pinned);
    let health = manager.health("legacy").await.unwrap();
    assert_eq!(health["uptime"], "123");
    assert_eq!(
        manager.screenshot("legacy", "cam1", None).await.unwrap(),
        Reply::jpeg().body
    );
    assert_eq!(requests.lock().unwrap().len(), 3);

    task.abort();
}

#[tokio::test]
async fn user_write_operations_require_non_readonly_and_follow_sdk_sequence() {
    use serde_json::json;

    let replies = vec![
        Reply::login("user-sid"),
        Reply::json(json!({"channels":[{"guid":"cam1","name":"Cam 1"}]})),
        Reply::json(json!({"name":"srv1","type":"LocalServer","subdirs":[],"values":[]})),
        Reply::json(json!({"name":"users","type":"UsersFolder","subdirs":["Admin","user_add"]})),
        Reply::json(json!({"name":"Admin","type":"User","values":["name"]})),
        Reply::json(
            json!({"directory":"users/Admin/","name":"name","type":"string","value":"Admin"}),
        ),
        Reply::json(
            json!({"directory":"users/user_add/","name":"new_user_id","type":"string","value":"uNew01"}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"name":"users","type":"UsersFolder","subdirs":["Admin","uNew01","user_add"]}),
        ),
        Reply::json(
            json!({"directory":"users/uNew01/","name":"name","type":"string","value":"op_cam1"}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"users/uNew01/","name":"acl","type":"string","value":"/srv1/channels/cam1,3"}),
        ),
        Reply::json(json!({"name":"uNew01","type":"User","values":["name","acl","base_rights"]})),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"name":"users","type":"UsersFolder","subdirs":["Admin","user_add"]})),
    ];
    let fixture = Fixture::new(replies).await;

    // read_only=true must reject write operations before any HTTP request is sent.
    let ro_manager = fixture.manager();
    assert!(ro_manager
        .user_create(
            "test",
            CreateUserParams {
                username: "op_cam1".into(),
                password: "StrongPass1!".into(),
                base_rights: 256,
                enable_web: true,
                enable_remote: true,
                enable_local: true,
                cameras: vec![],
            },
        )
        .await
        .is_err());
    assert!(fixture.log().is_empty());

    let mut rw_cfg = fixture.config.clone();
    rw_cfg.read_only = false;
    let rw_manager = Fixture::manager_for(&rw_cfg);
    let created = rw_manager
        .user_create(
            "test",
            CreateUserParams {
                username: "op_cam1".into(),
                password: "StrongPass1!".into(),
                base_rights: 256,
                enable_web: true,
                enable_remote: true,
                enable_local: true,
                cameras: vec![CameraRight {
                    channel_guid: "cam1".into(),
                    view: true,
                    archive: true,
                    control: false,
                    setup: false,
                    ptz: false,
                    audio: false,
                }],
            },
        )
        .await
        .unwrap();
    assert_eq!(created["user_id"], "uNew01");
    assert_eq!(created["acl"], "/srv1/channels/cam1,3");
    assert!(created.get("password").is_none());

    let deleted = rw_manager.user_delete("test", "uNew01").await.unwrap();
    assert_eq!(deleted, json!({"user_id":"uNew01","deleted":true}));

    let log = fixture.log();
    assert!(log.iter().any(
        |r| r.starts_with("POST /settings/users/uNew01/?sid=user-sid")
            && r.contains("acl=%2Fsrv1%2Fchannels%2Fcam1%2C3")
    ));
}

#[tokio::test]
async fn group_write_operations_follow_sdk_sequence() {
    use serde_json::json;

    let replies = vec![
        Reply::login("user-sid"),
        Reply::json(json!({"channels":[{"guid":"cam1","name":"Cam 1"}]})),
        Reply::json(json!({"name":"srv1","type":"LocalServer","subdirs":[],"values":[]})),
        Reply::json(json!({"name":"users","type":"UsersFolder","subdirs":["Admin","user_add"]})),
        Reply::json(json!({"name":"Admin","type":"User","values":["name"]})),
        Reply::json(
            json!({"directory":"users/user_add/","name":"new_user_id","type":"string","value":"gNew01"}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"name":"users","type":"UsersFolder","subdirs":["Admin","gNew01","user_add"]}),
        ),
        Reply::json(
            json!({"directory":"users/gNew01/","name":"name","type":"string","value":"grp_gate"}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"users/gNew01/","name":"acl","type":"string","value":"/srv1/channels/cam1,1"}),
        ),
        Reply::json(
            json!({"name":"users","type":"UsersFolder","subdirs":["Admin","gNew01","user_add"]}),
        ),
        Reply::json(json!({"name":"Admin","type":"User","values":["name"]})),
        Reply::json(json!({"name":"gNew01","type":"Group","values":["name","acl","base_rights"]})),
        Reply::json(
            json!({"directory":"users/gNew01/","name":"name","type":"string","value":"grp_gate"}),
        ),
        Reply::json(json!({"name":"u01","type":"User","values":["name","group"]})),
        Reply::json(json!({"name":"gNew01","type":"Group","values":["name","acl"]})),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"users/u01/","name":"group","type":"string","value":"gNew01"}),
        ),
        Reply::json(json!({"name":"gNew01","type":"Group","values":["name","acl","base_rights"]})),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"name":"users","type":"UsersFolder","subdirs":["Admin","user_add"]})),
    ];
    let fixture = Fixture::new(replies).await;
    let mut rw_cfg = fixture.config.clone();
    rw_cfg.read_only = false;
    let manager = Fixture::manager_for(&rw_cfg);

    let grp = manager
        .group_create(
            "test",
            CreateGroupParams {
                name: "grp_gate".into(),
                base_rights: 256,
                cameras: vec![CameraRight {
                    channel_guid: "cam1".into(),
                    view: true,
                    archive: false,
                    control: false,
                    setup: false,
                    ptz: false,
                    audio: false,
                }],
            },
        )
        .await
        .unwrap();
    assert_eq!(grp["group_id"], "gNew01");
    assert_eq!(grp["acl"], "/srv1/channels/cam1,1");

    let listed = manager.group_list("test", None, 10).await.unwrap();
    assert_eq!(
        listed["groups"],
        json!([{"group_id":"gNew01","kind":"Group","name":"grp_gate"}])
    );

    let assigned = manager
        .user_set_group("test", "u01", Some("gNew01"))
        .await
        .unwrap();
    assert_eq!(assigned, json!({"user_id":"u01","group_id":"gNew01"}));

    let deleted = manager.group_delete("test", "gNew01").await.unwrap();
    assert_eq!(deleted, json!({"group_id":"gNew01","deleted":true}));

    // read_only=true must reject group creation before sending HTTP bytes.
    assert!(fixture
        .manager()
        .group_create(
            "test",
            CreateGroupParams {
                name: "blocked".into(),
                base_rights: 0,
                cameras: vec![],
            },
        )
        .await
        .is_err());
}

#[tokio::test]
async fn user_update_and_clone_permissions_follow_sdk_sequence() {
    use super::{ClonePermissionsParams, UpdateUserParams};
    use serde_json::json;
    use std::collections::HashMap;

    let replies = vec![
        Reply::login("user-sid"),
        // user_update
        Reply::json(json!({"name":"u01","type":"User","values":["name","acl","base_rights"]})),
        Reply::json(
            json!({"name":"users","type":"UsersFolder","subdirs":["Admin","u01","user_add"]}),
        ),
        Reply::json(json!({"name":"Admin","type":"User","values":["name"]})),
        Reply::json(
            json!({"directory":"users/Admin/","name":"name","type":"string","value":"Admin"}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        // user_clone_permissions (same_server = true)
        Reply::json(
            json!({"name":"u01","type":"User","values":["name","acl","base_rights","group"]}),
        ),
        Reply::json(
            json!({"name":"u02","type":"User","values":["name","acl","base_rights","group"]}),
        ),
        Reply::json(
            json!({"directory":"users/u01/","name":"base_rights","type":"integer","value":"256"}),
        ),
        Reply::json(
            json!({"directory":"users/u01/","name":"acl","type":"string","value":"/srv1/channels/cam1,3"}),
        ),
        Reply::json(json!({"directory":"users/u01/","name":"group","type":"string","value":"g01"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"name":"srv1","type":"LocalServer","subdirs":[],"values":[]})),
        Reply::json(json!({"channels":[{"guid":"cam2","name":"Cam 2"}]})),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"users/u02/","name":"acl","type":"string","value":"/srv1/channels/cam2,3"}),
        ),
    ];
    let fixture = Fixture::new(replies).await;
    let mut rw_cfg = fixture.config.clone();
    rw_cfg.read_only = false;
    let manager = Fixture::manager_for(&rw_cfg);

    let updated = manager
        .user_update(
            "test",
            UpdateUserParams {
                user_id: "u01".into(),
                name: Some("operator_one".into()),
                password: None,
                base_rights: Some(256),
                enable_web: Some(true),
                enable_remote: None,
                enable_local: None,
                can_change_password: None,
                ptz_priority: None,
                notes: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(updated["user_id"], "u01");
    assert_eq!(
        updated["updated_fields"],
        json!(["name", "base_rights", "enable_web"])
    );

    let mut ch_map = HashMap::new();
    ch_map.insert("cam1".to_owned(), "cam2".to_owned());
    let cloned = manager
        .user_clone_permissions(
            "test",
            "test",
            ClonePermissionsParams {
                source_user_id: "u01".into(),
                target_user_id: "u02".into(),
                same_server: false,
                channel_map: ch_map,
                skip_unmapped: false,
                merge: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(cloned["acl"], "/srv1/channels/cam2,3");
    assert_eq!(cloned["group_id"], "g01");
}

#[tokio::test]
async fn settings_redacts_secrets_and_updates_channel_and_batch() {
    use super::{ChannelSettingsPatch, SettingEntry};
    use serde_json::json;

    let replies = vec![
        Reply::login("user-sid"),
        // settings_read("webserver/")
        Reply::json(json!({
            "name":"webserver",
            "type":"Webserver",
            "subdirs":[],
            "values":["http_port","sdk_password","videoserver_port"]
        })),
        Reply::json(
            json!({"directory":"webserver/","name":"http_port","type":"integer","value":"8080"}),
        ),
        Reply::json(
            json!({"directory":"webserver/","name":"videoserver_port","type":"integer","value":"555"}),
        ),
        // settings_batch_set
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"webserver/","name":"videoserver_port","type":"integer","value":"556"}),
        ),
        // channel_set_settings
        Reply::json(
            json!({"name":"cam1","type":"Channel","subdirs":[],"values":["name","record_mode_local"]}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"channels/cam1/","name":"name","type":"string","value":"Gate"}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"channels/cam1/","name":"record_mode_local","type":"string","value":"Always"}),
        ),
    ];
    let fixture = Fixture::new(replies).await;
    let mut rw_cfg = fixture.config.clone();
    rw_cfg.read_only = false;
    let manager = Fixture::manager_for(&rw_cfg);

    let read = manager
        .settings_read("test", "webserver/", None)
        .await
        .unwrap();
    assert_eq!(read["values"]["http_port"], "8080");
    assert_eq!(read["redacted_keys"], json!(["sdk_password"]));
    assert!(manager
        .settings_read("test", "webserver/sdk_password", None)
        .await
        .is_err());
    assert!(manager
        .settings_set("test", "webserver/sdk_password", json!("hack"))
        .await
        .is_err());

    let batch = manager
        .settings_batch_set(
            "test",
            vec![SettingEntry {
                path: "webserver/videoserver_port".into(),
                value: json!(556),
            }],
        )
        .await
        .unwrap();
    assert_eq!(batch["updated"], 1);
    assert_eq!(batch["results"][0]["confirmed_value"], "556");

    let ch_set = manager
        .channel_set_settings(
            "test",
            "cam1",
            ChannelSettingsPatch {
                name: Some("Gate".into()),
                record_mode_local: Some("Always".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(ch_set["updated"]["name"], "Gate");
    assert_eq!(ch_set["updated"]["record_mode_local"], "Always");
}

#[tokio::test]
async fn ip_device_crud_move_and_migrate_work() {
    use super::{AddIpDeviceParams, MigrateIpDeviceParams, MoveCameraParams, UpdateIpDeviceParams};
    use serde_json::json;

    let replies = vec![
        Reply::login("user-sid"),
        // ip_device_add
        Reply::json(
            json!({"name":"ip_camera_add","type":"GrabberAddStep1","subdirs":["ONVIF","RTSP"],"values":["families"]}),
        ),
        Reply::json(
            json!({"name":"ip_cameras","type":"IpCamerasFolder","subdirs":["ip_camera_add"],"values":[]}),
        ),
        Reply::json(json!({"success":"1"})), // load_dll
        Reply::json(
            json!({"directory":"ip_cameras/ip_camera_add/ONVIF/","name":"allocated_guid","type":"string","value":"dev01"}),
        ),
        Reply::json(json!({"success":"1"})), // create_address
        Reply::json(json!({"success":"1"})), // create_port
        Reply::json(json!({"success":"1"})), // create_username
        Reply::json(json!({"success":"1"})), // create_disabled
        Reply::json(json!({"success":"1"})), // create_now
        Reply::json(
            json!({"name":"ip_cameras","type":"IpCamerasFolder","subdirs":["dev01","ip_camera_add"],"values":[]}),
        ),
        Reply::json(json!({"success":"1"})), // folder
        Reply::json(json!({"success":"1"})), // channel00_folder
        Reply::json(json!({"success":"1"})), // channel00_name
        Reply::json(
            json!({"name":"dev01","type":"Grabber","subdirs":[],"values":["connection_ip","connection_password","channel00_name","folder"]}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/dev01/","name":"connection_ip","type":"string","value":"10.0.0.10"}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/dev01/","name":"folder","type":"string","value":"Entrance"}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/dev01/","name":"channel00_name","type":"string","value":"Gate Cam"}),
        ),
        // ip_device_update
        Reply::json(
            json!({"name":"dev01","type":"Grabber","subdirs":[],"values":["connection_ip","channel00_fps"]}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"ip_cameras/dev01/","name":"channel00_fps","type":"integer","value":"25"}),
        ),
        // camera_move (needs sdk login for objects/ probe)
        Reply::json(json!({"success":"1"})),
        Reply::login("sdk-sid"),
        Reply::json(
            json!([{"guid":"dev01","class":"IP Device","name":"Dev 1","parent":"srv1"},{"guid":"cam01","class":"Channel","name":"Gate Cam","parent":"dev01"}]),
        ),
        Reply::json(
            json!({"name":"dev01","type":"Grabber","subdirs":[],"values":["channel00_guid","folder","channel00_folder"]}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/dev01/","name":"channel00_guid","type":"string","value":"cam01"}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        // ip_device_migrate (source -> target same fixture node)
        Reply::json(
            json!({"name":"dev01","type":"Grabber","subdirs":[],"values":["family","connection_ip","channel00_name","channel00_guid","connection_password"]}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/dev01/","name":"connection_ip","type":"string","value":"10.0.0.10"}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/dev01/","name":"family","type":"string","value":"ONVIF"}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/dev01/","name":"channel00_guid","type":"string","value":"cam01"}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/dev01/","name":"channel00_name","type":"string","value":"Gate Cam"}),
        ),
        Reply::json(
            json!({"directory":"channels/cam01/","name":"name","type":"string","value":"Gate Cam Fixed"}),
        ),
        // target add_ip_device inside migrate
        Reply::json(
            json!({"name":"ip_camera_add","type":"GrabberAddStep1","subdirs":["ONVIF"],"values":[]}),
        ),
        Reply::json(
            json!({"name":"ip_cameras","type":"IpCamerasFolder","subdirs":["dev01","ip_camera_add"],"values":[]}),
        ),
        Reply::json(json!({"success":"1"})), // load_dll
        Reply::json(
            json!({"directory":"ip_cameras/ip_camera_add/ONVIF/","name":"allocated_guid","type":"string","value":"dev02"}),
        ),
        Reply::json(json!({"success":"1"})), // create_address
        Reply::json(json!({"success":"1"})), // create_disabled
        Reply::json(json!({"success":"1"})), // create_now
        Reply::json(
            json!({"name":"ip_cameras","type":"IpCamerasFolder","subdirs":["dev01","dev02","ip_camera_add"],"values":[]}),
        ),
        Reply::json(json!({"success":"1"})), // channel00_name
        Reply::json(
            json!({"name":"dev02","type":"Grabber","subdirs":[],"values":["name","connection_ip","channel00_guid"]}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/dev02/","name":"connection_ip","type":"string","value":"10.0.0.10"}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/dev02/","name":"name","type":"string","value":"TR-D"}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/dev02/","name":"channel00_guid","type":"string","value":"cam02"}),
        ),
        // dst_keys, set dev name, dst_ch, set channel name, copy 13 channel settings
        Reply::json(
            json!({"name":"dev02","type":"Grabber","subdirs":[],"values":["name","connection_ip","channel00_guid"]}),
        ),
        Reply::json(json!({"success":"1"})), // ip_cameras/dev02/name
        Reply::json(
            json!({"directory":"ip_cameras/dev02/","name":"channel00_guid","type":"string","value":"cam02"}),
        ),
        Reply::json(json!({"success":"1"})), // channels/cam02/name
        Reply::json(
            json!({"directory":"channels/cam01/","name":"detectors_source_stream","type":"string","value":"Main"}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        // remove_source: delete_ip_device(dev01)
        Reply::json(
            json!({"name":"ip_cameras","type":"IpCamerasFolder","subdirs":["dev01","dev02","ip_camera_add"],"values":[]}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"name":"ip_cameras","type":"IpCamerasFolder","subdirs":["dev02","ip_camera_add"],"values":[]}),
        ),
    ];
    let fixture = Fixture::new(replies).await;
    let mut rw_cfg = fixture.config.clone();
    rw_cfg.read_only = false;
    rw_cfg.sdk_password = Some("sdk123".into());
    let manager = Fixture::manager_for(&rw_cfg);

    let added = manager
        .ip_device_add(
            "test",
            AddIpDeviceParams {
                family: "ONVIF".into(),
                ip: "10.0.0.10".into(),
                port: Some(80),
                username: Some("admin".into()),
                password: None,
                model: None,
                enabled: true,
                economy_mode: None,
                name: Some("Gate Cam".into()),
                folder: Some("Entrance".into()),
            },
        )
        .await
        .unwrap();
    assert_eq!(added["device_guid"], "dev01");
    assert_eq!(
        added["device"]["redacted_keys"],
        json!(["connection_password"])
    );

    let upd = manager
        .ip_device_update(
            "test",
            UpdateIpDeviceParams {
                device_guid: "dev01".into(),
                name: None,
                channel00_guid: None,
                folder: None,
                connection_ip: None,
                connection_port: None,
                connection_username: None,
                connection_password: None,
                grabber_enabled: None,
                economy_mode: None,
                channel00_name: None,
                channel00_folder: None,
                channel00_resolution: None,
                channel00_fps: Some(25),
                channel00_video_bitrate: None,
                channel00_codec: None,
                channel00_ext_enabled: None,
                channel00_ext_fps: None,
                channel00_ext_video_bitrate: None,
                channel00_ext_resolution: None,
                reboot: None,
                synchronize_time: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(upd["confirmed"]["channel00_fps"], "25");

    let moved = manager
        .camera_move(
            "test",
            MoveCameraParams {
                channel_guid: "cam01".into(),
                new_folder: Some("South".into()),
                new_name: None,
                new_connection_ip: None,
                new_connection_port: None,
                new_connection_username: None,
                new_connection_password: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(moved["device_guid"], "dev01");
    assert_eq!(moved["device_updated"], json!(["channel00_folder"]));

    let migrated = manager
        .ip_device_migrate(
            "test",
            "test",
            MigrateIpDeviceParams {
                device_guid: "dev01".into(),
                override_ip: None,
                override_port: None,
                override_username: None,
                override_password: None,
                new_name: None,
                new_folder: None,
                copy_permissions: false,
                disable_source: false,
                remove_source: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(migrated["target_device_guid"], "dev02");
    assert_eq!(migrated["target_channel_guid"], "cam02");
    assert_eq!(migrated["channel_name"], "Gate Cam Fixed");
    assert_eq!(migrated["source_action"], "deleted");
    assert_eq!(
        migrated["copied_channel_keys"],
        json!(["name", "detectors_source_stream"])
    );
}

#[tokio::test]
async fn cross_server_migration_copies_names_and_acl_and_merge_works() {
    use super::{ClonePermissionsParams, MigrateIpDeviceParams};
    use crate::trassir::TrassirManager;
    use serde_json::json;
    use std::collections::HashMap;

    let src_replies = vec![
        Reply::login("src-sid"),
        // 1) ip_device_migrate read source grabber ("name", "family", "connection_ip", "channel00_guid")
        Reply::json(
            json!({"name":"devA","type":"Grabber","subdirs":[],"values":["name","family","connection_ip","channel00_guid"]}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/devA/","name":"connection_ip","type":"string","value":"10.0.1.5"}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/devA/","name":"family","type":"string","value":"TRASSIR"}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/devA/","name":"name","type":"string","value":"Cam North Dev"}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/devA/","name":"channel00_guid","type":"string","value":"chA"}),
        ),
        // read channel name + 13 channel settings (all missing here)
        Reply::json(
            json!({"directory":"channels/chA/","name":"name","type":"string","value":"Cam North"}),
        ),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        Reply::json(json!({"success":"0","error_code":"no such file"})),
        // copy_permissions read on source
        Reply::json(json!({"name":"srvA","type":"LocalServer","subdirs":[],"values":[]})),
        Reply::json(
            json!({"name":"users","type":"UsersFolder","subdirs":["Admin","uSrc1","uSrc2"],"values":[]}),
        ),
        Reply::json(json!({"name":"uSrc1","type":"User","values":["name","acl"]})),
        Reply::json(
            json!({"directory":"users/uSrc1/","name":"acl","type":"string","value":"/srvA/channels/chA,3"}),
        ),
        Reply::json(
            json!({"directory":"users/uSrc1/","name":"name","type":"string","value":"alice"}),
        ),
        Reply::json(json!({"name":"uSrc2","type":"User","values":["name","acl"]})),
        Reply::json(
            json!({"directory":"users/uSrc2/","name":"acl","type":"string","value":"/srvA/channels/chA,1"}),
        ),
        Reply::json(
            json!({"directory":"users/uSrc2/","name":"name","type":"string","value":"local_only"}),
        ),
        // disable_source write
        Reply::json(json!({"success":"1"})),
        // 2) user_clone_permissions read source uSrc1
        Reply::json(json!({"name":"uSrc1","type":"User","values":["name","acl","base_rights"]})),
        Reply::json(
            json!({"directory":"users/uSrc1/","name":"base_rights","type":"integer","value":"256"}),
        ),
        Reply::json(
            json!({"directory":"users/uSrc1/","name":"acl","type":"string","value":"/srvA/channels/chA,3,/srvA/channels/chMissing,1"}),
        ),
        Reply::json(json!({"name":"srvA","type":"LocalServer","subdirs":[],"values":[]})),
    ];

    let dst_replies = vec![
        Reply::login("dst-sid"),
        // 1) target add_ip_device inside migrate
        Reply::json(
            json!({"name":"ip_camera_add","type":"GrabberAddStep1","subdirs":["TRASSIR"],"values":[]}),
        ),
        Reply::json(
            json!({"name":"ip_cameras","type":"IpCamerasFolder","subdirs":["ip_camera_add"],"values":[]}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"ip_cameras/ip_camera_add/TRASSIR/","name":"allocated_guid","type":"string","value":"devB"}),
        ),
        Reply::json(json!({"success":"1"})), // create_address
        Reply::json(json!({"success":"1"})), // create_password
        Reply::json(json!({"success":"1"})), // create_disabled
        Reply::json(json!({"success":"1"})), // create_now
        Reply::json(
            json!({"name":"ip_cameras","type":"IpCamerasFolder","subdirs":["devB","ip_camera_add"],"values":[]}),
        ),
        Reply::json(json!({"success":"1"})), // channel00_name
        Reply::json(
            json!({"name":"devB","type":"Grabber","subdirs":[],"values":["name","connection_ip","channel00_guid"]}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/devB/","name":"connection_ip","type":"string","value":"10.0.1.5"}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/devB/","name":"name","type":"string","value":""}),
        ),
        Reply::json(
            json!({"directory":"ip_cameras/devB/","name":"channel00_guid","type":"string","value":"chB"}),
        ),
        // dst_keys, device name, dst_ch, channel name
        Reply::json(
            json!({"name":"devB","type":"Grabber","subdirs":[],"values":["name","connection_ip","channel00_guid"]}),
        ),
        Reply::json(json!({"success":"1"})), // devB/name=Cam North Dev
        Reply::json(
            json!({"directory":"ip_cameras/devB/","name":"channel00_guid","type":"string","value":"chB"}),
        ),
        Reply::json(json!({"success":"1"})), // channels/chB/name=Cam North
        // copy_permissions target scan + merge ACL for alice
        Reply::json(json!({"name":"srvB","type":"LocalServer","subdirs":[],"values":[]})),
        Reply::json(
            json!({"name":"users","type":"UsersFolder","subdirs":["Admin","uDst1"],"values":[]}),
        ),
        Reply::json(json!({"name":"uDst1","type":"User","values":["name","acl"]})),
        Reply::json(
            json!({"directory":"users/uDst1/","name":"name","type":"string","value":"alice"}),
        ),
        Reply::json(
            json!({"directory":"users/uDst1/","name":"acl","type":"string","value":"/srvB/channels/chExisting,1"}),
        ),
        Reply::json(json!({"success":"1"})), // POST merged acl for uDst1
        // 2) user_clone_permissions target uDst1 (skip_unmapped + merge)
        Reply::json(json!({"name":"uDst1","type":"User","values":["name","acl","base_rights"]})),
        Reply::json(
            json!({"directory":"users/uDst1/","name":"acl","type":"string","value":"/srvB/channels/chExisting,1"}),
        ),
        Reply::json(json!({"name":"srvB","type":"LocalServer","subdirs":[],"values":[]})),
        Reply::json(
            json!({"channels":[{"guid":"chExisting","name":"Existing"},{"guid":"chB","name":"Cam North"}]}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"users/uDst1/","name":"acl","type":"string","value":"/srvB/channels/chExisting,1,/srvB/channels/chB,3"}),
        ),
        // 3) user_assign_cameras merge=true
        Reply::json(json!({"name":"uDst1","type":"User","values":["name","acl","base_rights"]})),
        Reply::json(
            json!({"channels":[{"guid":"chExisting","name":"Existing"},{"guid":"chB","name":"Cam North"}]}),
        ),
        Reply::json(json!({"name":"srvB","type":"LocalServer","subdirs":[],"values":[]})),
        Reply::json(
            json!({"directory":"users/uDst1/","name":"acl","type":"string","value":"/srvB/channels/chExisting,1"}),
        ),
        Reply::json(
            json!({"directory":"users/uDst1/","name":"base_rights","type":"integer","value":"256"}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"users/uDst1/","name":"acl","type":"string","value":"/srvB/channels/chExisting,1,/srvB/channels/chB,7"}),
        ),
    ];

    let src_fix = Fixture::new(src_replies).await;
    let dst_fix = Fixture::new(dst_replies).await;
    let mut src_cfg = src_fix.config.clone();
    src_cfg.id = "src".into();
    src_cfg.read_only = false;
    let mut dst_cfg = dst_fix.config.clone();
    dst_cfg.id = "dst".into();
    dst_cfg.read_only = false;

    let mut map = HashMap::new();
    map.insert("src".to_owned(), src_cfg);
    map.insert("dst".to_owned(), dst_cfg);
    let manager = TrassirManager::new(map).unwrap();

    let res = manager
        .ip_device_migrate(
            "src",
            "dst",
            MigrateIpDeviceParams {
                device_guid: "devA".into(),
                override_ip: None,
                override_port: None,
                override_username: None,
                override_password: Some("cam_pw".into()),
                new_name: None,
                new_folder: None,
                copy_permissions: true,
                disable_source: true,
                remove_source: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(res["device_name"], "Cam North Dev");
    assert_eq!(res["channel_name"], "Cam North");
    assert_eq!(res["source_action"], "disabled");
    assert_eq!(res["permissions"]["copied_permissions"][0]["name"], "alice");
    assert_eq!(
        res["permissions"]["unmatched_source_accounts"][0]["name"],
        "local_only"
    );

    let mut ch_map = HashMap::new();
    ch_map.insert("chA".to_owned(), "chB".to_owned());
    let cloned = manager
        .user_clone_permissions(
            "src",
            "dst",
            ClonePermissionsParams {
                source_user_id: "uSrc1".into(),
                target_user_id: "uDst1".into(),
                same_server: false,
                channel_map: ch_map,
                skip_unmapped: true,
                merge: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(cloned["skipped_channels"], json!(["chMissing"]));
    assert_eq!(
        cloned["acl"],
        "/srvB/channels/chExisting,1,/srvB/channels/chB,3"
    );

    let assigned = manager
        .user_assign_cameras(
            "dst",
            "uDst1",
            None,
            vec![CameraRight {
                channel_guid: "chB".into(),
                view: true,
                archive: true,
                control: true,
                setup: false,
                ptz: false,
                audio: false,
            }],
            true,
        )
        .await
        .unwrap();
    assert_eq!(assigned["merged"], true);
    assert_eq!(
        assigned["acl"],
        "/srvB/channels/chExisting,1,/srvB/channels/chB,7"
    );
}

#[tokio::test]
async fn stream_archive_jit_export_and_ptz_work() {
    use super::{
        ArchiveCommandParams, JitExportParams, LocalExportParams, PtzControlParams, StreamUrlParams,
    };
    use serde_json::json;

    let replies = vec![
        Reply::login("user-sid"),
        // channel_stream_url
        Reply::json(json!({"value":"555"})),
        Reply::json(json!({"value":"554"})),
        Reply::json(json!({"value":"8080"})),
        Reply::json(json!({"success":1,"token":"tok123"})),
        // archive_playback_control (explicit token)
        Reply::json(json!({"success":"1"})),
        // archive_jit_export (returns binary payload)
        Reply::json(json!({"success":"1","task_id":"jit1"})),
        Reply::mp4(),
        // archive_export_tasks list
        Reply::json(json!([{"id":"exp1","state_desc":"in_progress"}])),
        // ptz_execute
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        // archive_export_local (needs sdk login)
        Reply::login("sdk-sid"),
        Reply::json(json!({"success":"1"})),
    ];
    let fixture = Fixture::new(replies).await;
    let mut rw_cfg = fixture.config.clone();
    rw_cfg.read_only = false;
    rw_cfg.sdk_password = Some("sdk123".into());
    let manager = Fixture::manager_for(&rw_cfg);

    let stream = manager
        .channel_stream_url(
            "test",
            StreamUrlParams {
                channel_guid: "cam01".into(),
                container: "rtsp".into(),
                stream: "main".into(),
                quality: None,
                framerate: None,
                hw: None,
            },
        )
        .await
        .unwrap();
    assert!(stream["url"].as_str().unwrap().ends_with(":555/tok123"));
    assert!(stream["rtsp_native_port_url"]
        .as_str()
        .unwrap()
        .ends_with(":554/tok123"));

    let pb = manager
        .archive_playback_control(
            "test",
            ArchiveCommandParams {
                channel_guid: None,
                token: Some("tok123".into()),
                stream: "archive_main".into(),
                command: "play".into(),
                start: Some("20261207T100000".into()),
                stop: None,
                speed: Some(2),
                timestamp: None,
                direction: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(pb["command"], "play");

    let jit = manager
        .archive_jit_export(
            "test",
            JitExportParams {
                resource_guid: "cam01".into(),
                start_ts: 1_765_100_000,
                end_ts: 1_765_100_060,
                is_hardware: false,
                prefer_substream: false,
                include_base64: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(jit["is_mp4"], true);
    assert!(jit["size_bytes"].as_u64().unwrap() > 0);
    assert_eq!(jit["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(jit["duration_seconds"], 60);
    assert!(jit["data_base64"].as_str().is_some());

    // Reject > 30 minute JIT export before HTTP call
    assert!(manager
        .archive_jit_export(
            "test",
            JitExportParams {
                resource_guid: "cam01".into(),
                start_ts: 1_765_100_000,
                end_ts: 1_765_103_000,
                is_hardware: false,
                prefer_substream: false,
                include_base64: false,
            },
        )
        .await
        .is_err());

    let tasks = manager.archive_export_tasks("test", None).await.unwrap();
    assert_eq!(tasks["tasks"][0]["id"], "exp1");

    let ptz = manager
        .ptz_execute(
            "test",
            PtzControlParams {
                channel_guid: "cam01".into(),
                command: "preset_goto".into(),
                speed: None,
                speed_x: None,
                speed_y: None,
                pan: None,
                tilt: None,
                zoom: None,
                preset: Some(3),
                hold_ms: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(ptz["command"], "preset_goto");

    let local = manager
        .archive_export_local(
            "test",
            LocalExportParams {
                channel_guid: "cam01".into(),
                start_time: "2026-12-07T10:00:00".into(),
                end_time: "2026-12-07T10:05:00".into(),
                filename: "clip.avi".into(),
                options: Some(json!({"want_ss": 1})),
            },
        )
        .await
        .unwrap();
    assert_eq!(local["start_time"], "2026-12-07 10:00:00");
    assert!(manager
        .archive_export_local(
            "test",
            LocalExportParams {
                channel_guid: "cam01".into(),
                start_time: "2026-12-07 10:00:00".into(),
                end_time: "2026-12-07 10:05:00".into(),
                filename: "../evil.avi".into(),
                options: None,
            },
        )
        .await
        .is_err());
}

#[tokio::test]
async fn scripts_objects_and_hardware_trigger_work() {
    use super::DeployScriptParams;
    use serde_json::{json, Map};

    let replies = vec![
        Reply::login("user-sid"),
        // script_list
        Reply::json(
            json!({"name":"scripts","type":"ScriptFolder","subdirs":["sc1"],"values":["script_new_guid","script_create_now"]}),
        ),
        Reply::json(
            json!({"name":"sc1","type":"Script","subdirs":[],"values":["name","enable","language"]}),
        ),
        Reply::json(
            json!({"directory":"scripts/sc1/","name":"name","type":"string","value":"Alert"}),
        ),
        Reply::json(
            json!({"directory":"scripts/sc1/","name":"enable","type":"integer","value":"1"}),
        ),
        Reply::json(
            json!({"directory":"scripts/sc1/","name":"language","type":"string","value":"Python"}),
        ),
        // script_inspect (redacts parameters password)
        Reply::json(
            json!({"name":"sc1","type":"Script","subdirs":[],"values":["name","parameters","script_secret"]}),
        ),
        Reply::json(
            json!({"directory":"scripts/sc1/","name":"name","type":"string","value":"Alert"}),
        ),
        Reply::json(
            json!({"directory":"scripts/sc1/","name":"parameters","type":"string","value":"url=http://hook\napi_token=s3cr3t"}),
        ),
        // script_toggle_or_run
        Reply::json(
            json!({"name":"sc1","type":"Script","subdirs":[],"values":["enable","force_run"]}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"scripts/sc1/","name":"enable","type":"integer","value":"1"}),
        ),
        // script_deploy (create new)
        Reply::json(
            json!({"name":"scripts","type":"ScriptFolder","subdirs":["sc1"],"values":["script_new_guid","script_create_now"]}),
        ),
        Reply::json(
            json!({"directory":"scripts/","name":"script_new_guid","type":"string","value":"sc2"}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"name":"scripts","type":"ScriptFolder","subdirs":["sc1","sc2"],"values":[]}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        // hardware_trigger
        Reply::json(
            json!({"name":"dev01","type":"Grabber","subdirs":[],"values":["output00_startup"]}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"directory":"ip_cameras/dev01/","name":"output00_startup","type":"integer","value":"1"}),
        ),
        // object_call_method (uses sdk login)
        Reply::login("sdk-sid"),
        Reply::json(json!([{"guid":"cam01","class":"Channel","name":"Gate"}])),
        Reply::json(json!({"success":"1"})),
    ];
    let fixture = Fixture::new(replies).await;
    let mut rw_cfg = fixture.config.clone();
    rw_cfg.read_only = false;
    rw_cfg.sdk_password = Some("sdk123".into());
    let manager = Fixture::manager_for(&rw_cfg);

    let list = manager.script_list("test", Some("Script")).await.unwrap();
    assert_eq!(list["items"][0]["name"], "Alert");

    let insp = manager.script_inspect("test", "sc1").await.unwrap();
    assert_eq!(insp["redacted_keys"], json!(["script_secret"]));
    let params_str = insp["values"]["parameters"].as_str().unwrap();
    assert!(params_str.contains("api_token=<REDACTED>"));
    assert!(!params_str.contains("s3cr3t"));

    let run = manager
        .script_toggle_or_run("test", "sc1", None, true)
        .await
        .unwrap();
    assert_eq!(run["actions"], json!(["force_run"]));

    let dep = manager
        .script_deploy(
            "test",
            DeployScriptParams {
                script_guid: None,
                name: Some("Hello".into()),
                script: Some("alert('hi')".into()),
                language: None,
                parameters: None,
                enable: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(dep["script_guid"], "sc2");
    assert_eq!(dep["created"], true);

    let hw = manager
        .hardware_trigger("test", "dev01", "output00_startup", &json!(true))
        .await
        .unwrap();
    assert_eq!(hw["confirmed_value"], "1");
    assert!(manager
        .hardware_trigger("test", "dev01", "connection_password", &json!("x"))
        .await
        .is_err());

    let mut obj_params = Map::new();
    obj_params.insert("watermark_text".into(), json!("GATE 1"));
    let obj_res = manager
        .object_call_method("test", "cam01", "set_watermark", &obj_params)
        .await
        .unwrap();
    assert_eq!(obj_res["class"], "Channel");
    assert_eq!(obj_res["method"], "set_watermark");

    let form_name = super::encode_form_kv("name", "MCP Audit Collector");
    assert_eq!(form_name, "name=MCP%20Audit%20Collector");
    let form_script = super::encode_form_kv("script", "a = 1 + 2\nalert('hi')");
    assert!(!form_script.contains('+'));
    assert_eq!(
        form_script,
        "script=a%20%3D%201%20%2B%202%0Aalert%28%27hi%27%29"
    );
}

#[tokio::test]
async fn user_audit_report_and_script_delete_work() {
    use serde_json::json;

    let replies = vec![
        Reply::login("user-sid"),
        // user_audit_report: root users -> sorted ["Admin", "u01"]
        Reply::json(
            json!({"name":"users","type":"UsersFolder","subdirs":["Admin","u01","user_add"]}),
        ),
        // Admin
        Reply::json(
            json!({"name":"Admin","type":"User","values":["name","last_login_address","last_login_time"]}),
        ),
        Reply::json(
            json!({"directory":"users/Admin/","name":"name","type":"string","value":"Admin"}),
        ),
        Reply::json(
            json!({"directory":"users/Admin/","name":"last_login_address","type":"string","value":"127.0.0.1"}),
        ),
        Reply::json(
            json!({"directory":"users/Admin/","name":"last_login_time","type":"string","value":"1796662254695147"}),
        ),
        // u01
        Reply::json(
            json!({"name":"u01","type":"User","values":["name","group","base_rights","last_login_address","last_login_time","acl"]}),
        ),
        Reply::json(
            json!({"directory":"users/u01/","name":"name","type":"string","value":"operator_01"}),
        ),
        Reply::json(json!({"directory":"users/u01/","name":"group","type":"string","value":"g01"})),
        Reply::json(
            json!({"directory":"users/u01/","name":"base_rights","type":"integer","value":"256"}),
        ),
        Reply::json(
            json!({"directory":"users/u01/","name":"last_login_address","type":"string","value":"10.0.0.5"}),
        ),
        Reply::json(
            json!({"directory":"users/u01/","name":"last_login_time","type":"string","value":"1796662254695147"}),
        ),
        Reply::json(
            json!({"directory":"users/u01/","name":"acl","type":"string","value":"/srv1/channels/cam1,3"}),
        ),
        // /events (Read::RecentEvents uses sdk_password)
        Reply::json(json!([
            {"type":"Motion Start","origin":"cam1","timestamp":"1"},
            {"type":"Login Successful, %1 from %2","username":"operator_01","ip_address":"10.0.0.5","timestamp":"1796662254695147"}
        ])),
        // /export_tasks
        Reply::json(json!([{"id":"exp1","filename":"clip.avi","state_desc":"in_progress"}])),
        // collector script scan
        Reply::json(json!({"name":"scripts","type":"ScriptFolder","subdirs":["scAudit"]})),
        Reply::json(
            json!({"directory":"scripts/scAudit/","name":"name","type":"string","value":"MCP Audit Collector"}),
        ),
        Reply::json(
            json!({"directory":"scripts/scAudit/","name":"tags","type":"string","value":"[{\"type\":\"Login Successful\",\"user\":\"operator_01\"}]"}),
        ),
        Reply::json(
            json!({"directory":"scripts/scAudit/","name":"enable","type":"integer","value":"1"}),
        ),
        // script_delete("scAudit")
        Reply::json(json!({"name":"scripts","type":"ScriptFolder","subdirs":["scAudit"]})),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"name":"scripts","type":"ScriptFolder","subdirs":[]})),
    ];

    let fixture = Fixture::new(replies).await;
    let mut rw_cfg = fixture.config.clone();
    rw_cfg.read_only = false;
    rw_cfg.sdk_password = Some("sdk123".into());
    let manager = Fixture::manager_for(&rw_cfg);

    let audit = manager
        .user_audit_report("test", None, 20, true)
        .await
        .unwrap();
    assert_eq!(audit["accounts"][1]["name"], "operator_01");
    assert_eq!(audit["accounts"][1]["last_login_address"], "10.0.0.5");
    assert_eq!(
        audit["accounts"][1]["last_login_server_time"],
        "2026-12-07 16:50:54"
    );
    assert_eq!(
        audit["accounts"][1]["acl_entries"],
        json!([{"path":"/srv1/channels/cam1","mask":3}])
    );
    assert_eq!(audit["buffered_events_total"], 2);
    assert_eq!(audit["auth_and_audit_events"].as_array().unwrap().len(), 1);
    assert_eq!(audit["active_export_tasks"][0]["id"], "exp1");
    assert_eq!(audit["audit_collector"]["script_guid"], "scAudit");
    assert_eq!(
        audit["audit_collector"]["entries"][0]["user"],
        "operator_01"
    );

    let deleted = manager.script_delete("test", "scAudit").await.unwrap();
    assert_eq!(
        deleted,
        json!({"deleted_script_guid":"scAudit","deleted":true})
    );
}

#[tokio::test]
async fn request_cache_handles_ttl_singleflight_fresh_and_screenshot_rules() {
    use serde_json::json;

    let jpeg_with = |tag: u8| Reply {
        status: 200,
        content_type: "image/jpeg",
        body: vec![255, 216, 255, 238, tag, 6, 255, 0, 255, 217],
        additional_headers: String::new(),
    };
    let replies = vec![
        Reply::login("cache-sid"),
        // 1. First channels call (miss -> cached)
        Reply::json(json!({"channels":[{"guid":"cam01","name":"Cam 1"}]})),
        // 2. channels after fresh=true (bypasses TTL)
        Reply::json(json!({"channels":[{"guid":"cam01","name":"Cam 1 Updated"}]})),
        // 3. First script_list (miss -> cached)
        Reply::json(json!({"name":"scripts","type":"ScriptFolder","subdirs":[]})),
        // 4. script_deploy invalidates Scripts -> next script_list hits mock again
        Reply::json(
            json!({"name":"scripts","type":"ScriptFolder","subdirs":["sc1"],"values":["script_new_guid","script_create_now"]}),
        ),
        Reply::json(
            json!({"directory":"scripts/","name":"script_new_guid","type":"string","value":"sc2"}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(
            json!({"name":"scripts","type":"ScriptFolder","subdirs":["sc1","sc2"],"values":[]}),
        ),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"success":"1"})),
        Reply::json(json!({"name":"scripts","type":"ScriptFolder","subdirs":["sc2"]})),
        Reply::json(json!({"name":"sc2","type":"Script","subdirs":[],"values":["name"]})),
        Reply::json(
            json!({"directory":"scripts/sc2/","name":"name","type":"string","value":"Test"}),
        ),
        // 5. Health sequential calls -> TTL=0 (both hit server)
        Reply::json(json!({"disks":1,"channels_total":1,"channels_online":1})),
        Reply::json(json!({"disks":1,"channels_total":1,"channels_online":1})),
        // 6. Archived screenshot (non-zero ts -> cached, 1 HTTP hit for 2 calls)
        jpeg_with(0x01),
        // 7. Live screenshot (ts=None -> never cached across sequential calls -> 2 HTTP hits)
        jpeg_with(0x02),
        jpeg_with(0x03),
    ];

    let fixture = Fixture::new(replies).await;
    let mut cfg = fixture.config.clone();
    cfg.read_only = false;
    cfg.sdk_password = Some("sdk".into());
    let manager = Fixture::manager_for(&cfg);

    let ch1 = manager.channels("test").await.unwrap();
    let ch2 = manager.channels("test").await.unwrap();
    assert_eq!(ch1, ch2);
    assert_eq!(ch2[0]["name"], "Cam 1");

    // fresh=true bypasses TTL cache and updates stored value
    let ch_fresh = manager.channels_with_fresh("test", true).await.unwrap();
    assert_eq!(ch_fresh[0]["name"], "Cam 1 Updated");
    assert_eq!(
        manager.channels("test").await.unwrap()[0]["name"],
        "Cam 1 Updated"
    );

    // Script list cache hit, then invalidated on script_deploy
    let sl1 = manager.script_list("test", None).await.unwrap();
    let sl2 = manager.script_list("test", None).await.unwrap();
    assert_eq!(sl1, sl2);
    assert_eq!(sl1["items"].as_array().unwrap().len(), 0);

    manager
        .script_deploy(
            "test",
            DeployScriptParams {
                script_guid: None,
                name: Some("Test".into()),
                script: Some("alert(1)".into()),
                language: None,
                parameters: None,
                enable: None,
            },
        )
        .await
        .unwrap();
    let sl_after = manager.script_list("test", None).await.unwrap();
    assert_eq!(sl_after["items"].as_array().unwrap().len(), 1);
    assert_eq!(sl_after["items"][0]["name"], "Test");

    // Health has TTL=0: two sequential calls both hit TRASSIR
    assert_eq!(manager.health("test").await.unwrap()["disks"], 1);
    assert_eq!(manager.health("test").await.unwrap()["disks"], 1);

    // Archived screenshot caches by timestamp
    let arch1 = manager
        .screenshot("test", "cam01", Some("1700000000"))
        .await
        .unwrap();
    let arch2 = manager
        .screenshot("test", "cam01", Some("1700000000"))
        .await
        .unwrap();
    assert_eq!(arch1, arch2);

    // Live screenshot (None) never caches across sequential calls
    let live1 = manager.screenshot("test", "cam01", None).await.unwrap();
    let live2 = manager.screenshot("test", "cam01", None).await.unwrap();
    assert_ne!(live1, live2);

    let stats = manager.cache_stats().await;
    assert!(stats.hits >= 3, "expected >=3 cache hits, got {:?}", stats);
}
