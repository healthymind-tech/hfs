//! PostgreSQL TLS against a server whose certificate a private CA signed
//! (#2746, HealthyMind port). The deployment shape a hospital uses: its own
//! CA, `sslmode=verify-full` with `sslrootcert` naming that CA.
//!
//! Fixtures (`tests/fixtures/pg_tls/hm-*`): `hm-ca.pem` is a throw-away test
//! CA; `hm-server.pem` / `hm-server.key` is a server certificate it signed
//! for `DNS:localhost` only, so the same server is reached under a name the
//! certificate carries (`localhost`) and one it does not (`127.0.0.1`).
//!
//! What is checked, from the server's own `pg_stat_ssl` where it matters:
//! - `disable` connects in cleartext (today's docker-network deployments);
//! - `prefer` (the default) and `require` encrypt;
//! - `verify-ca` with the CA accepts either name;
//! - `verify-full` with the CA accepts `localhost` and refuses `127.0.0.1`;
//! - `verify-full` against a CA that did not sign the certificate refuses.

use std::path::PathBuf;

use helios_persistence::backends::postgres::{
    PostgresBackend, PostgresConfig, PostgresSslMode, PostgresTlsSettings,
};
use testcontainers::CopyTargetOptions;
use testcontainers::ImageExt;
use testcontainers::runners::AsyncRunner;
use testcontainers_modules::postgres::Postgres;
use tokio::sync::OnceCell;

struct CaPg {
    port: u16,
    _container: testcontainers::ContainerAsync<Postgres>,
}

static CA_PG: OnceCell<CaPg> = OnceCell::const_new();

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/pg_tls")
        .join(name)
}

async fn ca_pg() -> &'static CaPg {
    CA_PG
        .get_or_init(|| async {
            let run_id = std::env::var("GITHUB_RUN_ID").unwrap_or_default();
            // The key must belong to the server's user with mode 0600, which a
            // copy into the container cannot set: the image's entrypoint runs
            // a non-`postgres` command as root, so copy and chown there and
            // then hand over to the entrypoint as usual.
            let start = "cp /certs/server.pem /tmp/server.pem && \
                 cp /certs/server.key /tmp/server.key && \
                 chown postgres:postgres /tmp/server.pem /tmp/server.key && \
                 chmod 600 /tmp/server.key && \
                 exec docker-entrypoint.sh postgres -c ssl=on \
                 -c ssl_cert_file=/tmp/server.pem -c ssl_key_file=/tmp/server.key";
            let container = super::container_cleanup::with_cleanup_label(
                Postgres::default()
                    .with_tag("16")
                    .with_label("github.run_id", &run_id)
                    .with_copy_to(
                        CopyTargetOptions::new("/certs/server.pem").with_mode(0o644),
                        std::fs::read(fixture("hm-server.pem")).unwrap(),
                    )
                    .with_copy_to(
                        CopyTargetOptions::new("/certs/server.key").with_mode(0o644),
                        std::fs::read(fixture("hm-server.key")).unwrap(),
                    )
                    .with_cmd(["sh", "-c", start]),
            )
            .start()
            .await
            .expect("Failed to start PostgreSQL container with a CA-signed certificate");
            let port = container
                .get_host_port_ipv4(5432)
                .await
                .expect("Failed to get host port");
            CaPg {
                port,
                _container: container,
            }
        })
        .await
}

fn settings(mode: PostgresSslMode, root: Option<&str>) -> PostgresTlsSettings {
    PostgresTlsSettings {
        mode,
        root_cert: root.map(|name| fixture(name).display().to_string()),
        ..Default::default()
    }
}

fn config(host: &str, port: u16, settings: &PostgresTlsSettings) -> PostgresConfig {
    PostgresConfig {
        host: host.to_string(),
        port,
        dbname: "postgres".to_string(),
        user: "postgres".to_string(),
        password: Some("postgres".to_string()),
        max_connections: 2,
        ssl_mode: settings.mode,
        ssl_root_cert: settings.root_cert.clone(),
        ..Default::default()
    }
}

/// Whether a session opened with `settings` (through the same connector the
/// pools use) is encrypted, as the server reports it.
async fn encrypted(host: &str, port: u16, settings: &PostgresTlsSettings) -> Result<bool, String> {
    let pg_config = config(host, port, settings).session_config("hfs-tls-test");
    let (client, connection) = pg_config
        .connect(settings.connector()?)
        .await
        .map_err(|e| format!("{e:?}"))?;
    tokio::spawn(connection);
    let row = client
        .query_one(
            "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
            &[],
        )
        .await
        .map_err(|e| e.to_string())?;
    Ok(row.get(0))
}

#[tokio::test]
async fn postgres_integration_ca_disable_prefer_and_require_behave_as_libpq() {
    let pg = ca_pg().await;
    for (mode, expect_tls) in [
        (PostgresSslMode::Disable, false),
        (PostgresSslMode::Prefer, true),
        (PostgresSslMode::Require, true),
    ] {
        let s = settings(mode, None);
        assert_eq!(
            encrypted("127.0.0.1", pg.port, &s).await.unwrap(),
            expect_tls,
            "sslmode={}",
            mode.as_str()
        );
        PostgresBackend::new(config("127.0.0.1", pg.port, &s))
            .await
            .unwrap_or_else(|e| panic!("sslmode={}: {e}", mode.as_str()));
    }
}

#[tokio::test]
async fn postgres_integration_ca_verify_full_checks_the_host_name() {
    let pg = ca_pg().await;
    let full = settings(PostgresSslMode::VerifyFull, Some("hm-ca.pem"));
    // The name the certificate carries.
    assert!(encrypted("localhost", pg.port, &full).await.unwrap());
    PostgresBackend::new(config("localhost", pg.port, &full))
        .await
        .expect("verify-full accepts the CA-signed certificate under its own name");

    // The same server under a name the certificate does not carry.
    let err = encrypted("127.0.0.1", pg.port, &full).await.unwrap_err();
    assert!(
        err.contains("NotValidForName") || err.contains("not valid for name"),
        "{err}"
    );
    let Err(err) = PostgresBackend::new(config("127.0.0.1", pg.port, &full)).await else {
        panic!("verify-full accepted a certificate for another host name");
    };
    assert!(
        err.to_string().contains("connection failed to postgres"),
        "{err}"
    );

    // verify-ca checks the chain only: either name is accepted.
    let ca = settings(PostgresSslMode::VerifyCa, Some("hm-ca.pem"));
    assert!(encrypted("127.0.0.1", pg.port, &ca).await.unwrap());
    assert!(encrypted("localhost", pg.port, &ca).await.unwrap());
}

#[tokio::test]
async fn postgres_integration_ca_verify_full_refuses_another_ca() {
    let pg = ca_pg().await;
    let wrong = settings(PostgresSslMode::VerifyFull, Some("other-ca.pem"));
    let err = encrypted("localhost", pg.port, &wrong).await.unwrap_err();
    assert!(err.contains("UnknownIssuer"), "{err}");
}

#[tokio::test]
async fn postgres_integration_ca_connection_url_carries_the_tls_parameters() {
    let pg = ca_pg().await;
    let root = fixture("hm-ca.pem").display().to_string();
    let url = format!(
        "postgres://postgres:postgres@localhost:{}/postgres?sslmode=verify-full&sslrootcert={root}",
        pg.port
    );
    let cfg = PostgresBackend::config_from_named_connection_string(&url, "HFS_DATABASE_URL")
        .expect("the URL parses");
    assert_eq!(cfg.ssl_mode, PostgresSslMode::VerifyFull);
    PostgresBackend::new(cfg)
        .await
        .expect("the pool connects with the URL's TLS parameters");

    // A dedicated session (HTS migrate, embedded schema check) from the same URL.
    let (client, connection) =
        helios_persistence::backends::postgres::tls::connect_url(&url, "HFS_DATABASE_URL")
            .await
            .expect("connect_url honours sslmode/sslrootcert");
    tokio::spawn(connection);
    let ssl: bool = client
        .query_one(
            "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(ssl);

    let wrong_host = url.replace("@localhost:", "@127.0.0.1:");
    assert!(
        helios_persistence::backends::postgres::tls::connect_url(&wrong_host, "HFS_DATABASE_URL")
            .await
            .is_err(),
        "verify-full refuses a host name the certificate does not carry"
    );
}
