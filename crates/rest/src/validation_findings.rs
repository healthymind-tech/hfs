//! Durable record of write-path validation findings (`HFS_VALIDATION_LOG_FILE`).
//!
//! The `WARN` lines of [`crate::validation_log`] live in the container's
//! stdout, which a redeploy throws away, and they are rate-limited. With
//! `HFS_VALIDATION_LOG_FILE` set, every finding is also appended to that
//! file as one JSON object per line (NDJSON), so weeks of findings survive
//! container recreation when the file sits on a persistent volume.
//!
//! What a line holds: `ts`, `tenant`, `endpoint`, `interaction`,
//! `resource_type`, `resource_id`, `outcome` (`accepted`: `log` mode or the
//! warnings of an `enforce` write that passed; `rejected`: an `enforce`
//! write refused with `422`), `severity`, `kind`, `constraint`, `path`,
//! `message`, `profiles` (the resource's `meta.profile` and the endpoint's
//! required profiles), `rule_source` and `request_id`. Never the resource
//! content: the id is the only value taken from the body besides its
//! declared profiles. The `message` is the validator's text, the same as in
//! the `WARN` line.
//!
//! The request never waits for the disk: findings go through a bounded
//! queue to one writer thread. When the queue is full the finding is
//! dropped and counted (`hfs_validation_findings_dropped_total`). The file
//! rotates by size: `name.ndjson` → `name.1.ndjson` → … → `name.{N-1}.ndjson`,
//! the oldest deleted.
//!
//! | Variable | Default | Meaning |
//! |---|---|---|
//! | `HFS_VALIDATION_LOG_FILE` | unset (off) | Path of the NDJSON file |
//! | `HFS_VALIDATION_LOG_FILE_MAX_MB` | 50 | Size at which the file rotates |
//! | `HFS_VALIDATION_LOG_FILE_MAX_FILES` | 10 | Files kept, the current one included |
//! | `HFS_VALIDATION_LOG_FILE_QUEUE` | 10000 | Findings queued for the writer before new ones are dropped |

use helios_fhir_validator::{Severity, ValidationError};
use helios_observability::validation_metrics;
use serde::Serialize;
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, OnceLock};
use tracing::{info, warn};

tokio::task_local! {
    static INTERACTION: &'static str;
}

/// Runs `fut` with `interaction` (`create`, `update`, `patch`,
/// `transaction-entry`, …) as the interaction its findings are recorded
/// under.
pub async fn with_interaction<F: std::future::Future>(
    interaction: &'static str,
    fut: F,
) -> F::Output {
    INTERACTION.scope(interaction, fut).await
}

fn current_interaction() -> &'static str {
    INTERACTION.try_with(|i| *i).unwrap_or("write")
}

/// Settings of the findings file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingsFileConfig {
    /// The current file.
    pub path: PathBuf,
    /// Size in bytes at which the file rotates.
    pub max_bytes: u64,
    /// Files kept, the current one included (at least 1).
    pub max_files: usize,
    /// Findings queued for the writer.
    pub queue: usize,
}

impl FindingsFileConfig {
    /// `HFS_VALIDATION_LOG_FILE*`; `None` when the file is not configured.
    pub fn from_env() -> Option<Self> {
        fn var<T: std::str::FromStr>(name: &str) -> Option<T> {
            std::env::var(name).ok()?.trim().parse().ok()
        }
        let path = std::env::var("HFS_VALIDATION_LOG_FILE").ok()?;
        let path = path.trim();
        if path.is_empty() {
            return None;
        }
        Some(Self {
            path: PathBuf::from(path),
            max_bytes: var::<u64>("HFS_VALIDATION_LOG_FILE_MAX_MB")
                .unwrap_or(50)
                .max(1)
                .saturating_mul(1024 * 1024),
            max_files: var::<usize>("HFS_VALIDATION_LOG_FILE_MAX_FILES")
                .unwrap_or(10)
                .max(1),
            queue: var::<usize>("HFS_VALIDATION_LOG_FILE_QUEUE")
                .unwrap_or(10_000)
                .max(1),
        })
    }
}

/// One finding as collected on the write path, before the request context
/// is added.
#[derive(Debug, Clone)]
pub(crate) struct PendingFinding {
    accepted: bool,
    tenant: String,
    resource_type: String,
    resource_id: Option<String>,
    profiles: Arc<[String]>,
    severity: &'static str,
    kind: String,
    constraint: Option<String>,
    path: String,
    message: String,
    rule_source: Option<String>,
}

impl PendingFinding {
    /// The non-information issues of one resource. `accepted` is false for
    /// the issues of a write `enforce` refused.
    pub(crate) fn collect(
        out: &mut Vec<PendingFinding>,
        accepted: bool,
        tenant: &str,
        resource_type: &str,
        resource: &Value,
        required_profiles: &[String],
        issues: &[ValidationError],
    ) {
        let mut wanted = issues
            .iter()
            .filter(|i| i.severity != Severity::Information)
            .peekable();
        if wanted.peek().is_none() {
            return;
        }
        let resource_id = resource
            .get("id")
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut profiles: Vec<String> = resource
            .pointer("/meta/profile")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        for required in required_profiles {
            if !profiles.contains(required) {
                profiles.push(required.clone());
            }
        }
        let profiles: Arc<[String]> = profiles.into();
        for issue in wanted {
            out.push(PendingFinding {
                accepted,
                tenant: tenant.to_string(),
                resource_type: resource_type.to_string(),
                resource_id: resource_id.clone(),
                profiles: Arc::clone(&profiles),
                severity: severity_label(issue.severity),
                kind: format!("{:?}", issue.kind),
                constraint: issue
                    .extra
                    .get("constraint")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                path: issue.path.clone(),
                message: issue.hl7_message.as_ref().unwrap_or(&issue.message).clone(),
                rule_source: issue.source.clone(),
            });
        }
    }
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Error => "error",
        Severity::Warning => "warning",
        _ => "information",
    }
}

/// One line of the file.
#[derive(Debug, Serialize)]
struct FindingLine<'a> {
    ts: String,
    tenant: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<&'a str>,
    interaction: &'a str,
    resource_type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    resource_id: Option<&'a str>,
    outcome: &'static str,
    severity: &'static str,
    kind: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    constraint: Option<&'a str>,
    path: &'a str,
    message: &'a str,
    profiles: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    rule_source: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<&'a str>,
}

/// Handle on the writer of the findings file. Cloning shares the writer.
#[derive(Debug, Clone)]
pub struct FindingsSink {
    tx: SyncSender<String>,
}

impl FindingsSink {
    /// Starts the writer thread for `config`. The file is opened (and its
    /// directory created) on the writer thread; a failure there is logged
    /// and every finding is then counted as a write error.
    pub fn start(config: FindingsFileConfig) -> std::io::Result<Self> {
        let (tx, rx) = std::sync::mpsc::sync_channel(config.queue);
        std::thread::Builder::new()
            .name("hfs-validation-findings".to_string())
            .spawn(move || writer_loop(config, rx))?;
        Ok(Self { tx })
    }

    /// A sink whose queue nobody drains: a writer that cannot keep up.
    #[cfg(test)]
    fn stalled(queue: usize) -> (Self, Receiver<String>) {
        let (tx, rx) = std::sync::mpsc::sync_channel(queue);
        (Self { tx }, rx)
    }

    /// The sink of `HFS_VALIDATION_LOG_FILE`, started on first use; `None`
    /// when the variable is unset.
    pub fn global() -> Option<Self> {
        static GLOBAL: OnceLock<Option<FindingsSink>> = OnceLock::new();
        GLOBAL
            .get_or_init(|| {
                let config = FindingsFileConfig::from_env()?;
                match Self::start(config.clone()) {
                    Ok(sink) => {
                        info!(
                            path = %config.path.display(),
                            max_bytes = config.max_bytes,
                            max_files = config.max_files,
                            queue = config.queue,
                            "validation findings file enabled (HFS_VALIDATION_LOG_FILE)"
                        );
                        Some(sink)
                    }
                    Err(e) => {
                        warn!(error = %e, "cannot start the validation findings writer; HFS_VALIDATION_LOG_FILE ignored");
                        None
                    }
                }
            })
            .clone()
    }

    /// Queue the findings of one request, with the request's context taken
    /// from the current task. Never blocks; returns how many were dropped.
    pub(crate) fn submit(&self, findings: Vec<PendingFinding>) -> usize {
        if findings.is_empty() {
            return 0;
        }
        let interaction = current_interaction();
        let endpoint = crate::endpoint::with_current(|r| r.endpoint.name().to_string())
            .or_else(helios_audit::context::endpoint);
        let request_id = helios_audit::context::request_id();
        self.submit_with(
            findings,
            interaction,
            endpoint.as_deref(),
            request_id.as_deref(),
        )
    }

    fn submit_with(
        &self,
        findings: Vec<PendingFinding>,
        interaction: &str,
        endpoint: Option<&str>,
        request_id: Option<&str>,
    ) -> usize {
        let ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
        let mut dropped = 0usize;
        for f in &findings {
            let outcome = if f.accepted { "accepted" } else { "rejected" };
            validation_metrics::record_finding(f.severity, outcome);
            let line = FindingLine {
                ts: ts.clone(),
                tenant: &f.tenant,
                endpoint,
                interaction,
                resource_type: &f.resource_type,
                resource_id: f.resource_id.as_deref(),
                outcome,
                severity: f.severity,
                kind: &f.kind,
                constraint: f.constraint.as_deref(),
                path: &f.path,
                message: &f.message,
                profiles: &f.profiles,
                rule_source: f.rule_source.as_deref(),
                request_id,
            };
            let Ok(mut text) = serde_json::to_string(&line) else {
                continue;
            };
            text.push('\n');
            match self.tx.try_send(text) {
                Ok(()) => {}
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => dropped += 1,
            }
        }
        if dropped > 0 {
            validation_metrics::record_findings_dropped(dropped as u64);
        }
        dropped
    }
}

/// `name.ndjson` → `name.{n}.ndjson` (`name.{n}` without an extension).
fn rotated_path(path: &Path, n: usize) -> PathBuf {
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = match path.extension() {
        Some(ext) => format!("{stem}.{n}.{}", ext.to_string_lossy()),
        None => format!("{stem}.{n}"),
    };
    path.with_file_name(name)
}

struct Writer {
    config: FindingsFileConfig,
    out: Option<BufWriter<File>>,
    size: u64,
    open_failed_logged: bool,
}

impl Writer {
    fn open(&mut self) {
        if self.out.is_some() {
            return;
        }
        if let Some(dir) = self.config.path.parent()
            && !dir.as_os_str().is_empty()
        {
            let _ = std::fs::create_dir_all(dir);
        }
        match OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.config.path)
        {
            Ok(file) => {
                self.size = file.metadata().map(|m| m.len()).unwrap_or(0);
                self.out = Some(BufWriter::with_capacity(64 * 1024, file));
                self.open_failed_logged = false;
            }
            Err(e) => {
                if !self.open_failed_logged {
                    warn!(path = %self.config.path.display(), error = %e,
                        "cannot open the validation findings file (HFS_VALIDATION_LOG_FILE)");
                    self.open_failed_logged = true;
                }
            }
        }
    }

    fn rotate(&mut self) {
        if let Some(mut out) = self.out.take() {
            let _ = out.flush();
        }
        let keep = self.config.max_files;
        if keep <= 1 {
            let _ = std::fs::remove_file(&self.config.path);
        } else {
            let _ = std::fs::remove_file(rotated_path(&self.config.path, keep - 1));
            for n in (1..keep - 1).rev() {
                let _ = std::fs::rename(
                    rotated_path(&self.config.path, n),
                    rotated_path(&self.config.path, n + 1),
                );
            }
            let _ = std::fs::rename(&self.config.path, rotated_path(&self.config.path, 1));
        }
        self.size = 0;
        self.open();
    }

    fn write(&mut self, line: &str) {
        self.open();
        let len = line.len() as u64;
        if self.size > 0 && self.size + len > self.config.max_bytes {
            self.rotate();
        }
        let Some(out) = self.out.as_mut() else {
            validation_metrics::record_findings_write_errors(1);
            return;
        };
        match out.write_all(line.as_bytes()) {
            Ok(()) => {
                self.size += len;
                validation_metrics::record_findings_written(1);
            }
            Err(e) => {
                warn!(error = %e, "writing the validation findings file failed");
                validation_metrics::record_findings_write_errors(1);
                // Reopen on the next line.
                self.out = None;
            }
        }
    }

    fn flush(&mut self) {
        if let Some(out) = self.out.as_mut()
            && out.flush().is_err()
        {
            self.out = None;
        }
    }
}

fn writer_loop(config: FindingsFileConfig, rx: Receiver<String>) {
    let mut writer = Writer {
        config,
        out: None,
        size: 0,
        open_failed_logged: false,
    };
    writer.open();
    // Block for the first line, write whatever else is queued, then flush.
    while let Ok(line) = rx.recv() {
        writer.write(&line);
        while let Ok(line) = rx.try_recv() {
            writer.write(&line);
        }
        writer.flush();
    }
    writer.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use helios_fhir_validator::ErrorKind;
    use serde_json::json;
    use std::time::{Duration, Instant};

    fn issue(path: &str, message: &str, severity: Severity) -> ValidationError {
        ValidationError::new(
            ErrorKind::TerminologyBinding,
            path.to_string(),
            message.to_string(),
        )
        .with_severity(severity)
    }

    fn config(dir: &Path, max_bytes: u64, max_files: usize, queue: usize) -> FindingsFileConfig {
        FindingsFileConfig {
            path: dir.join("validation-findings.ndjson"),
            max_bytes,
            max_files,
            queue,
        }
    }

    fn wait_for(mut done: impl FnMut() -> bool) {
        let until = Instant::now() + Duration::from_secs(10);
        while Instant::now() < until {
            if done() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for the findings writer");
    }

    fn lines_of(path: &Path) -> Vec<Value> {
        std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).expect("each line is one JSON object"))
            .collect()
    }

    fn findings(n: usize, accepted: bool) -> Vec<PendingFinding> {
        let resource = json!({
            "resourceType": "Patient",
            "id": "p-1",
            "meta": {"profile": ["http://example.org/StructureDefinition/tw-patient"]},
            "name": [{"family": "Secret-Name"}],
            "birthDate": "1970-01-01"
        });
        let issues: Vec<ValidationError> = (0..n)
            .map(|i| {
                issue(
                    &format!("Patient.identifier.{i}.system"),
                    "unknown system",
                    if i % 2 == 0 {
                        Severity::Warning
                    } else {
                        Severity::Error
                    },
                )
            })
            .chain([issue("Patient", "fyi", Severity::Information)])
            .collect();
        let mut out = Vec::new();
        PendingFinding::collect(
            &mut out,
            accepted,
            "tenant-a",
            "Patient",
            &resource,
            &["http://example.org/StructureDefinition/required".to_string()],
            &issues,
        );
        out
    }

    #[test]
    fn findings_land_in_the_file_as_ndjson_without_resource_content() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path(), 1024 * 1024, 3, 100);
        let path = cfg.path.clone();
        let sink = FindingsSink::start(cfg).unwrap();
        let dropped = sink.submit_with(findings(2, true), "create", Some("twcore"), Some("req-42"));
        assert_eq!(dropped, 0);
        sink.submit_with(findings(1, false), "transaction-entry", None, None);
        wait_for(|| lines_of(&path).len() == 3);

        let lines = lines_of(&path);
        let first = &lines[0];
        assert_eq!(first["tenant"], "tenant-a");
        assert_eq!(first["endpoint"], "twcore");
        assert_eq!(first["interaction"], "create");
        assert_eq!(first["resource_type"], "Patient");
        assert_eq!(first["resource_id"], "p-1");
        assert_eq!(first["outcome"], "accepted");
        assert_eq!(first["severity"], "warning");
        assert_eq!(first["kind"], "TerminologyBinding");
        assert_eq!(first["path"], "Patient.identifier.0.system");
        assert_eq!(first["message"], "unknown system");
        assert_eq!(first["request_id"], "req-42");
        assert_eq!(
            first["profiles"],
            json!([
                "http://example.org/StructureDefinition/tw-patient",
                "http://example.org/StructureDefinition/required"
            ])
        );
        assert!(
            chrono::DateTime::parse_from_rfc3339(first["ts"].as_str().unwrap()).is_ok(),
            "ts is RFC 3339"
        );
        assert_eq!(lines[1]["severity"], "error");
        assert_eq!(lines[2]["outcome"], "rejected");
        assert_eq!(lines[2]["interaction"], "transaction-entry");
        assert!(lines[2].get("endpoint").is_none());
        assert!(lines[2].get("request_id").is_none());
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("Secret-Name") && !text.contains("1970-01-01"));
        assert!(!text.contains("fyi"), "information issues are not recorded");
    }

    #[test]
    fn the_file_rotates_by_size_and_keeps_max_files() {
        let dir = tempfile::tempdir().unwrap();
        // One finding line is a few hundred bytes: a 1 KiB file holds a few.
        let mut cfg = config(dir.path(), 1, 3, 10_000);
        cfg.max_bytes = 1024;
        let path = cfg.path.clone();
        let sink = FindingsSink::start(cfg).unwrap();
        for _ in 0..40 {
            assert_eq!(sink.submit_with(findings(1, true), "update", None, None), 0);
        }
        let r1 = rotated_path(&path, 1);
        let r2 = rotated_path(&path, 2);
        assert_eq!(r1.file_name().unwrap(), "validation-findings.1.ndjson");
        wait_for(|| {
            let total: usize = [&path, &r1, &r2].iter().map(|p| lines_of(p).len()).sum();
            r2.exists() && total > 0 && !lines_of(&path).is_empty()
        });
        // Let the writer drain.
        std::thread::sleep(Duration::from_millis(200));
        assert!(!rotated_path(&path, 3).exists(), "only 3 files are kept");
        for p in [&path, &r1, &r2] {
            let len = std::fs::metadata(p).unwrap().len();
            assert!(len <= 1024, "{} is {len} bytes", p.display());
            for line in lines_of(p) {
                assert_eq!(line["interaction"], "update");
            }
        }
    }

    #[test]
    fn a_full_queue_drops_and_counts_instead_of_blocking() {
        let recorder = helios_observability::metrics::builder("test").build_recorder();
        let handle = recorder.handle();
        // A writer that takes nothing: the 2-slot queue fills, the rest of
        // the burst is dropped, and the burst returns promptly.
        let (sink, rx) = FindingsSink::stalled(2);
        let started = Instant::now();
        let dropped = metrics::with_local_recorder(&recorder, || {
            sink.submit_with(findings(500, true), "create", None, None)
        });
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "submit did not block"
        );
        assert_eq!(dropped, 498);
        assert_eq!(rx.try_iter().count(), 2, "the queued findings are kept");
        let text = handle.render();
        let value = |name: &str, label: &str| {
            text.lines()
                .find(|l| !l.starts_with('#') && l.starts_with(name) && l.contains(label))
                .and_then(|l| l.rsplit_once(' '))
                .map(|(_, v)| v.to_string())
        };
        assert_eq!(
            value(validation_metrics::FINDINGS_DROPPED, "").as_deref(),
            Some(dropped.to_string().as_str()),
            "{text}"
        );
        assert_eq!(
            value(validation_metrics::FINDINGS, "severity=\"warning\"").as_deref(),
            Some("250"),
            "{text}"
        );
    }

    #[test]
    fn a_missing_variable_leaves_the_file_off() {
        // The test process does not set HFS_VALIDATION_LOG_FILE.
        if std::env::var_os("HFS_VALIDATION_LOG_FILE").is_none() {
            assert!(FindingsFileConfig::from_env().is_none());
            assert!(FindingsSink::global().is_none());
        }
    }
}
