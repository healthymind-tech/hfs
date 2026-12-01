// Shared bulk-submit regressions for write-path validation of imports, run
// against every backend's own bulk-write implementation. The including module
// aliases the library as `persistence`.
//
// The stream driver hands every parsed batch to the options' validator before
// the engine writes it. An entry the validator refuses (`rejection` set) is
// not stored: the engine records a `validation-error` receipt carrying the
// validator's OperationOutcome in the batch's own transaction and charges it
// to the manifest's counters, and the rest of the file is still written. What
// the validator changed in an accepted resource (the REST write path cleans
// bodies) is what gets stored.
use async_trait::async_trait;
use persistence::core::bulk_submit::{
    BulkEntryOutcome, BulkProcessingOptions, BulkSubmitProvider, IngestValidator, NdjsonEntry,
    StreamingBulkSubmitProvider, SubmissionId,
};
use persistence::tenant::TenantContext;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Refuses every resource carrying `"invalid": true` and removes a `scrub`
/// member from the rest, the way the REST path cleans what it accepts.
#[derive(Default)]
struct FakeValidator {
    batches: AtomicUsize,
}

#[async_trait]
impl IngestValidator for FakeValidator {
    async fn validate_batch(&self, _tenant: &TenantContext, entries: &mut [NdjsonEntry]) {
        self.batches.fetch_add(1, Ordering::Relaxed);
        for entry in entries {
            if entry.resource.get("invalid") == Some(&Value::Bool(true)) {
                entry.rejection = Some(json!({
                    "resourceType": "OperationOutcome",
                    "issue": [{
                        "severity": "error",
                        "code": "structure",
                        "diagnostics": format!("line {} is invalid", entry.line_number),
                        "expression": ["Patient.invalid"]
                    }]
                }));
            } else if let Some(object) = entry.resource.as_object_mut() {
                object.remove("scrub");
            }
        }
    }
}

fn patient(id: &str, invalid: bool) -> String {
    let mut resource = json!({"resourceType": "Patient", "id": id, "scrub": "x", "gender": "male"});
    if invalid {
        resource["invalid"] = json!(true);
    }
    resource.to_string()
}

/// Seven lines in batches of two: lines 3 and 4 make a batch that is refused
/// whole, line 6 is refused next to a valid line 5, and line 7 is a trailing
/// partial batch.
pub async fn import_rejects_invalid_resources_per_entry<B>(backend: &B, tenant: &TenantContext)
where
    B: BulkSubmitProvider + StreamingBulkSubmitProvider,
{
    let submission = SubmissionId::generate("validation-provider");
    backend
        .create_submission(tenant, &submission, None)
        .await
        .unwrap();
    let manifest = backend
        .add_manifest(
            tenant,
            &submission,
            Some("https://provider.example/manifest.json"),
            None,
        )
        .await
        .unwrap()
        .manifest_id;
    let lines = [
        patient("val-ok-1", false),
        patient("val-ok-2", false),
        patient("val-bad-3", true),
        patient("val-bad-4", true),
        patient("val-ok-5", false),
        patient("val-bad-6", true),
        patient("val-ok-7", false),
    ];
    let ndjson = lines.join("\n") + "\n";
    let validator = Arc::new(FakeValidator::default());
    let options = BulkProcessingOptions::new()
        .with_batch_size(2)
        .with_file_url("https://provider.example/patients.ndjson")
        .with_validator(validator.clone());
    let result = backend
        .process_ndjson_stream(
            tenant,
            &submission,
            &manifest,
            "Patient",
            Box::new(tokio::io::BufReader::new(std::io::Cursor::new(
                ndjson.into_bytes(),
            ))),
            &options,
        )
        .await
        .unwrap();

    assert_eq!(validator.batches.load(Ordering::Relaxed), 4);
    assert!(!result.aborted, "{result:?}");
    assert_eq!(result.lines_processed, 7);
    assert_eq!(result.counts.success, 4, "{result:?}");
    assert_eq!(result.counts.validation_error, 3, "{result:?}");
    assert_eq!(result.unbatched_errors, 0, "persisted per entry, not summarised");

    for id in ["val-ok-1", "val-ok-2", "val-ok-5", "val-ok-7"] {
        let stored = backend
            .read(tenant, "Patient", id)
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("Patient/{id} is stored"));
        assert!(
            stored.content().get("scrub").is_none(),
            "the validator's cleanup is what is written: {}",
            stored.content()
        );
    }
    for id in ["val-bad-3", "val-bad-4", "val-bad-6"] {
        assert!(
            backend.read(tenant, "Patient", id).await.unwrap().is_none(),
            "Patient/{id} was refused and must not be stored"
        );
    }

    let counts = backend
        .get_entry_counts(tenant, &submission, &manifest)
        .await
        .unwrap();
    assert_eq!(counts.total, 7, "{counts:?}");
    assert_eq!(counts.success, 4, "{counts:?}");
    assert_eq!(counts.validation_error, 3, "{counts:?}");

    let stored_manifest = backend
        .get_manifest(tenant, &submission, &manifest)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored_manifest.total_entries, 7);
    assert_eq!(stored_manifest.processed_entries, 4);
    assert_eq!(stored_manifest.failed_entries, 3);

    let page = backend
        .get_entry_results_page(
            tenant,
            &submission,
            &manifest,
            Some(BulkEntryOutcome::ValidationError),
            100,
            None,
        )
        .await
        .unwrap();
    let mut lines: Vec<u64> = page
        .entries
        .iter()
        .map(|paged| paged.result.line_number)
        .collect();
    lines.sort_unstable();
    assert_eq!(lines, vec![3, 4, 6]);
    for paged in &page.entries {
        let outcome = paged
            .result
            .operation_outcome
            .as_ref()
            .expect("the receipt carries the validator's outcome");
        assert_eq!(
            outcome["issue"][0]["diagnostics"],
            format!("line {} is invalid", paged.result.line_number)
        );
        assert_eq!(outcome["issue"][0]["expression"][0], "Patient.invalid");
    }
}
