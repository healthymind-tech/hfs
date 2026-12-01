//! Downloads of a scan's failing resources: CSV (one row per kept issue,
//! for spreadsheets) and NDJSON (one [`FailingResource`] per line).

use crate::model::FailingResource;

/// The CSV header.
pub const CSV_HEADER: &str =
    "resourceType,id,versionId,errorCount,warningCount,severity,code,path,message";

/// CSV of `rows`: one line per kept issue, header first, CRLF line ends
/// (RFC 4180). Cells a spreadsheet would read as a formula are prefixed
/// with `'`.
pub fn csv(rows: &[FailingResource]) -> String {
    let mut out = String::with_capacity(64 + rows.len() * 160);
    out.push_str(CSV_HEADER);
    out.push_str("\r\n");
    for f in rows {
        let lead = [
            cell(&f.resource_type),
            cell(&f.resource_id),
            cell(f.version_id.as_deref().unwrap_or("")),
            f.error_count.to_string(),
            f.warning_count.to_string(),
        ]
        .join(",");
        if f.issues.is_empty() {
            out.push_str(&lead);
            out.push_str(",,,,\r\n");
        }
        for i in &f.issues {
            out.push_str(&lead);
            for c in [&i.severity, &i.code, &i.path, &i.message] {
                out.push(',');
                out.push_str(&cell(c));
            }
            out.push_str("\r\n");
        }
    }
    out
}

fn cell(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// NDJSON of `rows`.
pub fn ndjson(rows: &[FailingResource]) -> String {
    let mut out = String::new();
    for f in rows {
        if let Ok(line) = serde_json::to_string(f) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ScanIssue;

    #[test]
    fn csv_quotes_and_neutralises_formulas() {
        let f = FailingResource::from_issues(
            "Patient",
            "p1",
            Some("3".into()),
            &[
                ScanIssue::new("error", "structure", "Patient.a", "bad, \"very\""),
                ScanIssue::new("warning", "invalid", "Patient.b", "=cmd()"),
            ],
            5,
        );
        let s = csv(&[f]);
        let lines: Vec<&str> = s.split("\r\n").collect();
        assert_eq!(lines[0], CSV_HEADER);
        assert_eq!(
            lines[1],
            "Patient,p1,3,1,1,error,structure,Patient.a,\"bad, \"\"very\"\"\""
        );
        assert_eq!(
            lines[2],
            "Patient,p1,3,1,1,warning,invalid,Patient.b,'=cmd()"
        );
    }

    #[test]
    fn ndjson_is_one_object_per_line() {
        let f = FailingResource::from_issues("Patient", "p1", None, &[], 5);
        let s = ndjson(&[f.clone(), f]);
        assert_eq!(s.lines().count(), 2);
        let v: serde_json::Value = serde_json::from_str(s.lines().next().unwrap()).unwrap();
        assert_eq!(v["resourceId"], "p1");
    }
}
