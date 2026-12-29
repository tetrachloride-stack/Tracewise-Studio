# Investigate your own data

Start [local Studio](START_STUDIO.md) and choose **Upload data**. Select or drop one file, or choose **Paste text** and select its format. Check the preview and choose **Investigate**. The preview validates the input without starting a model call. The examples in the dialog are synthetic and match the files below.

| Input | What Studio can establish |
|---|---|
| [Incident JSON](upload_examples/incident.json) | An alert linked to execution evidence and the applicable contract. Try this first to see a diagnosis, Dory's independent review and Lean's check before a human decision. |
| [Event CSV](upload_examples/events.csv) | A failed operation with a typed error. This example leaves out the contract revision, so the reviewer can see the failure but cannot approve a repair. |
| [Metric CSV](upload_examples/metric.csv) | A chart and a check of the newest reading against prior readings. A spike alone does not identify a cause. |
| LOG or TXT | Masked excerpts and the evidence needed next. Plain text alone cannot establish which operation failed. |

![The upload dialog with paste, file and example options](validation/studio26/dialog.png)

## Prepare one incident

Use UTF-8, up to 1 MiB and 256 records per file. Use ISO 8601 timestamps with a time zone, such as `2026-12-29T08:10:00Z`. Remove credentials and personal information before uploading. Redaction is a safeguard that can miss unfamiliar formats.

- **Event rows** can be CSV, a JSON object or array, or JSONL / NDJSON with one object per line. Include `timestamp`, `observed_at`, `component`, `run_id`, `attempt_id`, `operation_id`, `status` and a descriptive `message`. Add a unique `id` and `error_code` where available. Use one component and run. Observation time must be at or after the event. The latest supplied time is the cutoff for flat exports.
- **Incident JSON** uses `tracewise.intake.v1`. Set `alert.at` to the investigation cutoff. Link `alert.target` to the operation in `sources`. Include the actual error, field and type information. Only include `review` facts that you retrieved from the applicable contract or policy. If you lack those facts, leave them out. Studio can also read an alert with records. An offline capture does not establish the authenticity of its source.
- **Metric rows** need `timestamp,value`. Keep one series with unique timestamps, finite values and eight or more points before the newest point for a baseline. Studio sorts by time. Supply execution evidence separately in an incident envelope for diagnosis.

## Review and privacy

Inspect **Evidence** and **Repair** before deciding. Approval requires a supported proposal, matching evidence, a passing policy check and a human decision. Lean checks the conditions encoded in the policy. It cannot establish whether a supplied log is truthful. No repair is applied. The JSON, HTML and trace downloads include the input SHA-256 so you can identify which file was reviewed.

The browser sends the contents to the local loopback server for preview and investigation. No filename or filesystem path is needed. This is a single-user process. People with access to the same local session may see its history. Use **Run details → Remove from this session** or stop the server to clear the in-memory result. Your original file and any exported downloads stay on your computer. Do not expose this server to a shared network.
