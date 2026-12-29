# Tracewise Studio 2.6 • NYC taxi incident

The recording follows an actual Spark 3.5.7 run against two public Parquet files. The job failed when its reader encountered a column with a different physical type in the second file. The data, exception, tool calls and Lean checks are real. The job ran locally for the demonstration. The reviewer click was scripted. No change was applied.

## Replay this upload

1. Launch your private copy of Tracewise Studio 2.6.0 with Dory 2.0 4B and Lean 4.37.1.
2. Choose **Upload data** and select [NYC_Taxi_Incident.json](NYC_Taxi_Incident.json). Check the three records and click **Investigate**.
3. Open **Hypotheses**, **Timeline** and **Evidence**. Inspect the cited Spark failure. See the actual model use in **Run details**.
4. Inspect the proposal, validation and rollback in **Repair plan**. In **Approval**, a reviewer may approve, reject or request more information. A decision never executes the proposal.
5. Compare your downloads with [Approval.html](Approval.html), [Approval.json](Approval.json) and [Trace.json](Trace.json). A new session generates a new revision and timestamps.

## Sources and scope

- [Official NYC Taxi and Limousine Commission trip data](https://www.nyc.gov/site/tlc/about/tlc-trip-record-data.page) · [January 2023](https://d37ci6vzurychx.cloudfront.net/trip-data/yellow_tripdata_2023-01.parquet) · [February 2023](https://d37ci6vzurychx.cloudfront.net/trip-data/yellow_tripdata_2023-02.parquet). The two large files are omitted. Their hashes and row counts are recorded in [capture.json](capture.json).
- [Published Spark failure and subsequent correction](https://github.com/mahardisetyoso/nyc_taxi_supply_demand_analysis/blob/main/DECISIONS.md) · entries D-045 and D-045a. Our two-month test reproduces the passenger_count incompatibility. It does not attempt to validate all twelve files or other columns.
- The frozen 2.6.0 release uses the 2.4.7 engine. All 1,630 release file hashes matched before investigation. The [overlap check](overlap.json) found no literal match for the tested incident identifiers or field name. The failure class was already supported. This cannot establish what Dory saw in training.
- The source data records real trips. The application ID, failure time, local projection and typed contract come from the local replay. There was no access to the original project's private logs, a FedEx environment, or an operational NYC system. The DOUBLE requirement is the local reader's inferred expectation, not an official type mandate.
- [export.py](export.py) verifies the native exception against the reader schema and both file headers. It supplies the standardized schema error code and typed fields required by Studio. The input contains no recommended repair or reviewer decision. This demonstrates the workflow on structured evidence. It is not a blind discovery test from raw prose. The UI's high severity is an engine label. No business SLA or customer impact was available to verify it.

## Recorded checks

The browser sent the JSON envelope only to a loopback server. No browser errors or external browser requests occurred. The CPU review took 88.481 seconds of the 102.2-second investigation. Video waiting time is condensed. Narration uses an offline synthetic voice. The opening, countercheck and validation cards summarize separate measurements. The other screens are Chromium captures with editorial zooms and pointer cues.

| Check | Result |
|---|---|
| Dory 2.0 4B, Q4_K_M | 1 inference, 423 prompt and 22 completion tokens, seed 7, temperature 0, zero GPU layers |
| Evidence | 3 tool calls, 3 records. Dory selected hypothesis H3 and cited R3, the failed Spark operation. |
| Lean 4.37.1 | [Initially eligible, unauthorized](review-ready.json). [Scripted staging review](review-receipt.json) authorized the same revision. |
| [Negative control](countercheck.json) | Removing the cited record from a separate report copy blocked approval and invalidated the old decision. |
| [Independent Spark validation](validation.json) | 5,980,721 rows retained, 0 new nulls, 7,919,029 passengers in both source and result. Original nulls were preserved. |
| Production changes | 0 |

Lean checks policy conditions and citation membership on supplied facts. This does not guarantee the underlying record is truthful or a proposed mapping is correct. The separate dry run read each month independently, cast the selected column to DOUBLE, then combined the two projections by name. It compared per-month counts, null counts and sums to PyArrow and checked a lossless round trip. It did not modify the original reader, change either Parquet file or test the rest of the pipeline.

## Reproduce the failure independently

Use a new working directory so the original receipts stay intact. Use a copy of the scripts below and a separate folder called `raw` containing the two official Parquet files. Tested on Linux x86-64 using Python 3.12, OpenJDK 21 and a CPU-only Spark session. A fresh Spark application generates its own clock, ID and hashes.

~~~sh
python -m pip install pyspark==3.5.7 pyarrow==25.0.1
python local/tlc-reader/reader.py raw/yellow_tripdata_2023-01.parquet raw/yellow_tripdata_2023-02.parquet
python export.py
python check_mapping.py raw
~~~

The first script expects Spark to emit a conversion exception and records the matching native detail. The local producer is separate from Tracewise. Use [verify.py](verify.py) to check the packaged receipts without downloading the Parquet files. Optionally pass the path to an extracted Studio 2.6 root with Lean 4.37.1 configured to rerun the policy check.

The Studio source repository, model binaries and raw trip data are excluded. Model and runtime revisions, prompt settings, hashes and tool use are in the JSON export. No external inference service was used.
