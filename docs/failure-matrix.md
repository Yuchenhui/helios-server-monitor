# Failure matrix

Each row states the expected behaviour and where it was exercised. "Local test"
means the Go test suite; "not exercised" means the case needs a real Linux host
or an induced network fault and is still unverified. No row is claimed as
verified on production hardware.

| Situation | Expected | Evidence |
| --- | --- | --- |
| Storage fails mid-ingest | Nonce and sample roll back together; the agent retry succeeds | Local test: `TestFailedIngestDoesNotBurnNonce` |
| Concurrent identical requests | Exactly one `204`, the rest `409`, one stored sample | Local test: `TestConcurrentIdenticalRequestsStoreOnce` |
| Duplicate sample ID, fresh nonce | `204`, no second sample row | Local test: `TestIngestDeduplicatesAndRejectsReplays` |
| Body changed after signing | `401`, nothing stored | Local test: `TestIngestLifecycle` (tampered body) |
| Oversized body | `413`, no partial parse | Local test: `TestIngestRejectsUnknownNodeAndOversizedBody` |
| Replay of the same signed request | `409` | Local tests: protocol vectors, API lifecycle |
| Clock skew beyond 300s | `401`; agent logs and drops | Local test: vector `stale-timestamp` |
| Unknown or revoked node | `401` for both; no oracle | Local tests: `TestVerifierRejectsUnknownAndRevoked`, `TestNodesAndMetricsListing` |
| Server unreachable | Agent retries with capped backoff and a bounded queue | Unit tests cover status mapping and queue bounds; a dead-endpoint run is not exercised |
| DNS failure | Same as unreachable | Not exercised |
| Bad TLS chain | Agent refuses to send | Not exercised (test server uses a trusted test CA) |
| Clock skew on host | Server `401`; samples dropped, node looks stale | Not exercised end to end |
| Full server disk | Ingest returns `503`; agent retries | Not exercised |
| Agent restart with buffered samples | Buffer is lost; chart shows a gap | By design; not exercised |
| Prune before rollup | Raw rows survive until their bucket is aggregated | Local test: `TestRetentionPrunesOnlyAfterRollup` |
| Console session theft | Single session; second login invalidates the first; CSRF required for writes | Local tests: `TestSecondLoginReplacesFirstSession`, `TestLoginSessionAndCSRF` |
| Stale telemetry | Node marked stale after 45s; service state shown unknown | Local test: `TestEndToEndReportToDashboard`; UI check with a stale and a fresh node |
| Slow SSE consumer | Event dropped for that connection, ingestion unaffected | By design; not load-tested |
| Backlog delivered 61s late | `late`, agent alive and catching up; `late_backfill` set | Local test: `TestStateLateWhenBacklogDeliveredJustNow` |
| Same record, 46s more silence | `stale`, derived from the record's receive age | Local test: `TestStateBecomesStaleAfterSilence` |
| Old backfill arrives after a fresh record | Newest observation wins; state stays `fresh` | Local test: `TestBackfillDoesNotDisplaceNewerFreshRecord` |
| Sample dated 120s in the future | `stale` + `clock_skew`, never "fresh forever" | Local test: `TestFutureSkewedSampleDoesNotStayFresh` |
| Node never reported | `never`; overview `latest` is null, not zeros | Local test: `TestNeverReportedIsNeverNotStale` |
| Inspection file with a hostname or free text | Whole file rejected, nothing stored | Local tests: `TestImportRejectsPrivateField`, `TestParseRejectsUnauthorizedContent` |
| Inspection re-imported for the same day | No-op, evidence not rewritten | Local test: `TestImportIsIdempotentPerObservation` |
| Inspection batch with one bad record | Transaction rolls back; no partial import | Local test: `TestImportRejectsInvalidSummaryBeforeWriting` |
| Disk series before/after the `df` definition change | Step in the chart; rows are not rewritten | Documented in `docs/metrics.md`; not visible in a test |

## Still required before a release claim

- Run the agent and server on a Linux host class, measure RSS and mean CPU
  against the documented budgets, and record the method.
- Exercise the network-fault rows (dead endpoint, DNS failure, bad chain, full
  disk) on that host.
- Complete the 72-hour soak with one induced outage.
