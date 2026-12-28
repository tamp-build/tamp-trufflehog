# Changelog

All notable changes to this repo's packable projects are recorded here. Version
numbers refer to the central `<Version>` in `Directory.Build.props` (TAM-81).

## [Unreleased]

## [0.6.0] - 2026-12-28 - reports that read a real scan, and no more flags TruffleHog does not have

### Fixed

- **`TruffleHogReport` can report a real scan as a success** ([#34](https://github.com/tamp-build/tamp-trufflehog/issues/34)). The documentation said TruffleHog's findings and log records share stdout. They do not: findings are on stdout, and every log record, including the completion record that `Read` needs, is on stderr. So a caller who passed stdout, as documented, got `Failure` ("never reported finishing") for every scan, clean or not.

  *After upgrading:* pass the capture: `TruffleHogReport.Read(ProcessRunner.Capture(plan), options)`. For `ReadFile`, write both streams to the file (`> scan.jsonl 2>&1`). The README example, which did not compile, is rewritten and is now compiled by the tests. The 0.3.0 entry below has the same wrong statement.

- **Findings that are missing from the output are no longer read as a clean scan** ([#34](https://github.com/tamp-build/tamp-trufflehog/issues/34)). TruffleHog's completion record counts the findings it printed. `Read` ignored the count, so stderr alone from a scan that found secrets was `Success` with 0 findings, and so was output with an unreadable finding line. When fewer findings can be read than TruffleHog reports, or it exits 183 and none can be read, the status is now `Failure`.

  *Who is affected:* a caller who passed `StderrText`, or a file with stderr only. Their reports said "clean" whatever the scan found; run those scans again.

- **`SetHead` on the git source works** ([#35](https://github.com/tamp-build/tamp-trufflehog/issues/35)). It emitted `--head`, which TruffleHog rejects (`unknown long flag '--head'`), so the scan never started. The head of a range is `--branch`, which takes a commit SHA too. `Head` / `SetHead` are now obsolete and emit `--branch`; setting them and `Branch` to different refs throws.

  *After upgrading:* replace `SetHead(sha)` with `SetBranch(sha)`. The obsolete warning is an error in a build with warnings as errors.

- **`SetCommitSince` on the GitHub source says that it cannot work** ([#35](https://github.com/tamp-build/tamp-trufflehog/issues/35)). It emitted `--commit-since`, which TruffleHog rejects too, and there is no equivalent: `trufflehog github` cannot filter commits by date. `CommitSince` / `SetCommitSince` are now obsolete, and building the plan throws with the alternatives.

  *After upgrading:* remove the call. For a range of commits use `TruffleHog.Git` with `SetSinceCommit` and `SetBranch`.

- The README no longer lists `--head`, `--commit-since`, `--output`, or `slack` and `jira` as sources. TruffleHog has none of them ([#35](https://github.com/tamp-build/tamp-trufflehog/issues/35)).

### Added

- **`TruffleHogReport.Read(CaptureResult, SecretScanOptions)`** reads both streams, and takes the exit code from the capture when `SecretScanOptions.ExitCode` is not set ([#34](https://github.com/tamp-build/tamp-trufflehog/issues/34)).
- **`CommentsTimeframeDays` / `SetCommentsTimeframeDays(int)`** on the GitHub source (`--comments-timeframe`): how many days back to scan issue, pull-request and gist comments ([#35](https://github.com/tamp-build/tamp-trufflehog/issues/35)).

## [0.5.1] - 2026-12-08 - GitLab schema-version match timeout

### Security

- **The GitLab schema-version check has a match timeout.** `SecretScanOptions.SetGitLabSchemaVersion` validated its argument with a regular expression and no timeout; it now matches with a 1-second timeout, so a pathological input ends in a `RegexMatchTimeoutException` instead of unbounded backtracking (Sonar S6444).

- CI installs TruffleHog from its release tarball, verified against the release's published checksums, instead of piping `install.sh` from the `main` branch into `sh`; every download forces HTTPS (Sonar S8482, S6506). This hardens the repository's own workflow; the package is unaffected.

### Changed

- Built against Tamp 1.21.1 (was 1.21.0) and Microsoft.SourceLink.GitHub 11.0.101.

## [0.5.0] - 2026-11-20 - .NET 11 in, .NET 8 and .NET 9 out

### Changed

- **Multi-targets `net10.0;net11.0`** instead of `net8.0;net9.0;net10.0` ([ADR 0015](https://github.com/tamp-build/tamp/blob/main/docs/adr/0015-target-framework-strategy.md)). .NET 11 shipped 2026-11-10 and .NET 8 and .NET 9 reached end of support the same day; the rule is to add a TFM the day a release ships and drop one the day Microsoft ends its support. `global.json` pins SDK 11.0.100.

  **If you target `net8.0` or `net9.0`, stay on the previous version** — this one carries no assets your project can resolve.

- **`Tamp.*` pinned to 1.21.0**, which carries a SARIF fix worth knowing about if this project's output is read as evidence: before 1.21.0, a SARIF result whose scanner omitted `level` was read as `none` — the least severe value — instead of the declared `warning`, on every runtime before net11 ([tamp#166](https://github.com/tamp-build/tamp/issues/166)).

- **Publishing moved to nuget.org trusted publishing (OIDC).** The `tamp_nuget_api_key` org secret expired 2026-11-01 along with every other pre-2026-08-17 nuget.org key. The publish job now mints a short-lived key from its own OIDC token, so there is no long-lived credential to rotate or leak.

## [0.4.0] - 2026-11-05 - a schema-version floor, overridable

### Fixed

- **The GitLab report no longer declares the newest schema patch** ([#11](https://github.com/tamp-build/tamp-trufflehog/issues/11)). `version` was a `const` pinned to `15.2.5`, the newest published `secret-detection-report-format` tag. But a consumer validates against the schema bundled in **its own** release, so a self-managed instance a release or two behind does not recognise the declared version, falls back to its own newest, and attaches a schema-version warning to every ingested finding — noise on every security report in every pipeline, which is the kind of warning that trains people to stop reading warnings and makes a genuine schema problem indistinguishable from the standing one.

  The default is now **15.2.0**, a floor rather than a ceiling: the declared version is a compatibility claim, and the lowest version the document satisfies claims exactly what it needs. **Verified rather than assumed** — the findings, clean and failure reports this emitter produces were each validated against the published 15.2.0, 15.2.1 and 15.2.5 schemas, and all three accept all three.

### Added

- **`SecretScanOptions.GitLabSchemaVersion`** ([#11](https://github.com/tamp-build/tamp-trufflehog/issues/11)) so a caller whose consumer bundles a known patch can match it exactly. The `const` being unreachable was the real blocker; it stays public as the documented default. A malformed value is refused up front with its reason, since GitLab constrains the field to `major.minor.patch` and rejects the whole report otherwise — failing before the upload beats failing after it.

### Notes

- **The SARIF and `secret_detection` outputs are alternatives for ingestion, not a pair to publish together** ([#11](https://github.com/tamp-build/tamp-trufflehog/issues/11)). GitLab ingests the two report types independently and neither deduplicates against the other, so publishing both puts every secret in the dashboard twice — once as a secret-detection finding, once through the SARIF as a generic finding at a different severity. Documented on `ToGitLabSecretDetection` and in the README, whose example now publishes the native report and keeps the SARIF as a plain artifact. Not discoverable until a report is ingested, which is why it is written down.

## [0.3.0] - 2026-11-05 - publishable secret-scan reports, and a clean scan you can prove

### Added

- **SARIF and GitLab `secret_detection` reports** ([#8](https://github.com/tamp-build/tamp-trufflehog/issues/8)). TruffleHog exposed JSON-line output only, so a consumer had nothing to publish and a CI system had no record a secret scan ran. The dangerous half of that: **a missing report is indistinguishable from a clean scan**, so an absent report, a skipped scan and a crashed scan all looked alike.

  `TruffleHogReport.Read(output, options)` parses the stream -- findings *and* TruffleHog's own log records, which share stdout -- and `ToGitLabSecretDetection` / `ToSarif` (plus `Write*` file helpers) emit publishable reports. Validated against GitLab's own `secret-detection-report-format.json` (schema 15.2.5) with `jsonschema`, for a findings run, a clean run and a failed run.

- **Three states, not two.** A clean scan writes `status: "success"` with an empty `vulnerabilities` array -- a positive receipt. A failed scan writes `status: "failure"` with the reasons in `scan.messages`, so an empty list is never read as "clean". **Status is earned from the scan's own telemetry, not from the exit code**, because the exit code cannot tell the two apart: measured on TruffleHog 3.95.3, a scan of a path that *does not exist* exits **0** and reports zero findings, exactly like a clean scan. It is distinguishable -- an `encountered errors during scan` record and `chunks 0, bytes 0` against `chunks 1, bytes 12` for a real empty directory -- and that is what is checked. Exit **183** (TruffleHog's "secrets found" code under `--fail`) is treated as a *completed* scan, not a failure.

### Security

- **Nothing reversible can be emitted, by construction.** `SecretFinding` has no property able to hold a secret: `Raw`, `RawV2`, `Redacted`, `ExtraData` and `StructuredData` are never read out of the JSON, so no report, log line, exception message or `ToString()` can carry one. GitLab's `raw_source_code_extract` is deliberately never populated. Tested by asserting the placeholder value is absent from every output *and* that the type has no such properties.

  **TruffleHog's `Redacted` field is not redacted** -- measured on 3.95.3 with the AWS detector it was byte-for-byte identical to `Raw`, the full access key ID. Anyone treating it as safe to publish is publishing the credential. `RawV2` contained `Raw` plus the secret half of the pair. `ExtraData` is excluded as a class: detector-defined, and has carried credential-bearing URLs.

- **Fingerprints identify position, never value.** SHA-256 over detector, source kind, file, line and commit -- the secret is deliberately not an input. Hashing the value would be reversible for any low-entropy secret, since the hash of a guessable input is a lookup rather than a one-way function, and a published hash of a live credential is a liability. A consequence worth having: a secret rotated in place keeps its identity across runs. The fingerprint rides in GitLab's own `tracking.signatures` and SARIF's `partialFingerprints` rather than an invented field, and `vulnerability.id` is derived from it so a persisting finding does not look new every pipeline.

- **The mandatory commit is never invented.** GitLab's schema requires `location.commit.sha`. The `git` source reports one per finding -- the commit that introduced the secret, more precise than the pipeline's HEAD. `filesystem` and `docker` scans have none, so `SecretScanOptions.CommitSha` supplies it and the GitLab report throws without it. SARIF has no such requirement and stays available for those sources.

### Notes

- Severity is stated, not inferred: verified -> `Critical` / SARIF `error`; unverified -> `Unknown` / SARIF `warning`. Nothing is derived from entropy or detector identity and no scanner threshold is changed.
- Additive by design: the reporter does not change the command, does not decide whether the build fails (`--fail` / `SetFail()` still does), and never enables verification. Proving a report format should not involve authenticating anyone's credentials.
- New dependency: `Tamp.Sarif`, for the SARIF model and writer. It ships in lockstep with `Tamp.Core`, so the two pins move together.

## [0.2.0] — 2026-10-12

### Added

- **`SetForceSkipBinaries()` / `SetForceSkipArchives()`** on the shared base (`--force-skip-binaries` / `--force-skip-archives`). The primary performance lever for large vendored binaries — e.g. puppeteer's bundled Chromium under `node_modules` — which trufflehog otherwise spends minutes reading. Common engine flags (valid on `git`, `filesystem`, etc.).
- **`TruffleHogFilesystemSettings.AddPaths(params string[])`** — ergonomic path-scoping to scan real source dirs (`AddPaths("src", "build")`) rather than `.`.

### Changed

- Clarified the docs on `IncludePathsFile` / `ExcludePathsFile`: these are **regex result filters** over the walked file set — they do **not** stop traversal. The performant approach for a tree with a vendored toolchain is to **scope the paths** (and/or `SetForceSkipBinaries()`), not to scan `.` with an exclude file. ([#5](https://github.com/tamp-build/tamp-trufflehog/issues/5))

## [0.1.3] — 2026-09-27

### Added

- Package now ships XML documentation files (`.xml`) alongside the assembly, so consumers get IntelliSense and API docs. (Mirrors [tamp-build/tamp#3](https://github.com/tamp-build/tamp/pull/50).)


## 0.1.2

### Fixed

- **TAM-263 (breaking)** — drop `Output` / `SetOutput` from `TruffleHogSettingsBase`. The TruffleHog v3 CLI has no `--output` flag; the wrapper was emitting an unsupported argument that caused `trufflehog: error: unknown long flag '--output'`. Results are emitted to stdout (JSON-per-line when `--json` is set); adopters who need a file capture should redirect stdout at the target level (shell / `Process`) or use `ProcessRunner.Capture` to read in-process. Callers of `SetOutput(...)` will see a compile error and should remove the call.

## 0.1.1

- Object-init overloads on every TruffleHog wrapper (TAM-161 satellite fanout).

## 0.1.0

- Initial release.
