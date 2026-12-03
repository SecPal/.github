<!--
SPDX-FileCopyrightText: 2026 SecPal Contributors
SPDX-License-Identifier: CC0-1.0
-->

# Trivy pre-build repository scanning

The reusable `trivy-repository-scan` action scans one clean local checkout before
build or publication. It has no inputs: the caller owns checkout and the action
requires the workspace `HEAD` to equal the exact lowercase `github.sha`. It
rejects a dirty or sparse workspace, never accepts a remote repository or ref, and has no
source-write, package-publish, deployment, issue-write, or production credential
authority.

## Caller contract

Callers pin both checkout and this action to reviewed 40-character commits. The
job needs only `contents: read` and an explicit timeout.

```yaml
permissions: {}

jobs:
  repository-security:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
    steps:
      - name: Check out the exact commit under review
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ github.sha }}
          persist-credentials: false

      - name: Scan the checked-out repository
        id: repository-scan
        uses: SecPal/.github/.github/actions/trivy-repository-scan@<reviewed-40-character-commit>

      - name: Apply repository-specific acceptance
        env:
          GATE_STATE: ${{ steps.repository-scan.outputs.gate-state }}
        run: ./scripts/apply-repository-security-gate.sh "$GATE_STATE"
```

The shared action always fails for `UNKNOWN_STALE`. A repository adoption may
make `ACTIONABLE` or `REVIEW_REQUIRED` blocking according to that repository's
accepted contract; it must consume the output instead of copying scanner logic.

## Governance repository admission

SecPal/.github invokes the accepted action at
`9468a2bdcca4d8dd1ae6ac49776932f5215aa750` inside its existing required
**Evidence Architecture PR Gate**, immediately after an exact `github.sha`
checkout with persisted credentials disabled. Successful execution and exactly
`CLEAN` are both required before candidate validation tooling runs. Missing,
skipped, cancelled, failed and non-clean scans cannot admit that job.

The action runtime, policy and v5 result contract come from the separately
accepted immutable action archive. Candidate scanner and policy files are
untrusted scan input; they are never the executing scanner's authority. The job
uses only `contents: read` and retains bounded, secret-safe evidence for 14 days.
This does not make the candidate-controlled workflow technically tamper-proof:
normal protected checks, source inspection and the sole maintainer's manual
merge authority still apply.

The correction under [#1300](trivy-policy-disposition-retirement-1300.md) was
accepted in [#1301](https://github.com/SecPal/.github/pull/1301) at that immutable
revision. All eleven dispositions are retired; expiry withdraws only the matching
suppression and no deadline is renewed. Historical findings and technical
rationales remain in the audit fixture. This governance consumer adopts already
accepted source. Other repositories retain their own consumer pins until separate
protected adoption; candidate-only scanner code cannot authorize that transition.

## Scanner and policy identity

The action downloads Trivy `0.74.0`, verifies the archive against the reviewed
SHA-256 identity, checks the reported version, and invokes filesystem scanning
with `vuln,secret,misconfig` explicitly. Built-in misconfiguration checks are
used from that pinned binary with check updates disabled. Vulnerability and Java
database updates complete before scanning; their metadata and database content
are hashed into the evidence identity. A failed download, stale database,
scanner failure, identity mismatch, or malformed output produces
`UNKNOWN_STALE` and a failing action.

Every Trivy process receives an empty environment apart from a private `HOME`
and an explicit action-owned empty configuration. A checked-out `trivy.yaml` or
caller-provided `TRIVY_*` variable therefore cannot alter scanner selection,
skip paths, database handling, or output behavior.

[`trivy-repository-scan-v1.json`](../policies/trivy-repository-scan-v1.json) is
the sole actionability and exception policy. High and critical vulnerabilities
and misconfigurations are actionable; lower or unknown severities require
review. Every secret finding is actionable. The policy hash is included in each
successful result.

Exceptions require an exact repository identity, class, rule, repository-relative path, disposition,
expiry, rationale, and unique ID in the central policy. `NOT_AFFECTED` is valid
only for vulnerability findings. An expired disposition cannot suppress a
finding, including at its exact boundary; it does not invalidate another
repository scan. Duplicate, ambiguous or malformed policy remains fail-closed. VEX runtime injection is disabled; reviewed VEX may be
enabled only by changing the versioned central policy and binding its document
identity there. The Trivy-native ignore file is intentionally empty so a caller
cannot suppress findings before policy admission.

`SECRET` exceptions additionally require `source_blob`: the exact lowercase
40-character Git blob ID of the reviewed file. Admission compares this selector
with independently observed source identity from the exact checked-out commit.
An unchanged path, rationale, generated filename, or finding fingerprint does
not establish source identity. A different committed blob remains actionable,
even when every other selector and the fingerprint are unchanged. Missing or
malformed policy bindings fail closed; no caller input or native scanner field
can provide the source facts used to consume a disposition. Vulnerability and
misconfiguration exception selectors retain their existing contract.

Before scanning, `prepare_target_snapshot` verifies the exact clean checkout and
creates an action-owned Git copy without caller hooks/configuration, shared
objects, hardlinks or borrowed alternates. It materializes authenticated raw Git
blobs without checkout filters, line-ending conversion or export exclusions and
seals the private copy read-only, preserving executable bits and symlinks without
following them during sealing. Trivy, source observation and redaction all read
that same snapshot. Caller mutations cannot change its scanned bytes. No source
worktree/index is written; cleanup restores write permissions only inside the
owned private tool directory before deleting it.

The observation owner, `observe_secret_sources`, rechecks the exact clean snapshot
after scanning. For each secret path it requires a regular file in that commit's
tree, reads the immutable blob with replacement objects disabled, independently
hashes its raw Git object content, and compares the scanned file's raw bytes.
Symlinks, missing files, changed bytes and unverifiable identities fail with
`TARGET_IDENTITY_FAILURE`. Its bounded output contains only the commit and
path-to-blob identities. `normalize_secret_sources` purely validates the closed
observation and exact commit/path coverage, then retains `source_blob` on each
secret finding. Pure policy admission owns the exception comparison; result
assembly performs no additional source observation. Source bytes and matched
captures never enter this fact transport.

## Evidence and redaction

Each action invocation uploads one uniquely named normalized result for 14 days.
Its schema is
[`secpal-trivy-repository-scan-v5.schema.json`](schemas/secpal-trivy-repository-scan-v5.schema.json).
The public result version is `secpal-trivy-repository-scan-v5`; every `SECRET`
requires `source_blob`. The published closed v1, v2, v3 and v4 schemas are preserved unchanged.
Consumers adopting this action revision must select the v5 schema from the same
reviewed governance revision; strict v1/v2/v3/v4 consumers reject the new version rather
than silently interpreting an incompatible finding shape.
It records the exact repository commit, scanner version and archive identity,
vulnerability database identity and freshness, policy identity, deterministic
finding fingerprints, the hash of the trusted invocation/helper/policy bundle,
and one of these states:

- `CLEAN`
- `ACTIONABLE`
- `REVIEW_REQUIRED`
- `UNKNOWN_STALE`

Failure codes locate the rejected boundary without retaining native output.
`SCANNER_FAILURE` identifies a nonzero native filesystem-scan process exit;
`DIAGNOSTIC_ADMISSION_FAILURE` identifies rejection of private diagnostics
after native execution succeeded. `MALFORMED_OUTPUT` identifies missing,
truncated, malformed or unqualified native evidence. These outcomes all remain
`UNKNOWN_STALE`; process success alone cannot establish healthy evidence.
Database, target, scanner-identity and policy failures retain their existing codes.
The diagnostic distinction introduced in v3 is preserved in the v5 closed enum.
Consumers must adopt the v5 schema and action from the same reviewed revision;
older validators reject v5 explicitly instead of silently interpreting a changed result.

Terraform scans bind every current `.tf`, `.tf.json`, `.tofu` and `.tofu.json`
file to its independently observed raw Git blob. Every file must appear in the
pinned parser's private evaluation trace under a native root with actual check
counts. The preliminary module-graph parse alone is insufficient. Local child
modules are mapped to their evaluated files rather than incorrectly requiring a
second root. Missing or unexpected files/roots, substituted source, unknown
warnings, genuine parse errors and partial scans fail closed.

Every resolution request must have a matching completed local resolution to a
canonical Git-owned source directory. Every native root must finish evaluation;
truncated traces and escaping relative paths reject even without new file events.

Tracked `.terraform` initialization caches are rejected before scanning. Native
resolution of external or absolute-path modules is not admissible, even when it
produces no findings; every accepted evaluated file belongs to the exact Git
subject. Trivy 0.74.0 exposes no CLI no-download switch: this is a fail-closed
evidence boundary, not a claim of network isolation. Debug diagnostics stay
private and are deleted, including on rejection; no resolver URLs or source
values enter retained coverage. The v5 `modules` map records native roots and
their evaluated Git file paths.

Pinned Trivy 0.74.0's `setFallbackValuesForMissingVars` creates typed unknowns for
unsupplied inputs. Only its exact missing-variable diagnostic is accepted, once
per observed root module, with a bounded unique list of variable identifiers.
There is no generic parser-warning allowance. The result records unresolved
input names and `REPOSITORY_STATIC` / `NOT_EXECUTED`: this is neither a successful
plan nor admission of actual IPs, keys, provider resources or target execution.
The deployment-owned actual-input, SSH, metadata, identity-removal and cleanup
contracts continue to govern their operations; repository scanning does not
replace them. No runtime values are invented or injected into the scan.

The current v5 contract replaces deployment-specific tree enrollment and its
expired deadline with these current-source/native-result checks. It does not
renew the eight retired dispositions or suppress their findings. The immutable
v1-v4 schemas and qualification records below remain historical evidence.

Native scanner JSON is temporary and is deleted before upload. Secret
normalization allowlists only rule ID, severity, repository-relative path,
line range, and independently observed `source_blob`; Trivy `Match` and `Code`
values never enter retained evidence or the job summary. Misconfiguration evidence retains rule, file, line, and resource
context. Vulnerability evidence retains advisory, package, installed version,
and fixed version where available. The action does not create issues or mutate
source, dependencies, artifacts, releases, deployments, or production.

## Validation fixtures

Immutable GitHub action downloads honor the repository's export attributes.
Only `.github/actions/trivy-repository-scan/` is exported from `.github`;
workflows, templates, instructions, and unrelated actions remain excluded.
`python3 -m unittest tests/secpal-trivy-action-archive.py` archives the exact
tracked candidate bytes with Git's export semantics, verifies the complete
runtime closure against its Git blobs, and exercises its existing configuration
identity from the exported files. Negative cases prove that parent pruning,
runtime file exclusions, and unrelated exports fail qualification. This check
runs in preflight and complete registered validation; it supplements the native
replay and the required genuine external GitHub Actions invocation.

`tests/fixtures/trivy-repository-scan/workspace` stores the unchanged vulnerable
lockfile as a non-active `package-lock.json.in` input. The replay materializes
its actual name only in its disposable workspace. It constructs the original
Containerfile bytes there directly, including CC0 SPDX metadata, before committing
and scanning. No container manifest or container template is tracked in this
fixture directory. The focused regression executes the actual construction
statement and compares the result with immutable Git blob
`57c65dc80accc264edbb1c735300feb47adde2a5`.

The secret template's test value is likewise assembled only in the temporary
directory. The native replay proves all three scanner classes, all original
Lodash and container misconfiguration detections, database identity capture,
and removal of synthetic secret values. Unit fixtures cover stale databases,
malformed output, network/failure envelopes, deterministic normalization, and
closed exception semantics.

The maintained replay exports the candidate action with the existing immutable
archive qualification. It also authenticates the reviewed Android asset from
commit `5d8a5bf357a6315706b25d6b8285a93d2edbad2d` against blob
`f0bc32de9c027ed0bd3b7842642e5d137510e65c`, and runs that exact file in a
temporary Git fixture through an archived action with a disposable source-bound
test policy. The reviewed blob retains one `SECRET` with `IGNORED` metadata and
becomes `CLEAN`. Replacing it with a runtime-generated synthetic SendGrid value
at the identical Android selector and line preserves the fingerprint but yields
one actionable finding and zero exceptions. Both runs require fresh databases,
successful redaction, and private-material cleanup. Only bounded identities and
outcomes survive the replay; the fixture source and native captures are deleted.
This mechanism qualification adds no Android production policy entry. The
separate policy-review delivery must revalidate classification, exact source
lineage, and a future bounded expiry before adoption.

The action rejects gitlinks rather than fetching submodules. Development
packages are explicitly included. Inline scanner suppression directives are
rejected from immutable tracked source before scanning because the pinned tool
omits ignored IaC results before native JSON. Secret scanning disables built-in path skipping and global
allow rules; only the reviewed central exception contract can suppress findings.

Normalized candidates stay private until redaction verification correlates
Trivy's cause-line censor masks with immutable Git blobs. Captured values are
used only transiently to reject aliases in all public metadata. Full cause lines
must match every immutable source byte outside censor spans. For the exact
Trivy 0.74.0 archive, raw source lines longer than 100 bytes may instead use the
bounded cause excerpt emitted by pinned
[`findLocation`](https://github.com/aquasecurity/trivy/blob/e1fd17a0ea4a8cf24bc4b4dd7e2cfbf4bb31b994/pkg/fanal/secret/scanner.go#L862).
An excerpt requires exactly one mask-compatible window in the authenticated
source line, including overlapping positions. Zero or multiple positions fail
closed. Each censor span maps to immutable bytes; literal stars alone provide no
capture, mixed literal-star spans are rejected, and textual captures require
strict UTF-8 decoding. At least one real censor span is required per finding.
The length cutoff is applied before removing carriage returns, so CRLF lines
with exactly 100 content bytes can use an authenticated shorter excerpt.
Lossy UTF-8 boundary sanitization remains unsupported: a replacement character
does not prove equality with the immutable visible bytes, and the native
invalid-UTF-8 warning still fails scanner-health admission. No diagnostic
exception is added for this representation.
Missing, mismatched, unsupported, binary, or ambiguous censor evidence fails
closed. Trivy diagnostics
stay private, fail closed on unqualified warnings/errors or malformed/missing log framing
even when the process exits zero, and are discarded. Every Python invocation is
isolated from checkout imports.
The exact absent-cache diagnostic for archive-pinned embedded checks is accepted
once only, with independent confirmation that no external checks cache exists.
Normalization itself consumes captured canonical path strings and performs no
filesystem observation. Only verified normalized evidence enters the bounded
artifact directory.

The maintained native replay generates short and minified long-line secrets at
runtime in temporary Git repositories, verifies each exact commit, and checks
both cause representations and the raw CRLF cutoff. It also exercises the action's stdout, stderr,
summary and artifact boundary for capture leakage and private-file cleanup.
Unit cases reject duplicate excerpt positions, altered visible bytes, missing
censor evidence, unsupported captures, literal-star ambiguity, and aliases in
public metadata. This qualification changes the configuration identity without
changing the scanner archive, action inputs, schema, or central policy. It adds
no exception for a downstream secret finding; a qualified finding remains
actionable until its separate policy disposition is reviewed.

## Composer severity fallback qualification

The exact Trivy 0.74.0 severity fallback advisory is qualified once per process
against the same parsed native result used for normalization. Other warnings,
additional warnings, changed text, malformed framing, and parser errors still
fail closed. No caller input selects diagnostic policy. Qualification requires
the reviewed version/archive identity, the exact scan workspace, and native
Composer (`lang-pkgs` / `composer`) CVE findings from the PHP Security Advisories
Database with an omitted `SeveritySource`. Every finding with an omitted source
must satisfy this reviewed context; unsupported ecosystems and representations
remain fail-closed when the advisory is present.

The pinned [`autoDetectSeverity` implementation](https://github.com/aquasecurity/trivy/blob/v0.74.0/pkg/vulnerability/vulnerability.go)
first considers the advisory source and NVD (and GHSA for GHSA IDs). Its last
fallback returns the database severity with an empty source and emits the full
versioned documentation advisory through `sync.OnceFunc`. The known-severity Composer
CVE representation has no severity for its advisory source, no usable NVD
severity, and a GHSA `VendorSeverity` entry matching the emitted fallback severity.
GHSA and an optional NVD UNKNOWN entry qualify this fallback. The independently
replayed Red Hat enrichment also qualifies when its integer severity exactly
matches GHSA. It never selects or lowers the emitted severity. Missing GHSA,
conflicting Red Hat values, malformed fields and other vendor sources remain
rejected. The live replay requires the observed GHSA HIGH plus Red Hat HIGH
combination and preserves every additional native advisory, including UNKNOWN
findings that still require review.
An advisory-source entry, even UNKNOWN, would return before that warning; an
NVD UNKNOWN entry can fall through. GHSA IDs and package-specific overrides are
outside this bounded qualification. The native JSON omits empty
`SeveritySource`; an explicit empty or malformed source is rejected.

A separately qualified native `UNKNOWN` representation omits **both**
`SeveritySource` and `VendorSeverity`. Trivy's pinned DB dependency normalizes
missing severity information to `UNKNOWN` and omits UNKNOWN vendor entries;
native JSON omits those empty fields. This source explanation is not a claim
about the build revision of a downloaded database: actual fresh-database native
qualification independently confirmed the field omissions. Only absent keys
qualify; explicit empty, null, malformed or populated vendor metadata is not
equivalent in this UNKNOWN branch. The Composer/CVE/advisory, scanner, exact
workspace, diagnostic framing/count and database requirements remain mandatory.
No vendor attribution or known severity is invented. The finding remains
`UNKNOWN` and the existing policy classifies it as `REVIEW_REQUIRED`, never
`CLEAN` merely because scanning succeeded. A CLEAN-only caller still blocks it.
Other scanner/parser warnings and errors remain fail-closed.

This does not attribute the fallback severity to a particular vendor. Trivy DB
v2 explicitly describes its fallback `Severity` as not source-attributable.
Normalized evidence already binds the emitted severity, advisory, package and
version to the content identity of the complete database, exact scanner archive,
and trusted configuration implementation. Together those identities reproduce
the source-selection decision; no public diagnostic text or schema expansion
is needed. Freshness, central exception policy, and immutable-source secret
redaction still gate admission after scanner execution. No mutation or
publication authority is added.

The hermetic `composer-0.74.0-native.json` fixture retains only bounded,
secret-free vulnerability fields observed from the exact archive on 2026-10-04
with `symfony/http-foundation` v5.4.0 in `packages-dev`. The live replay preserves
the generic fixture, adds this Composer development lockfile, and exercises the
maintained action's scan step. It requires vulnerability, misconfiguration and
synthetic-secret findings with exact subject/scanner/database/policy/configuration
identity, checks public logs/summary/evidence for secret leakage, and confirms
private native files are deleted. Unknown diagnostics and real parser/process
failures remain negative cases. Callers must explicitly review and adopt the
accepted immutable scanner revision; this correction does not change any API
caller pin.

The secret-free `composer-unknown-0.74.0-native.json` fixture retains the bounded
native vulnerability fields observed on 2026-10-15 for
`symfony/http-foundation v8.0.15` / `CVE-2026-108082`, with only the private
artifact path replaced by `.`. Native archive identity and fresh database
identity were authenticated; neither source nor vendor severity fields were
present. Unit mutations reject explicit empty/null/malformed fields, unsupported
vendor metadata or advisory provenance, substituted scan surfaces and stale
databases through the maintained evaluator.

The historical live replay created that two-file Composer development fixture
and required schema-validated `REVIEW_REQUIRED` with the actual native omissions
and fresh database identity. On 2026-10-28, the live feed enriched the same
`CVE-2026-108082` / `symfony/http-foundation v8.0.15` observation to `HIGH`,
with omitted `SeveritySource` and exactly `VendorSeverity: {"ghsa": 3}`.
The previous live UNKNOWN qualification therefore ended.

The requalified live replay requires exactly that HIGH native representation,
the same reviewed fallback advisory, and schema-validated `ACTIONABLE` with
one actionable vulnerability and zero exceptions or review-required findings.
Subject, archive, configuration, policy, fresh database identity and private-file
cleanup remain mandatory. The existing Composer fallback evaluator already
qualifies this representation; no production admission, severity override,
policy exception or qualification expiry changes.

The bounded historical UNKNOWN native fixture and its negative unit mutations
remain as historical evidence and evaluator coverage. They do not establish
current live UNKNOWN scanner coverage. Any later change to the live HIGH
representation again fails closed and requires requalification; the test never
skips the case or accepts arbitrary feed outcomes. The original hosted API
diagnostics/database were not retained, so neither qualification establishes
the historical record-level failure cause.

## Deployment evidence boundary

Repository-static scanning and live execution admission are separate.
Trusted deployment operations own run-bound source, access, lifetime and
cleanup verification under the [evidence architecture contract](evidence-architecture-contract.md).
See the [reviewed disposition record](trivy-policy-disposition-retirement-1300.md)
for the scope and expiry of the former provider-specific qualifications.

## Advisory-sensitive replay canaries

The native repository replay keeps lodash 4.17.20 and its independent
CVE-2020-28500, CVE-2021-23337, CVE-2025-13465 and CVE-2026-4800 checks.
GHSA-f23m-r3pf-42rh changed its lodash range on 2026-11-03 to
`>=4.17.23, <4.18.1`; CVE-2026-2950 therefore has a separate 4.17.23 lockfile
canary. The replay requires the native vulnerability ID, package and installed
version before checking the normalized required finding. A feed change must
trigger requalification, never removal of the positive expectation or an ignore.

The maintainer advisory and reviewed ecosystem range are authoritative context:
<https://github.com/lodash/lodash/security/advisories/GHSA-f23m-r3pf-42rh>.
This fixture correction changes no scanner implementation, security disposition,
expiry, VEX or policy threshold. An expired central disposition remains a separate
fail-closed policy-admission error.
