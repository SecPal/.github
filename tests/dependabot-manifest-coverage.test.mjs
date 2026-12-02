// SPDX-FileCopyrightText: 2026 SecPal Contributors
// SPDX-License-Identifier: MIT

import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { load } from "js-yaml";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const VALIDATOR = path.join(ROOT, "scripts", "secpal-dependabot-manifest-coverage.mjs");
const CATALOG = path.join(ROOT, "policies", "dependabot-manifest-catalog-v1.json");
const { reviewed_on: catalogReviewDate, expires_on: catalogExpiryDate } = JSON.parse(
  readFileSync(CATALOG, "utf8")
);

const fixtures = mkdtempSync(path.join(tmpdir(), "dependabot-coverage-"));
test.after(() => rmSync(fixtures, { recursive: true, force: true }));

function repository(files) {
  const root = mkdtempSync(path.join(fixtures, "repo-"));
  execFileSync("git", ["init", "--quiet", root]);
  for (const [name, content] of Object.entries(files)) {
    const target = path.join(root, name);
    mkdirSync(path.dirname(target), { recursive: true });
    writeFileSync(target, content);
  }
  execFileSync("git", ["-C", root, "add", "."]);
  return root;
}

function run(root, assertion = "coverage", extra = []) {
  const result = spawnSync(
    "node",
    [
      VALIDATOR,
      assertion,
      "--root",
      root,
      "--repository",
      "SecPal/example",
      "--as-of",
      catalogReviewDate,
      "--format",
      "json",
      ...extra,
    ],
    { encoding: "utf8" }
  );
  assert.equal(result.signal, null, result.stderr);
  return { code: result.status, report: JSON.parse(result.stdout) };
}

function runText(root, assertion = "coverage", extra = []) {
  const result = spawnSync(
    "node",
    [
      VALIDATOR,
      assertion,
      "--root",
      root,
      "--repository",
      "SecPal/example",
      "--as-of",
      catalogReviewDate,
      "--format",
      "text",
      ...extra,
    ],
    { encoding: "utf8" }
  );
  assert.equal(result.signal, null, result.stderr);
  return result;
}

function trustedPolicy(files) {
  return repository(files);
}

const DAILY = `schedule:
      interval: daily
      time: "04:00"
      timezone: Europe/Berlin`;

test("runtime discovery notifies only from protected governance events", () => {
  const workflow = load(
    readFileSync(path.join(ROOT, ".github/workflows/runtime-upgrade-opportunities.yml"), "utf8")
  );
  assert.deepEqual(Object.keys(workflow.on).sort(), ["schedule", "workflow_dispatch"]);
  assert.equal(workflow.on.workflow_dispatch.inputs.notify.default, false);
  assert.deepEqual(workflow.permissions, {});
  assert.deepEqual(Object.keys(workflow.jobs), ["observe"]);
  const job = workflow.jobs.observe;
  assert.deepEqual(job.permissions, { contents: "read", issues: "write" });
  assert.match(job.steps[0].run, /GITHUB_REF_PROTECTED.*true/);
  assert.match(job.steps[0].run, /GITHUB_REPOSITORY.*SecPal\/\.github/);
  assert.equal(job.steps[1].with["persist-credentials"], false);
  assert.equal(job.steps[2].env.GH_TOKEN, "${{ github.token }}");
  assert.match(job.steps[2].run, /repos\/SecPal\/api\/branches\/main/);
  assert.match(job.steps[2].run, /Containerfile\?ref=\$api_sha/);
  const notify = job.steps.at(-1);
  assert.match(notify.if, /schedule.*inputs\.notify/);
  assert.match(notify.run, /user\.id == 41898282/);
  assert.match(notify.run, /gh issue comment 696 --repo SecPal\/\.github --body-file/);
});

test("Containerfile is covered only by docker in its directory", () => {
  const root = repository({
    "image/Containerfile": "FROM alpine:3.22\n",
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: docker
    directory: /image
    schedule:
      interval: daily
      time: "04:00"
      timezone: Europe/Berlin
`,
  });

  const output = execFileSync(
    "node",
    [
      VALIDATOR,
      "coverage",
      "--root",
      root,
      "--repository",
      "SecPal/example",
      "--as-of",
      catalogReviewDate,
      "--format",
      "json",
    ],
    { encoding: "utf8" }
  );
  const report = JSON.parse(output);
  assert.equal(report.status, "PASS");
  assert.deepEqual(report.manifests, [
    {
      coverage_directory: "/image",
      expected_ecosystem: "docker",
      manifest_path: "image/Containerfile",
      matched_configuration: ["updates[0]:docker:/image"],
      reason: "exact ecosystem and directory match",
      status: "COVERED",
    },
  ]);
});

test("APM coverage follows the exact apm.yml manifest and its directory", () => {
  const config = (directory) => `version: 2
updates:
  - package-ecosystem: apm
    directory: ${directory}
    ${DAILY}
`;
  for (const [directory, companion, status] of [
    ["/tooling", {}, "COVERED"],
    ["/tooling", { "tooling/apm.lock.yaml": "apm_version: 0.1.0\n" }, "COVERED"],
    ["/", {}, "UNCOVERED"],
  ]) {
    const root = repository({
      "tooling/apm.yml": "dependencies: {}\n",
      "tooling/apm.yaml": "dependencies: {}\n",
      ".github/dependabot.yml": config(directory),
      ...companion,
    });
    const { report } = run(root);
    assert.deepEqual(
      report.manifests.map(({ manifest_path, expected_ecosystem, status }) => [
        manifest_path,
        expected_ecosystem,
        status,
      ]),
      [["tooling/apm.yml", "apm", status]]
    );
  }
});

test("legacy Bun binary lockfiles remain an unsupported manifest candidate", () => {
  const root = repository({
    "package.json": '{"packageManager":"bun@1.3.0"}',
    "bun.lockb": "legacy binary lockfile fixture",
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: bun
    directory: /
    ${DAILY}
`,
  });
  const { report } = run(root);
  assert.ok(
    report.diagnostics.some(
      ({ code, manifest_path }) =>
        code === "UNCLASSIFIED_MANIFEST_CANDIDATE" && manifest_path === "bun.lockb"
    )
  );
});

test("the current SecPal ecosystems and manifest forms are data-driven", () => {
  const root = repository({
    ".github/workflows/quality.yml": "jobs: {}\n",
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    ${DAILY}
  - package-ecosystem: npm
    directory: /web
    ${DAILY}
  - package-ecosystem: composer
    directory: /php
    ${DAILY}
  - package-ecosystem: pip
    directory: /python
    ${DAILY}
  - package-ecosystem: gradle
    directory: /android
    ${DAILY}
  - package-ecosystem: pre-commit
    directory: /
    ${DAILY}
  - package-ecosystem: terraform
    directory: /terraform
    ${DAILY}
  - package-ecosystem: opentofu
    directory: /tofu
    ${DAILY}
  - package-ecosystem: docker
    directories: [/image, /nested/image]
    ${DAILY}
  - package-ecosystem: docker-compose
    directory: /compose
    ${DAILY}
`,
    ".pre-commit-config.yaml": "repos: []\n",
    "android/build.gradle.kts": "plugins {}\n",
    "compose/docker-compose.prod.yaml": "services: {}\n",
    "image/Dockerfile": "FROM alpine:3.22\n",
    "nested/image/Containerfile.dev": "FROM alpine:3.22\n",
    "php/composer.json": "{}\n",
    "python/Pipfile": "[packages]\n",
    "python/pyproject.toml": "[project]\ndependencies=[]\n",
    "python/requirements-dev.in": "pytest==8.4.2\n",
    "terraform/main.tf": "terraform {}\n",
    "tofu/main.tofu": "terraform {}\n",
    "web/package.json": "{}\n",
  });
  const baseline = trustedPolicy({
    ".github/dependabot-manifest-exceptions.yml": `version: 1
classifications:
  - directory: terraform
    ecosystem: terraform
    reason: Protected history assigns this complete module to Terraform.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "2026-09-02"
manifest-exceptions: []
`,
  });
  const { code, report } = run(root, "coverage", ["--trusted-policy-root", baseline]);
  assert.equal(code, 0);
  assert.equal(report.status, "PASS");
  assert.equal(report.manifests.length, 13);
  assert.deepEqual([...new Set(report.manifests.map((item) => item.expected_ecosystem))].sort(), [
    "composer",
    "docker",
    "docker-compose",
    "github-actions",
    "gradle",
    "npm",
    "opentofu",
    "pip",
    "pre-commit",
    "terraform",
  ]);
});

test("directories globs use directory matching, not filesystem prefixes", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: npm
    directories: ["/packages/*"]
    ${DAILY}
`,
    "packages/app/package.json": "{}\n",
  });
  assert.equal(run(root).report.status, "PASS");
});

for (const [name, config, expectedReason] of [
  [
    "correct ecosystem in wrong directory",
    `  - package-ecosystem: npm\n    directory: /tools\n    ${DAILY}`,
    "expected ecosystem is configured only for an unrelated directory",
  ],
  [
    "wrong ecosystem in correct directory",
    `  - package-ecosystem: github-actions\n    directory: /frontend\n    ${DAILY}`,
    "manifest directory is configured only for an unrelated ecosystem",
  ],
  [
    "unrelated parent directory",
    `  - package-ecosystem: npm\n    directory: /\n    ${DAILY}`,
    "expected ecosystem is configured only for an unrelated directory",
  ],
]) {
  test(name, () => {
    const root = repository({
      ".github/dependabot.yml": `version: 2\nupdates:\n${config}\n`,
      "frontend/package.json": "{}\n",
    });
    const { code, report } = run(root);
    assert.equal(code, 1);
    assert.equal(report.manifests[0].status, "UNCOVERED");
    assert.equal(report.manifests[0].reason, expectedReason);
  });
}

test("commented-out configuration is not coverage", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates: []
# - package-ecosystem: npm
#   directory: /app
`,
    "app/package.json": "{}\n",
  });
  assert.equal(run(root).report.manifests[0].status, "UNCOVERED");
});

test("malformed YAML and duplicate scopes fail structurally", () => {
  const malformed = repository({
    ".github/dependabot.yml": "version: 2\nupdates: [\n",
  });
  assert.equal(run(malformed).report.diagnostics[0].code, "MALFORMED_YAML");

  const duplicate = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: npm
    directory: /app
    ${DAILY}
  - package-ecosystem: npm
    directory: /app
    ${DAILY}
`,
    "app/package.json": "{}\n",
  });
  assert.equal(run(duplicate).report.diagnostics[0].code, "DUPLICATE_CONFIGURATION");
});

test("text output preserves malformed-input diagnostics", () => {
  const root = repository({
    ".github/dependabot.yml": "version: 2\nupdates: [\n",
  });
  const result = runText(root);
  assert.equal(result.status, 1);
  assert.match(result.stdout, /MANIFEST_COVERAGE FAIL SecPal\/example policy=-/);
  assert.match(result.stdout, /MALFORMED_YAML/);
  assert.doesNotMatch(result.stderr, /TypeError|at textReport/);
});

test("overlapping directory entries are ambiguous for the actual manifest", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: npm
    directories: ["/packages/*"]
    ${DAILY}
  - package-ecosystem: npm
    directory: /packages/app
    ${DAILY}
`,
    "packages/app/package.json": "{}\n",
  });
  assert.equal(run(root).report.manifests[0].status, "AMBIGUOUS");
});

test("Containerfile cannot be covered by an unrelated ecosystem", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: github-actions
    directory: /image
    ${DAILY}
`,
    "image/Containerfile": "FROM alpine:3.22\n",
  });
  const item = run(root).report.manifests[0];
  assert.equal(item.expected_ecosystem, "docker");
  assert.equal(item.status, "UNCOVERED");
});

test("an exact reviewed manifest exception succeeds", () => {
  const root = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "app/package.json": "{}\n",
  });
  const baseline = trustedPolicy({
    ".github/dependabot-manifest-exceptions.yml": `version: 1
manifest-exceptions:
  - manifest: app/package.json
    ecosystem: npm
    reason: Upstream registry access is temporarily unavailable.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "2026-09-02"
`,
  });
  assert.equal(
    run(root, "coverage", ["--trusted-policy-root", baseline]).report.manifests[0].status,
    "EXCEPTED"
  );
});

for (const [name, manifest, ecosystem] of [
  ["wrong exception path", "other/package.json", "npm"],
  ["wrong exception ecosystem", "app/package.json", "composer"],
]) {
  test(name, () => {
    const root = repository({
      ".github/dependabot.yml": "version: 2\nupdates: []\n",
      ".github/dependabot-manifest-exceptions.yml": `version: 1
manifest-exceptions:
  - manifest: "${manifest}"
    ecosystem: ${ecosystem}
    reason: This deliberately mismatched record must not suppress coverage.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "2026-09-02"
`,
      "app/package.json": "{}\n",
    });
    assert.equal(run(root).report.manifests[0].status, "UNCOVERED");
  });
}

test("wildcard suppression and non-normalized paths are rejected", () => {
  for (const manifest of ["*/package.json", "app/../package.json"]) {
    const root = repository({
      ".github/dependabot.yml": "version: 2\nupdates: []\n",
      ".github/dependabot-manifest-exceptions.yml": `version: 1
manifest-exceptions:
  - manifest: "${manifest}"
    ecosystem: npm
    reason: This broad record is intentionally invalid for regression proof.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "2026-09-02"
`,
    });
    assert.equal(run(root).report.diagnostics[0].code, "PATH_ERROR");
  }
});

test("no-applicable-manifest cannot hide a discovered manifest", () => {
  const root = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "package.json": "{}\n",
  });
  const baseline = trustedPolicy({
    ".github/dependabot-manifest-exceptions.yml": `version: 1
no-applicable-manifest:
  reason: This repository is asserted to contain no dependency manifests.
  reviewed-by: "@SecPal/maintainers"
  reviewed-on: "2026-09-02"
`,
  });
  assert.ok(
    run(root, "coverage", ["--trusted-policy-root", baseline]).report.diagnostics.some(
      (item) => item.code === "INVALID_NO_APPLICABLE_MANIFEST_EXCEPTION"
    )
  );
});

test("no-applicable-manifest succeeds only when discovery proves absence", () => {
  const root = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "README.md": "# Information only\n",
  });
  const baseline = trustedPolicy({
    ".github/dependabot-manifest-exceptions.yml": `version: 1
no-applicable-manifest:
  reason: This information-only repository has no applicable manifests.
  reviewed-by: "@SecPal/maintainers"
  reviewed-on: "2026-09-02"
`,
  });
  assert.equal(run(root, "coverage", ["--trusted-policy-root", baseline]).report.status, "PASS");
});

test("untracked exception input cannot affect the result", () => {
  const root = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "package.json": "{}\n",
  });
  writeFileSync(
    path.join(root, ".github/dependabot-manifest-exceptions.yml"),
    `version: 1
manifest-exceptions:
  - manifest: package.json
    ecosystem: npm
    reason: This untracked record must never become review authority.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "2026-09-02"
`
  );
  assert.equal(run(root).report.diagnostics[0].code, "UNTRACKED_POLICY_INPUT");
});

test("unknown manifest candidates and stale knowledge fail closed", () => {
  const root = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "dependencies.future": "future-package == 1\n",
    "dependencies.notspdx.json": "{}\n",
    "dependencies.spdx.json": "{}\n",
    "dependencies.txt": "dependency inventory without a requirement record\n",
    "dependencies.yaml": "inventory: []\n",
    "dependency-manifest.future": "future-package == 1\n",
  });
  const candidates = run(root).report.diagnostics.filter(
    (item) => item.code === "UNCLASSIFIED_MANIFEST_CANDIDATE"
  );
  assert.deepEqual(
    candidates.map((item) => item.manifest_path),
    [
      "dependencies.future",
      "dependencies.notspdx.json",
      "dependencies.spdx.json",
      "dependencies.txt",
      "dependencies.yaml",
      "dependency-manifest.future",
    ]
  );
  const day = 86_400_000;
  const afterExpiry = new Date(Date.parse(catalogExpiryDate) + day).toISOString().slice(0, 10);
  const beforeReview = new Date(Date.parse(catalogReviewDate) - day).toISOString().slice(0, 10);
  const stale = run(root, "coverage", ["--as-of", afterExpiry]);
  assert.ok(stale.report.diagnostics.some((item) => item.code === "CATALOG_STALE"));
  const premature = run(root, "coverage", ["--as-of", beforeReview]);
  assert.ok(premature.report.diagnostics.some((item) => item.code === "CATALOG_NOT_YET_REVIEWED"));
});

test("known SPDX dependency inventory is not a manifest candidate", () => {
  const inventoryDocument = {
    SPDXID: "SPDXRef-DOCUMENT",
    creationInfo: { created: "2026-09-02T00:00:00Z", creators: ["Tool: fixture"] },
    dataLicense: "CC0-1.0",
    documentNamespace: "https://spdx.example.test/documents/dependencies",
    name: "Dependency inventory",
    packages: [
      {
        SPDXID: "SPDXRef-Package-example",
        downloadLocation: "NOASSERTION",
        name: "example",
      },
    ],
    relationships: [
      {
        relatedSpdxElement: "SPDXRef-Package-example",
        relationshipType: "DESCRIBES",
        spdxElementId: "SPDXRef-DOCUMENT",
      },
    ],
    spdxVersion: "SPDX-2.3",
  };
  const inventory = `${JSON.stringify(inventoryDocument)}\n`;
  const root = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "dependencies.spdx.json": inventory,
  });
  const { report } = run(root);
  assert.equal(report.status, "PASS");
  assert.deepEqual(report.manifests, []);
  assert.deepEqual(report.diagnostics, []);

  const uppercase = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "dependencies.SPDX.json": inventory,
  });
  assert.equal(run(uppercase).report.diagnostics[0].code, "UNCLASSIFIED_MANIFEST_CANDIDATE");

  for (const mutate of [
    (document) => delete document.name,
    (document) => (document.creationInfo = {}),
    (document) => delete document.creationInfo.created,
    (document) => (document.creationInfo.created = "2026-02-30T00:00:00Z"),
    (document) => delete document.creationInfo.creators,
    (document) => (document.creationInfo.creators = [" "]),
    (document) => (document.packages = [{}]),
    (document) => delete document.packages[0].downloadLocation,
    (document) => (document.relationships = [{}]),
  ]) {
    const malformedDocument = structuredClone(inventoryDocument);
    mutate(malformedDocument);
    const malformed = repository({
      ".github/dependabot.yml": "version: 2\nupdates: []\n",
      "dependencies.spdx.json": `${JSON.stringify(malformedDocument)}\n`,
    });
    assert.equal(run(malformed).report.diagnostics[0].code, "UNCLASSIFIED_MANIFEST_CANDIDATE");
  }
});

test("tracked manifest symlinks fail closed", () => {
  const root = mkdtempSync(path.join(fixtures, "repo-"));
  execFileSync("git", ["init", "--quiet", root]);
  mkdirSync(path.join(root, ".github"), { recursive: true });
  writeFileSync(path.join(root, ".github/dependabot.yml"), "version: 2\nupdates: []\n");
  writeFileSync(path.join(root, "real.json"), "{}\n");
  symlinkSync("real.json", path.join(root, "package.json"));
  execFileSync("git", ["-C", root, "add", "."]);
  assert.equal(run(root).report.diagnostics[0].code, "UNSAFE_SYMLINK");
});

test("coverage and cadence are independent assertions", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: npm
    directory: /
    schedule:
      interval: weekly
      time: "04:00"
      timezone: Europe/Berlin
`,
    "package.json": "{}\n",
  });
  assert.equal(run(root, "coverage").report.status, "PASS");
  assert.equal(run(root, "cadence").report.diagnostics[0].code, "CADENCE_POLICY_MISMATCH");
});

test("equivalent input produces byte-stable JSON", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: npm
    directory: /
    ${DAILY}
`,
    "package.json": "{}\n",
  });
  const first = run(root).report;
  const second = run(root).report;
  assert.equal(JSON.stringify(first), JSON.stringify(second));
});

test("known supported manifests never disappear from discovery", () => {
  for (const [manifest, content, ecosystem] of [
    ["rust/Cargo.toml", "[package]\nname='example'\nversion='1.0.0'\n", "cargo"],
    ["go/go.mod", "module example.test/project\n\ngo 1.24\n", "gomod"],
    ["ruby/Gemfile", "source 'https://rubygems.org'\n", "bundler"],
    ["java/pom.xml", "<project/>\n", "maven"],
    ["python/constraints.txt", "requests==2.32.5\n", "pip"],
  ]) {
    const root = repository({
      ".github/dependabot.yml": "version: 2\nupdates: []\n",
      [manifest]: content,
    });
    const { report } = run(root);
    assert.equal(report.manifests.length, 1, manifest);
    assert.equal(report.manifests[0].expected_ecosystem, ecosystem, manifest);
    assert.equal(report.manifests[0].status, "UNCOVERED", manifest);
  }
});

test("tracked projects in generic build and vendor directories remain visible", () => {
  const root = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "build/package.json": "{}\n",
    "vendor/package.json": "{}\n",
  });
  const { report } = run(root);
  assert.deepEqual(
    report.manifests.map((item) => item.manifest_path),
    ["build/package.json", "vendor/package.json"]
  );
  assert.ok(report.manifests.every((item) => item.status === "UNCOVERED"));
});

test("subject-authored review metadata cannot authorize its own exception", () => {
  const root = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    ".github/dependabot-manifest-exceptions.yml": `version: 1
manifest-exceptions:
  - manifest: app/package.json
    ecosystem: npm
    reason: This self-declared exception has no protected-history authority.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "2026-09-02"
`,
    "app/package.json": "{}\n",
  });
  const { report } = run(root);
  assert.equal(report.manifests[0].status, "UNCOVERED");
  assert.ok(report.diagnostics.some((item) => item.code === "UNTRUSTED_POLICY_INPUT"));
});

test("unused policy can be staged for protected-history review", () => {
  const root = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    ".github/dependabot-manifest-exceptions.yml": `version: 1
manifest-exceptions:
  - manifest: future/package.json
    ecosystem: npm
    reason: This exact policy is staged before the future manifest exists.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "2026-09-02"
`,
  });
  assert.equal(run(root).report.status, "PASS");
});

test("protected-history exception authority is accepted exactly", () => {
  const root = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "app/package.json": "{}\n",
  });
  const baseline = trustedPolicy({
    ".github/dependabot-manifest-exceptions.yml": `version: 1
manifest-exceptions:
  - manifest: app/package.json
    ecosystem: npm
    reason: Protected history records this exact temporary exception.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "2026-09-02"
`,
  });
  const { report } = run(root, "coverage", ["--trusted-policy-root", baseline]);
  assert.equal(report.manifests[0].status, "EXCEPTED");
});

test("review and catalog dates are real and not in the future", () => {
  for (const reviewedOn of ["2026-99-99", "2099-12-31"]) {
    const root = repository({
      ".github/dependabot.yml": "version: 2\nupdates: []\n",
      "app/package.json": "{}\n",
    });
    const baseline = trustedPolicy({
      ".github/dependabot-manifest-exceptions.yml": `version: 1
manifest-exceptions:
  - manifest: app/package.json
    ecosystem: npm
    reason: Invalid review dates must not become trusted policy evidence.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "${reviewedOn}"
`,
    });
    assert.equal(
      run(root, "coverage", ["--trusted-policy-root", baseline]).report.diagnostics[0].code,
      "SCHEMA_ERROR"
    );
  }
});

test("target-branch is equivalent only when it names the trusted default branch", () => {
  for (const [target, expected] of [
    [null, "PASS"],
    ["main", "PASS"],
    ["release", "FAIL"],
  ]) {
    const targetLine = target ? `    target-branch: ${target}\n` : "";
    const root = repository({
      ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: npm
    directory: /
${targetLine}    ${DAILY}
`,
      "package.json": "{}\n",
    });
    assert.equal(
      run(root, "coverage", ["--default-branch", "main"]).report.status,
      expected,
      String(target)
    );
  }
});

test("exclude-paths follow Dependabot file and directory semantics", () => {
  for (const [pattern, manifest, directory, extraFiles = {}] of [
    [".github/workflows", ".github/workflows/quality.yml", "/"],
    ["package.json", "package.json", "/"],
    ["*.json", "packages/app/package.json", "/packages/app"],
    [
      "packages/**",
      "packages/deep/app/package.json",
      "/",
      { "package.json": '{"workspaces":["packages/**"]}\n' },
    ],
  ]) {
    const root = repository({
      ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: ${manifest.includes("workflows") ? "github-actions" : "npm"}
    directory: ${directory}
    exclude-paths: ["${pattern}"]
    ${DAILY}
`,
      [manifest]: manifest.endsWith("package.json") ? "{}\n" : "jobs: {}\n",
      ...extraFiles,
    });
    const { report } = run(root);
    const item = report.manifests.find((candidate) => candidate.manifest_path === manifest);
    assert.equal(item.status, "UNCOVERED", pattern);
    assert.match(item.reason, /excludes this manifest/);
  }
});

test("npm workspace members inherit the configured workspace root", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: npm
    directory: /
    ${DAILY}
`,
    "package.json": '{"workspaces":["packages/*"]}\n',
    "packages/app/package.json": '{"name":"app"}\n',
  });
  const { report } = run(root);
  assert.equal(report.status, "PASS");
  assert.ok(report.manifests.every((item) => item.coverage_directory === "/"));
});

test("npm workspace globs match complete relative paths at exact depth", () => {
  for (const [workspace, directMember, deepNonMember] of [
    ["*", "a/package.json", "a/b/package.json"],
    ["packages/*", "packages/app/package.json", "packages/deep/app/package.json"],
  ]) {
    const root = repository({
      ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: npm
    directory: /
    ${DAILY}
`,
      "package.json": `${JSON.stringify({ workspaces: [workspace] })}\n`,
      [directMember]: '{"name":"direct"}\n',
      [deepNonMember]: '{"name":"deep"}\n',
    });
    const { report } = run(root);
    const manifests = Object.fromEntries(
      report.manifests.map((manifest) => [manifest.manifest_path, manifest])
    );
    assert.equal(manifests[directMember].coverage_directory, "/", workspace);
    assert.equal(manifests[directMember].status, "COVERED", workspace);
    assert.equal(
      manifests[deepNonMember].coverage_directory,
      `/${path.posix.dirname(deepNonMember)}`,
      workspace
    );
    assert.equal(manifests[deepNonMember].status, "UNCOVERED", workspace);
  }
});

test("Gradle covers declared standard build files from the updater root", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: gradle
    directory: /mobile
    ${DAILY}
`,
    "mobile/settings.gradle": `include(':app'); rootProject.name = 'mobile'; include(':extra')
if (true) include(':conditional')
if (true) { include(':inline') }
include(
    ':plugins:conventions',
)
include ':bridge' ; println('literal member')
project(':bridge').projectDir = new File('./modules/bridge/')
include 'chrome-trace'
project(':chrome-trace').projectDir = new File(rootDir, 'subprojects/chrome-trace')
include "beam-examples-java"
project(":beam-examples-java").dir = file("examples/java")
apply from: 'generated.settings.gradle'
`,
    "mobile/build.gradle": "",
    "mobile/app/build.gradle": `apply from: 'generated.build.gradle'
apply from: 'gradle/app-dependencies.gradle'
`,
    "mobile/app/generated.build.gradle": "dependencies {}\n",
    "mobile/app/gradle/app-dependencies.gradle": "dependencies {}\n",
    "mobile/conditional/build.gradle": "",
    "mobile/examples/java/build.gradle": "",
    "mobile/extra/build.gradle": "",
    "mobile/inline/build.gradle": "",
    "mobile/plugins/conventions/build.gradle": "",
    "mobile/modules/bridge/build.gradle": "",
    "mobile/subprojects/chrome-trace/build.gradle": "",
  });
  const { code, report } = run(root);
  assert.equal(code, 0, JSON.stringify(report.diagnostics));
  assert.deepEqual(
    report.manifests.map(({ manifest_path, coverage_directory }) => [
      manifest_path,
      coverage_directory,
    ]),
    [
      ["mobile/app/build.gradle", "/mobile"],
      ["mobile/build.gradle", "/mobile"],
      ["mobile/conditional/build.gradle", "/mobile"],
      ["mobile/examples/java/build.gradle", "/mobile"],
      ["mobile/extra/build.gradle", "/mobile"],
      ["mobile/inline/build.gradle", "/mobile"],
      ["mobile/modules/bridge/build.gradle", "/mobile"],
      ["mobile/plugins/conventions/build.gradle", "/mobile"],
      ["mobile/subprojects/chrome-trace/build.gradle", "/mobile"],
    ]
  );
});

test("Gradle does not absorb independent builds, comments, or unsupported remaps", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: gradle
    directory: /mobile
    exclude-paths: ["app/build.gradle.kts"]
    ${DAILY}
`,
    "mobile/settings.gradle.kts": `// include(":commented")
/*
include(":block")
*/
val example = """
include(":quoted")
"""
def slashy = /
include(":slashy")
/
include(":app", ":mixed", ":nested:leaf", ":dynamic", ":legacy")
include ":attached"; println("the pinned fetcher keeps the semicolon in the name")
rootProject.name = "mobile"; project(":dynamic").projectDir = file(projectLocation)
project(":legacy").dir = file(projectLocation)
`,
    "mobile/build.gradle.kts": "",
    "mobile/app/build.gradle.kts": "",
    "mobile/mixed/build.gradle": "",
    "mobile/commented/build.gradle.kts": "",
    "mobile/block/build.gradle.kts": "",
    "mobile/quoted/build.gradle.kts": "",
    "mobile/slashy/build.gradle.kts": "",
    "mobile/dynamic/build.gradle.kts": "",
    "mobile/legacy/build.gradle.kts": "",
    "mobile/attached/build.gradle.kts": "",
    "mobile/nested/settings.gradle.kts": 'include(":leaf")\n',
    "mobile/nested/build.gradle.kts": "",
    "mobile/nested/leaf/build.gradle.kts": "",
    "sibling/build.gradle.kts": "",
  });
  const { code, report } = run(root);
  assert.equal(code, 1);
  const manifests = Object.fromEntries(report.manifests.map((row) => [row.manifest_path, row]));
  for (const dir of [
    "mixed",
    "commented",
    "block",
    "quoted",
    "slashy",
    "dynamic",
    "legacy",
    "attached",
  ]) {
    const file = dir === "mixed" ? "build.gradle" : "build.gradle.kts";
    assert.equal(manifests[`mobile/${dir}/${file}`].coverage_directory, `/mobile/${dir}`);
  }
  for (const [file, directory] of [
    ["mobile/app/build.gradle.kts", "/mobile"],
    ["mobile/nested/build.gradle.kts", "/mobile/nested"],
    ["mobile/nested/leaf/build.gradle.kts", "/mobile/nested"],
    ["sibling/build.gradle.kts", "/sibling"],
  ]) {
    assert.equal(manifests[file].coverage_directory, directory);
    assert.equal(manifests[file].status, "UNCOVERED");
  }
});

test("Gradle dependency scripts with unresolved ownership remain candidates", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: gradle
    directory: /mobile
    ${DAILY}
`,
    "mobile/build.gradle": `apply from: 'versions/android-dependencies.gradle'
apply from: 'dependencies/versions'
apply from: 'versions/extra-dependencies'
apply from: 'android-dependencies.extra.gradle'
`,
    "mobile/versions/android-dependencies.gradle": "dependencies {}\n",
    "mobile/dependencies/versions": "dependencies {}\n",
    "mobile/dependencies/README.md": "# Dependency management\n",
    "mobile/android-dependencies.extra.gradle": "dependencies {}\n",
    "mobile/versions/extra-dependencies": "dependencies {}\n",
  });
  const { code, report } = run(root);
  assert.equal(code, 1);
  assert.deepEqual(
    report.diagnostics
      .filter(({ code }) => code === "UNCLASSIFIED_MANIFEST_CANDIDATE")
      .map(({ manifest_path }) => manifest_path),
    [
      "mobile/dependencies/versions",
      "mobile/versions/android-dependencies.gradle",
      "mobile/versions/extra-dependencies",
    ]
  );
});

test("Gradle does not infer a build dialect from an excluded settings-only member", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: gradle
    directory: /mobile
    exclude-paths: ["first/**"]
    ${DAILY}
`,
    "mobile/settings.gradle": "include ':first', ':second', ':third'\n",
    "mobile/first/build.gradle": "",
    "mobile/second/build.gradle.kts": "",
    "mobile/third/build.gradle": "",
  });
  const { code, report } = run(root);
  assert.equal(code, 1);
  assert.ok(report.manifests.every(({ status }) => status === "UNCOVERED"));
});

test("Gradle does not inherit coverage through excluded settings", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: gradle
    directory: /mobile
    exclude-paths: ["settings.gradle"]
    ${DAILY}
`,
    "mobile/settings.gradle": "include ':app'\n",
    "mobile/build.gradle": "",
    "mobile/app/build.gradle": "",
  });
  const { code, report } = run(root);
  assert.equal(code, 1);
  assert.deepEqual(
    report.manifests.map(({ manifest_path, status }) => [manifest_path, status]),
    [
      ["mobile/app/build.gradle", "UNCOVERED"],
      ["mobile/build.gradle", "COVERED"],
    ]
  );
});

test("Gradle settings-only coverage requires an unambiguous standard build filename", () => {
  const files = {
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: gradle
    directory: /mobile
    ${DAILY}
`,
    "mobile/settings.gradle.kts": 'include(":app", ":library")\n',
    "mobile/app/build.gradle.kts": "",
    "mobile/library/build.gradle.kts": "",
  };
  const { code, report } = run(repository(files));
  assert.equal(code, 0, JSON.stringify(report.diagnostics));
  assert.equal(report.manifests.length, 2);
  assert.ok(report.manifests.every(({ coverage_directory }) => coverage_directory === "/mobile"));

  const ambiguous = run(repository({ ...files, "mobile/app/build.gradle": "" }));
  assert.equal(ambiguous.code, 1);
  assert.ok(
    ambiguous.report.diagnostics.some(
      ({ code, manifest_path }) =>
        code === "AMBIGUOUS_MANIFEST_CLASSIFICATION" &&
        manifest_path === "mobile/app/build.gradle.kts"
    )
  );
});

test("Cargo workspace members inherit only their declared workspace root", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: cargo
    directory: /
    ${DAILY}
`,
    "Cargo.toml": `[workspace]
members = ["crates/*"]
exclude = ["crates/excluded"]
`,
    "crates/app/Cargo.toml": "[package]\nname='app'\nversion='1.0.0'\n",
    "crates/excluded/Cargo.toml": "[package]\nname='excluded'\nversion='1.0.0'\n",
    "other/nested/Cargo.toml": "[package]\nname='other'\nversion='1.0.0'\n",
  });
  const { report } = run(root);
  const manifests = Object.fromEntries(
    report.manifests.map((manifest) => [manifest.manifest_path, manifest])
  );
  assert.equal(manifests["crates/app/Cargo.toml"].coverage_directory, "/");
  assert.equal(manifests["crates/app/Cargo.toml"].status, "COVERED");
  assert.equal(manifests["crates/excluded/Cargo.toml"].coverage_directory, "/crates/excluded");
  assert.equal(manifests["crates/excluded/Cargo.toml"].status, "UNCOVERED");
  assert.equal(manifests["other/nested/Cargo.toml"].coverage_directory, "/other/nested");
  assert.equal(manifests["other/nested/Cargo.toml"].status, "UNCOVERED");
});

test("Cargo workspace ownership supports nested roots and explicit workspace paths", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: cargo
    directory: /apps
    ${DAILY}
`,
    "apps/Cargo.toml": `[workspace]
members = ["crates/*"]
`,
    "apps/crates/member/Cargo.toml": "[package]\nname='member'\nversion='1.0.0'\n",
    "apps/explicit/Cargo.toml": "[package]\nname='explicit'\nversion='1.0.0'\nworkspace='..'\n",
    "apps/other/Cargo.toml": "[package]\nname='other'\nversion='1.0.0'\n",
  });
  const { report } = run(root);
  const manifests = Object.fromEntries(
    report.manifests.map((manifest) => [manifest.manifest_path, manifest])
  );
  assert.equal(manifests["apps/crates/member/Cargo.toml"].coverage_directory, "/apps");
  assert.equal(manifests["apps/explicit/Cargo.toml"].coverage_directory, "/apps");
  assert.equal(manifests["apps/other/Cargo.toml"].coverage_directory, "/apps/other");
  assert.equal(manifests["apps/other/Cargo.toml"].status, "UNCOVERED");
});

test("ordinary generic data files are not manifest candidates", () => {
  const root = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "build.yaml": "steps: []\n",
    "modules.toml": "title='documentation'\n",
    "packages.json": "[]\n",
  });
  assert.equal(run(root).report.status, "PASS");
});

test("Terraform and OpenTofu ownership is selected once per module", () => {
  const terraform = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: terraform
    directory: /infra
    ${DAILY}
`,
    "infra/main.tf": "terraform {}\n",
    "infra/versions.tf": "terraform {}\n",
  });
  const baseline = trustedPolicy({
    ".github/dependabot-manifest-exceptions.yml": `version: 1
classifications:
  - directory: infra
    ecosystem: terraform
    reason: Protected history assigns this complete module to Terraform.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "2026-09-02"
`,
  });
  const terraformReport = run(terraform, "coverage", ["--trusted-policy-root", baseline]).report;
  assert.equal(terraformReport.status, "PASS");
  assert.ok(terraformReport.manifests.every((item) => item.expected_ecosystem === "terraform"));

  const tofu = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: opentofu
    directory: /infra
    ${DAILY}
`,
    "infra/main.tf": "terraform {}\n",
    "infra/main.tofu": "terraform {}\n",
  });
  assert.equal(run(tofu).report.status, "PASS");

  const ambiguous = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "infra/main.tf": "terraform {}\n",
  });
  assert.ok(
    run(ambiguous).report.diagnostics.some(
      (item) => item.code === "AMBIGUOUS_MANIFEST_CLASSIFICATION"
    )
  );

  const contradictory = run(tofu, "coverage", ["--trusted-policy-root", baseline]).report;
  assert.ok(contradictory.diagnostics.some((item) => item.code === "CONTRADICTORY_CLASSIFICATION"));
});

test("root Terraform modules use the single protected directory slash representation", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: terraform
    directory: /
    ${DAILY}
`,
    "main.tf": "terraform {}\n",
  });
  const baseline = trustedPolicy({
    ".github/dependabot-manifest-exceptions.yml": `version: 1
classifications:
  - directory: /
    ecosystem: terraform
    reason: Protected history assigns the root module to Terraform.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "2026-09-02"
`,
  });
  assert.equal(run(root, "coverage", ["--trusted-policy-root", baseline]).report.status, "PASS");
  assert.ok(
    run(root).report.diagnostics.some(
      (diagnostic) => diagnostic.code === "AMBIGUOUS_MANIFEST_CLASSIFICATION"
    )
  );

  const proposed = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    ".github/dependabot-manifest-exceptions.yml": `version: 1
classifications:
  - directory: /
    ecosystem: terraform
    reason: Subject-only root classification must not become authority.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "2026-09-02"
`,
    "main.tf": "terraform {}\n",
  });
  assert.ok(
    run(proposed).report.diagnostics.some(
      (diagnostic) => diagnostic.code === "UNTRUSTED_POLICY_INPUT"
    )
  );

  for (const alias of [".", ""]) {
    const invalidBaseline = trustedPolicy({
      ".github/dependabot-manifest-exceptions.yml": `version: 1
classifications:
  - directory: "${alias}"
    ecosystem: terraform
    reason: Alternate root representations must remain invalid.
    reviewed-by: "@SecPal/maintainers"
    reviewed-on: "2026-09-02"
`,
    });
    assert.equal(
      run(root, "coverage", ["--trusted-policy-root", invalidBaseline]).report.diagnostics[0].code,
      "PATH_ERROR"
    );
  }
});

test('documented directories ["**/*"] syntax covers nested manifests', () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: npm
    directories: ["**/*"]
    ${DAILY}
`,
    "package.json": "{}\n",
    "packages/app/package.json": "{}\n",
    "packages/deep/app/package.json": "{}\n",
  });
  assert.equal(run(root).report.status, "PASS");
});

test("directory scope globs preserve root anchors and segment depth", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: composer
    directories: ["/lib-*"]
    ${DAILY}
  - package-ecosystem: npm
    directories: ["/packages/*"]
    ${DAILY}
  - package-ecosystem: cargo
    directories: ["/crates/**"]
    ${DAILY}
`,
    "apps/lib-tools/composer.json": "{}\n",
    "crates/one/Cargo.toml": "[package]\nname='one'\nversion='1.0.0'\n",
    "crates/one/nested/Cargo.toml": "[package]\nname='nested'\nversion='1.0.0'\n",
    "lib-app/composer.json": "{}\n",
    "lib-tools/composer.json": "{}\n",
    "nested/lib-app/composer.json": "{}\n",
    "packages/app/package.json": "{}\n",
    "packages/deep/app/package.json": "{}\n",
  });
  const { report } = run(root);
  const status = Object.fromEntries(
    report.manifests.map((manifest) => [manifest.manifest_path, manifest.status])
  );
  assert.equal(status["lib-app/composer.json"], "COVERED");
  assert.equal(status["lib-tools/composer.json"], "COVERED");
  assert.equal(status["nested/lib-app/composer.json"], "UNCOVERED");
  assert.equal(status["apps/lib-tools/composer.json"], "UNCOVERED");
  assert.equal(status["packages/app/package.json"], "COVERED");
  assert.equal(status["packages/deep/app/package.json"], "UNCOVERED");
  assert.equal(status["crates/one/Cargo.toml"], "COVERED");
  assert.equal(status["crates/one/nested/Cargo.toml"], "COVERED");

  const recursive = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: npm
    directories: ["/packages/**"]
    ${DAILY}
`,
    "packages/app/package.json": "{}\n",
    "packages/deep/app/package.json": "{}\n",
  });
  assert.equal(run(recursive).report.status, "PASS");
});

test("secure readers bind validation and reads to one file descriptor", () => {
  const source = readFileSync(VALIDATOR, "utf8");
  assert.match(source, /constants\.O_RDONLY \| constants\.O_NOFOLLOW \| constants\.O_NONBLOCK/);
  assert.match(source, /fstatSync\(descriptor\)/);
  assert.match(source, /readSync\(descriptor,/);
  assert.doesNotMatch(source, /readFileSync\(absolute/);

  const optional = repository({ README: "no Dependabot configuration\n" });
  assert.equal(run(optional).report.status, "PASS");

  const missingPolicy = path.join(optional, "missing-policy.json");
  assert.equal(
    run(optional, "coverage", ["--policy", missingPolicy]).report.diagnostics[0].code,
    "POLICY_ERROR"
  );

  const symlinked = repository({
    ".github/dependabot-source.yml": "version: 2\nupdates: []\n",
  });
  symlinkSync("dependabot-source.yml", path.join(symlinked, ".github/dependabot.yml"));
  execFileSync("git", ["-C", symlinked, "add", ".github/dependabot.yml"]);
  assert.equal(run(symlinked).report.diagnostics[0].code, "FILE_ERROR");

  const nonRegular = repository({
    ".github/dependabot.yml/placeholder": "tracked directory entry\n",
  });
  assert.equal(run(nonRegular).report.diagnostics[0].code, "FILE_ERROR");

  const oversizedYaml = repository({
    ".github/dependabot.yml": `#${"x".repeat(1024 * 1024)}\n`,
  });
  assert.equal(run(oversizedYaml).report.diagnostics[0].code, "FILE_ERROR");

  const oversizedTrackedText = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "package.json": `{"padding":"${"x".repeat(2 * 1024 * 1024)}"}\n`,
  });
  assert.equal(run(oversizedTrackedText).report.diagnostics[0].code, "FILE_ERROR");
});

test("secure tracked reads retain content-qualified discovery", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: docker
    directory: /deploy
    ${DAILY}
  - package-ecosystem: pip
    directory: /python
    ${DAILY}
`,
    "deploy/config.yaml": "title: ordinary data\n",
    "deploy/deployment.yaml": "apiVersion: apps/v1\nkind: Deployment\n",
    "python/constraints.txt": "requests==2.32.5\n",
  });
  const { report } = run(root);
  assert.equal(report.status, "PASS");
  assert.deepEqual(
    report.manifests.map((manifest) => manifest.manifest_path),
    ["deploy/deployment.yaml", "python/constraints.txt"]
  );
});

test("generic pip text requires at least one dependency record", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: pip
    directory: /python
    ${DAILY}
`,
    "python/blank.txt": "\n",
    "python/comments.txt": "# documentation only\n",
    "python/options.in": "--index-url https://example.test/simple\n",
    "python/dependencies.txt":
      "# application dependency\n--index-url https://example.test/simple\nrequests==2.32.5\n",
    "python/constraints.txt": "urllib3>=2.5.0\n",
  });
  const { report } = run(root);
  assert.deepEqual(
    report.manifests.map((manifest) => manifest.manifest_path),
    ["python/constraints.txt", "python/dependencies.txt"]
  );
});

test("multi-ecosystem entries require non-empty patterns", () => {
  const root = repository({
    ".github/dependabot.yml": `version: 2
multi-ecosystem-groups:
  infrastructure:
    schedule:
      interval: daily
      time: "04:00"
      timezone: Europe/Berlin
updates:
  - package-ecosystem: docker
    directory: /
    multi-ecosystem-group: infrastructure
`,
    Dockerfile: "FROM alpine:3.22\n",
  });
  assert.equal(run(root).report.diagnostics[0].code, "CONFIG_SCHEMA_ERROR");
});

test("catalog discovery dispositions and rule provenance are complete", () => {
  const original = JSON.parse(readFileSync(CATALOG, "utf8"));
  for (const mutate of [
    (policy) => delete policy.discovery_dispositions[policy.supported_config_ecosystems[0]],
    (policy) => delete policy.manifest_rules[0].source_paths,
    (policy) => delete policy.non_manifest_rules[0].content_kind,
    (policy) => (policy.non_manifest_rules[0].candidate_rule = "missing-candidate-rule"),
    (policy) => (policy.non_manifest_rules[0].case_insensitive = "false"),
    (policy) => delete policy.behavior_provenance.cargo_workspace,
    (policy) => (policy.reviewed_on = "2026-99-99"),
  ]) {
    const policy = structuredClone(original);
    mutate(policy);
    const root = repository({
      ".github/dependabot.yml": "version: 2\nupdates: []\n",
      "policy.json": `${JSON.stringify(policy)}\n`,
    });
    assert.equal(
      run(root, "coverage", ["--policy", path.join(root, "policy.json")]).report.diagnostics[0]
        .code,
      "POLICY_ERROR"
    );
  }

  const malformedNonManifestRule = structuredClone(original);
  delete malformedNonManifestRule.non_manifest_rules[0].content_kind;
  const malformedRoot = repository({
    ".github/dependabot.yml": "version: 2\nupdates: []\n",
    "policy.json": `${JSON.stringify(malformedNonManifestRule)}\n`,
  });
  const diagnostic = run(malformedRoot, "coverage", [
    "--policy",
    path.join(malformedRoot, "policy.json"),
  ]).report.diagnostics[0];
  assert.equal(diagnostic.code, "POLICY_ERROR");
  assert.match(diagnostic.reason, /policy\.non_manifest_rules/);
  assert.doesNotMatch(diagnostic.reason, /non-manifest_rules/);
});

for (const [name, schedule, status] of [
  [
    "daily 04:00 Europe/Berlin",
    { interval: "daily", time: "04:00", timezone: "Europe/Berlin" },
    "PASS",
  ],
  ["weekly", { interval: "weekly", time: "04:00", timezone: "Europe/Berlin" }, "FAIL"],
  ["wrong time", { interval: "daily", time: "05:00", timezone: "Europe/Berlin" }, "FAIL"],
  ["wrong timezone", { interval: "daily", time: "04:00", timezone: "UTC" }, "FAIL"],
]) {
  test(`cadence: ${name}`, () => {
    const root = repository({
      ".github/dependabot.yml": `version: 2
updates:
  - package-ecosystem: npm
    directory: /
    schedule:
      interval: ${schedule.interval}
      time: "${schedule.time}"
      timezone: ${schedule.timezone}
`,
    });
    assert.equal(run(root, "cadence").report.status, status);
  });
}
