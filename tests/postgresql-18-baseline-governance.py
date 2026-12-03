#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 SecPal Contributors
# SPDX-License-Identifier: AGPL-3.0-or-later

"""Guard the organization-wide PostgreSQL 18 baseline contract."""

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
PREFLIGHT_PATH = REPOSITORY_ROOT / "scripts/preflight.sh"
QUALITY_WORKFLOW_PATH = REPOSITORY_ROOT / ".github/workflows/quality.yml"


class PostgreSQL18BaselineGovernanceTest(unittest.TestCase):
    def test_canonical_guidance_names_the_postgresql_18_contract(self) -> None:
        adr = (
            REPOSITORY_ROOT
            / "docs/adr/20260824-postgresql-18-canonical-baseline-adr017.md"
        ).read_text(encoding="utf-8")
        normalized_adr = re.sub(r"\s+", " ", adr)

        for requirement in (
            "PostgreSQL 18 is the sole active major",
            "transaction-level advisory locks",
            "row locking",
            "JSONB",
            "UUIDs",
            "relational constraints",
            "transactional integrity",
            "independently qualified infrastructure containers",
            "independent qualification of the container deployment path before Workload Activation",
            "persistent state outside container writable layers",
            "sslmode=verify-full",
            "SCRAM-SHA-256",
            "Runtime application, migration/DDL, backup, and replication authorities are distinct",
            "Future major upgrades start from PostgreSQL 18",
        ):
            self.assertIn(requirement, normalized_adr)

    def test_managed_host_guidance_preserves_qualification_boundaries(self) -> None:
        adr = (
            REPOSITORY_ROOT
            / "docs/adr/20260824-production-host-container-runtime-adr018.md"
        ).read_text(encoding="utf-8")
        normalized_adr = re.sub(r"\s+", " ", adr)
        for requirement in (
            "Fedora CoreOS Stable",
            "rootless Podman with systemd/Quadlet",
            "SELinux Enforcing",
            "Host Enrollment",
            "Workload Activation",
            "Self-hosting does not require Fedora CoreOS",
            "Host qualification is not Managed Production Acceptance",
        ):
            self.assertIn(requirement, normalized_adr)

    def test_active_templates_name_postgresql_18(self) -> None:
        for relative_path in (
            ".github/ISSUE_TEMPLATE/epic.yml",
            ".github/ISSUE_TEMPLATE/sub-issue.yml",
        ):
            content = (REPOSITORY_ROOT / relative_path).read_text(encoding="utf-8")
            self.assertIn("PostgreSQL 18", content, relative_path)

    def test_preflight_enforces_the_governance_test_fail_closed(self) -> None:
        preflight = PREFLIGHT_PATH.read_text(encoding="utf-8")

        self.assertNotRegex(
            preflight,
            r"if \[ -[ef] tests/postgresql-18-baseline-governance\.py \]",
        )
        self.assertEqual(
            1,
            preflight.count("python3 tests/postgresql-18-baseline-governance.py"),
        )
        self.assertEqual(
            2,
            sum(
                line.strip() == "run_postgresql_18_baseline_governance"
                for line in preflight.splitlines()
            ),
        )

    def test_hosted_quality_executes_the_authoritative_preflight_path(self) -> None:
        quality_workflow = QUALITY_WORKFLOW_PATH.read_text(encoding="utf-8")

        self.assertIn(
            "run: ./scripts/preflight.sh --postgresql-baseline-only",
            quality_workflow,
        )

    def test_focused_preflight_fails_when_governance_test_is_absent(self) -> None:
        with tempfile.TemporaryDirectory(prefix="postgresql-baseline-preflight.") as temporary:
            repository = Path(temporary)
            (repository / "scripts").mkdir()
            shutil.copy2(PREFLIGHT_PATH, repository / "scripts/preflight.sh")
            subprocess.run(
                ["git", "init", "--quiet"],
                cwd=repository,
                check=True,
            )

            result = subprocess.run(
                ["bash", "scripts/preflight.sh", "--postgresql-baseline-only"],
                cwd=repository,
                check=False,
                capture_output=True,
                text=True,
            )

        self.assertNotEqual(0, result.returncode)
        self.assertIn(
            "PostgreSQL 18 baseline governance regression test failed",
            result.stderr,
        )


if __name__ == "__main__":
    unittest.main()
