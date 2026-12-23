"""
Tests for keeping hunt runs fast:
- CVEs already recorded as PUBLISHED/REJECTED skip the CVE.org lookup
- Discoveries are validated newest CVE ID first
- Once the network budget runs out, lookups are deferred to the next run
"""

from datetime import datetime, timezone
from unittest.mock import Mock

import pytest

from src.discovery.base import DiscoveryResult
from src.pipeline.orchestrator import PipelineOrchestrator, _cve_sort_key
from src.registry.multi_source_validator import MultiSourceValidator
from src.registry.validator import CVEStatus, ValidationResult
from src.storage import DatabaseManager


def _result(cve_id: str, status: CVEStatus) -> ValidationResult:
    return ValidationResult(
        cve_id=cve_id,
        status=status,
        is_ghost=status in (CVEStatus.RESERVED, CVEStatus.NOT_FOUND),
        registry_source="CVE.ORG",
        validated_at=datetime.now(timezone.utc),
    )


def _discovery(cve_id: str, source: str = "Test Feed") -> DiscoveryResult:
    return DiscoveryResult(
        cve_id=cve_id,
        source_type="rss_feed",
        source_name=source,
        evidence_url=f"https://example.com/{cve_id}",
    )


class _Source:
    def __init__(self, name, results):
        self.name = name
        self.enabled = True
        self._results = results

    def run(self):
        return list(self._results)


@pytest.fixture
def cve_org():
    client = Mock()
    client.validate = Mock(
        side_effect=lambda cve_id, found_in_wild=True: _result(
            cve_id, CVEStatus.NOT_FOUND
        )
    )
    return client


@pytest.fixture
def validator(cve_org):
    local = Mock()
    local.is_available = Mock(return_value=False)
    nvd = Mock()
    nvd.is_available = Mock(return_value=False)
    return MultiSourceValidator(
        cve_org_client=cve_org, local_registry=local, nvd_local=nvd
    )


class TestKnownFinalStatuses:
    def test_known_published_skips_cve_org(self, validator, cve_org):
        validator.load_final_statuses({"CVE-2025-1234": "PUBLISHED"})

        result = validator.validate("cve-2025-1234")

        assert result.status == CVEStatus.PUBLISHED
        assert result.is_ghost is False
        cve_org.validate.assert_not_called()
        assert validator.network_lookups == 0
        assert validator.final_status_hits == 1

    def test_only_final_statuses_are_loaded(self, validator, cve_org):
        loaded = validator.load_final_statuses(
            {
                "CVE-2025-1": "PUBLISHED",
                "CVE-2025-2": "REJECTED",
                "CVE-2025-3": "RESERVED",
                "CVE-2025-4": "NOT_FOUND",
                "CVE-2025-5": "bogus",
            }
        )

        assert loaded == 2
        assert validator.needs_network_lookup("CVE-2025-1") is False
        assert validator.needs_network_lookup("CVE-2025-2") is False
        # Ghost candidates still get checked every run
        assert validator.needs_network_lookup("CVE-2025-3") is True
        assert validator.needs_network_lookup("CVE-2025-4") is True

    def test_cve_org_published_becomes_known_final(self, validator, cve_org):
        cve_org.validate.side_effect = lambda cve_id, found_in_wild=True: _result(
            cve_id, CVEStatus.PUBLISHED
        )

        validator.validate("CVE-2026-100")
        validator.clear_cache()  # even after the 1h cache is gone
        validator.validate("CVE-2026-100")

        assert cve_org.validate.call_count == 1
        assert validator.needs_network_lookup("CVE-2026-100") is False

    def test_database_returns_only_final_statuses(self, tmp_path):
        db = DatabaseManager(tmp_path / "ghost.db")
        db.initialize()
        db.record_discovery(
            _discovery("CVE-2025-1"), _result("CVE-2025-1", CVEStatus.PUBLISHED)
        )
        db.record_discovery(
            _discovery("CVE-2025-2"), _result("CVE-2025-2", CVEStatus.REJECTED)
        )
        db.record_discovery(
            _discovery("CVE-2025-3"), _result("CVE-2025-3", CVEStatus.NOT_FOUND)
        )

        assert db.get_final_registry_statuses() == {
            "CVE-2025-1": "PUBLISHED",
            "CVE-2025-2": "REJECTED",
        }


class TestPipelineOrdering:
    def test_sort_key_puts_newest_first(self):
        ids = ["CVE-2024-99999", "CVE-2026-5", "CVE-2026-120000", "CVE-2025-1"]
        assert sorted(ids, key=_cve_sort_key) == [
            "CVE-2026-120000",
            "CVE-2026-5",
            "CVE-2025-1",
            "CVE-2024-99999",
        ]

    def _orchestrator(self, tmp_path, validator, budget=None):
        db = DatabaseManager(tmp_path / "ghost.db")
        db.initialize()
        orch = PipelineOrchestrator(db, network_budget_seconds=budget)
        orch.multi_source_validator = validator
        return orch, db

    def test_known_published_cves_skip_lookup_in_a_hunt(
        self, tmp_path, validator, cve_org
    ):
        orch, db = self._orchestrator(tmp_path, validator)
        db.record_discovery(
            _discovery("CVE-2024-1"), _result("CVE-2024-1", CVEStatus.PUBLISHED)
        )

        stats = orch.run_full_pipeline(
            [_Source("feed", [_discovery("CVE-2024-1"), _discovery("CVE-2026-7")])]
        )

        looked_up = [c.args[0] for c in cve_org.validate.call_args_list]
        assert looked_up == ["CVE-2026-7"]
        assert stats.network_lookups == 1
        assert stats.known_final_hits == 1
        assert stats.deferred == 0

    def test_budget_defers_lookups_but_not_known_cves(
        self, tmp_path, validator, cve_org
    ):
        orch, db = self._orchestrator(tmp_path, validator, budget=1e-9)
        db.record_discovery(
            _discovery("CVE-2024-1"), _result("CVE-2024-1", CVEStatus.PUBLISHED)
        )

        stats = orch.run_full_pipeline(
            [
                _Source("a", [_discovery("CVE-2024-1"), _discovery("CVE-2026-7")]),
                _Source("b", [_discovery("CVE-2026-8")]),
            ]
        )

        cve_org.validate.assert_not_called()
        assert stats.deferred == 2
        assert stats.deferred_cves == 2
        assert stats.known_final_hits == 1
        assert stats.unique_cves == 3
        # Deferred CVEs aren't recorded, so the next run picks them up as new
        assert db.get_ghost_by_id("CVE-2026-7") is None

    def test_budgeted_hunt_validates_newest_first(self, tmp_path, validator, cve_org):
        orch, _ = self._orchestrator(tmp_path, validator, budget=3600)

        orch.run_full_pipeline(
            [
                _Source("old", [_discovery("CVE-2023-5")]),
                _Source("new", [_discovery("CVE-2026-9"), _discovery("CVE-2025-3")]),
            ]
        )

        looked_up = [c.args[0] for c in cve_org.validate.call_args_list]
        assert looked_up == ["CVE-2026-9", "CVE-2025-3", "CVE-2023-5"]
