"""
Tests for validate_cve_id() plausibility checks.

"Now" is pinned to 2026-12-23 so the current-year cap (month * 25,000)
is predictable.
"""

from datetime import datetime, timezone
from unittest.mock import patch

import pytest

import src.config as config_module
from src.config import validate_cve_id


class _FixedDatetime(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime(2026, 12, 23, 12, 0, tzinfo=tz or timezone.utc)


@pytest.fixture(autouse=True)
def pinned_now():
    with patch.object(config_module, "datetime", _FixedDatetime):
        yield


class TestEmbeddedYearCheck:
    @pytest.mark.parametrize(
        "cve_id",
        [
            # Real 2026 IDs rejected by the old check (seen in the Dec 23 hunt)
            "CVE-2026-120243",
            "CVE-2026-120244",
            "CVE-2026-120247",
            # Other in-range IDs that happen to contain a year
            "CVE-2026-102025",
            "CVE-2026-142026",
            "CVE-2025-62024",
        ],
    )
    def test_in_range_ids_containing_a_year_are_valid(self, cve_id):
        assert validate_cve_id(cve_id) == (True, "")

    def test_junk_id_still_rejected_by_year_cap(self):
        """The check's original example is still rejected, by the 2025 cap."""
        valid, reason = validate_cve_id("CVE-2025-412026")
        assert valid is False
        assert "exceeds plausible maximum" in reason

    def test_junk_id_over_current_year_cap_still_rejected(self):
        valid, reason = validate_cve_id("CVE-2026-3272025")
        assert valid is False
        assert "implausibly high" in reason

    def test_embedded_year_still_rejected_for_years_without_a_cap(self):
        """2024 and earlier have no ID cap, so the pattern check still applies."""
        valid, reason = validate_cve_id("CVE-2023-412026")
        assert valid is False
        assert "embedded year 2026" in reason

    def test_year_prefix_is_not_embedded(self):
        assert validate_cve_id("CVE-2023-202401") == (True, "")


class TestOtherChecksUnchanged:
    def test_normal_id(self):
        assert validate_cve_id("CVE-2026-12345") == (True, "")

    def test_future_year(self):
        assert validate_cve_id("CVE-2027-12345")[0] is False

    def test_all_same_digit(self):
        assert validate_cve_id("CVE-2026-99999")[0] is False

    def test_all_zeros(self):
        assert validate_cve_id("CVE-2026-00000")[0] is False

    def test_current_year_cap(self):
        # December: 12 * 25,000 = 300,000
        assert validate_cve_id("CVE-2026-300000") == (True, "")
        assert validate_cve_id("CVE-2026-300001")[0] is False
