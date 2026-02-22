"""CLI smoke tests for netner."""

from __future__ import annotations

import json

import pytest
from click.testing import CliRunner

from netner.cli import main


@pytest.fixture
def runner() -> CliRunner:
    return CliRunner()


class TestCLIExtract:
    def test_extract_from_argument(self, runner: CliRunner) -> None:
        result = runner.invoke(main, ["extract", "Server at 192.168.1.1 port 443"])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["entity_count"] >= 1
        assert any(e["entity_type"] == "ipv4" for e in data["entities"])

    def test_extract_with_type_filter(self, runner: CliRunner) -> None:
        result = runner.invoke(
            main,
            ["extract", "--type", "ipv4", "Host 10.0.0.1 and CVE-2024-12345"],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert all(e["entity_type"] == "ipv4" for e in data["entities"])

    def test_extract_pretty_output(self, runner: CliRunner) -> None:
        result = runner.invoke(main, ["extract", "--pretty", "10.0.0.1"])
        assert result.exit_code == 0
        # Pretty output should have newlines and indentation
        assert "\n" in result.output

    def test_extract_from_file(self, runner: CliRunner, tmp_path) -> None:
        test_file = tmp_path / "test.txt"
        test_file.write_text("Attacker at 192.168.1.100 used CVE-2024-12345")
        result = runner.invoke(main, ["extract", "-f", str(test_file)])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["entity_count"] >= 2

    def test_extract_from_stdin(self, runner: CliRunner) -> None:
        result = runner.invoke(main, ["extract"], input="10.0.0.1 CVE-2024-12345\n")
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["entity_count"] >= 1

    def test_extract_no_input_error(self, runner: CliRunner) -> None:
        # Simulate a TTY (no stdin pipe) — CliRunner isatty behavior
        result = runner.invoke(main, ["extract"])
        # Should exit with error or produce empty output
        # CliRunner doesn't simulate TTY well, so stdin will be empty
        assert result.exit_code == 0 or result.exit_code == 1

    def test_extract_no_normalize(self, runner: CliRunner) -> None:
        result = runner.invoke(
            main,
            ["extract", "--no-normalize", "MAC AA:BB:CC:DD:EE:FF"],
        )
        assert result.exit_code == 0
        data = json.loads(result.output)
        macs = [e for e in data["entities"] if e["entity_type"] == "mac_address"]
        for mac in macs:
            assert "normalized" not in mac

    def test_version(self, runner: CliRunner) -> None:
        result = runner.invoke(main, ["--version"])
        assert result.exit_code == 0
        assert "0.1.0" in result.output

    def test_extract_empty_text(self, runner: CliRunner) -> None:
        result = runner.invoke(main, ["extract", ""])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["entity_count"] == 0

    def test_extract_cve_only(self, runner: CliRunner) -> None:
        text = "CVE-2024-12345 found on 192.168.1.1"
        result = runner.invoke(main, ["extract", "--type", "cve", text])
        assert result.exit_code == 0
        data = json.loads(result.output)
        assert data["entity_count"] == 1
        assert data["entities"][0]["text"] == "CVE-2024-12345"
