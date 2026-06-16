import json

from modules import reporter
from modules.reporter import Finding, ScanReport


def test_reporter_counts_and_orders_findings(monkeypatch):
    monkeypatch.setattr(Finding, "_counter", 0)
    report = ScanReport(
        "https://app.example",
        {"supabase_url": "https://abcdefghijklmnopqrst.supabase.co", "project_ref": "abcdefghijklmnopqrst"},
    )
    report.add_finding(
        title="Info finding",
        severity="info",
        category="metadata",
        description="Informational item",
    )
    report.add_finding(
        title="Critical finding",
        severity="critical",
        category="rls",
        description="Critical item",
        evidence="select * from private_table",
    )

    markdown = report.to_markdown()

    assert report.severity_count() == {
        "CRITICAL": 1,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 1,
    }
    assert f"**Tool**: SupaHunt v{reporter.TOOL_VERSION}" in markdown
    assert markdown.index("[CRITICAL] Critical finding") < markdown.index("[INFO] Info finding")
    assert "https://abcdefghijklmnopqrst.supabase.co" in markdown


def test_reporter_json_is_structured(monkeypatch):
    monkeypatch.setattr(Finding, "_counter", 0)
    report = ScanReport("https://app.example")
    finding = report.add_finding(
        title="Readable table",
        severity="high",
        category="rls",
        description="Rows are publicly readable",
        cvss=8.1,
    )
    report.tables_found = [{"name": "profiles", "record_count": 2, "select": True}]

    data = json.loads(report.to_json())

    assert data["target"] == "https://app.example"
    assert data["severity_counts"]["HIGH"] == 1
    assert data["findings"][0]["id"] == finding.id
    assert data["findings"][0]["severity"] == "HIGH"
    assert data["tables"] == [{"name": "profiles", "record_count": 2, "select": True}]
