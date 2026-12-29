import json

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

import config
import demo
from config import merge_config
from conftest import ROOT, START
from report import build_report


@pytest.fixture
def show(monkeypatch, tmp_path):
    path = tmp_path / "report.json"
    monkeypatch.setattr(config, "REPORT_FILE", path)
    monkeypatch.setattr("sys.argv", ["dashboard.py"])

    def run(data=None):
        if data is not None:
            path.write_text(json.dumps(data), encoding="utf-8")
        app = AppTest.from_file(
            str(ROOT / "dashboard.py"), default_timeout=30
        ).run()
        assert not app.exception
        return app
    return run


def test_no_report(show):
    assert "analyzer.py" in show().warning[0].value


def test_old_report_format_is_explained(show):
    assert "could not be read" in show([]).error[0].value


def test_failed_scan_never_looks_clean(show):
    app = show(build_report([], [], merge_config(), error="Access denied"))
    assert "scan failed" in app.error[0].value
    assert not app.success
    assert not app.metric


def test_clean_scan(show):
    assert show(build_report([], [], merge_config())).success


def test_incidents(show):
    failures, successes = demo.demo_events(START)
    alerts = demo.detect(failures, successes)
    app = show(build_report(failures, alerts, merge_config()))
    assert app.metric[0].value == "1"
    assert len(app.dataframe[0].value) == len(alerts)


def test_csv_does_not_contain_formulas(show):
    show()
    import dashboard
    csv = dashboard.safe_csv(pd.DataFrame({"Account": ["=1+1", "admin"]}))
    assert b"'=1+1" in csv
