import json

import pytest

from scanner.__main__ import main


def test_writes_reports(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "export.json"
    path.write_text(json.dumps({"buckets": [{"name": "demo-empty"}]}))
    logs = tmp_path / "demo.jsonl"
    logs.write_text('{"id": "d1", "message": "DEMO_PASSWORD=made-up-value"}\n')
    main([str(path), str(logs)])
    assert capsys.readouterr().out == "Report written to report.json and report.html\n"
    report = json.loads((tmp_path / "report.json").read_text())
    assert report["buckets"][0]["status"] == "FINDINGS"
    assert len(report["logs"]["findings"]) == 1
    assert sum(report["summary"]["buckets"].values()) == len(report["buckets"][0]["findings"])
    assert report["summary"]["logs"] == {"CRITICAL": 1, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    page = (tmp_path / "report.html").read_text()
    assert "demo-empty" in page
    assert "made-up-value" not in page + json.dumps(report)


@pytest.mark.parametrize("content", [None, "not json", "[]"])
def test_unusable_file_is_a_clean_error(tmp_path, capsys, content):
    path = tmp_path / "export.json"
    if content is not None:
        path.write_text(content)
    with pytest.raises(SystemExit) as error:
        main([str(path), str(path)])
    assert error.value.code == 2
    assert "cannot read" in capsys.readouterr().err
