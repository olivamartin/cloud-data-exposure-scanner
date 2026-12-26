import json

import pytest

from scanner.__main__ import main


def test_prints_findings_and_writes_reports(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / "export.json"
    path.write_text(json.dumps({"buckets": [{"name": "demo-empty"}]}))
    main([str(path)])
    out = capsys.readouterr().out
    assert "demo-empty:\n" in out
    assert "[HIGH] missing-policy" in out
    assert "Action: " in out
    report = json.loads((tmp_path / "report.json").read_text())
    assert report["buckets"][0]["status"] == "FINDINGS"
    assert sum(report["summary"].values()) == len(report["buckets"][0]["findings"])
    assert "demo-empty" in (tmp_path / "report.html").read_text()


@pytest.mark.parametrize("content", [None, "not json", "[]"])
def test_unusable_file_is_a_clean_error(tmp_path, capsys, content):
    path = tmp_path / "export.json"
    if content is not None:
        path.write_text(content)
    with pytest.raises(SystemExit) as error:
        main([str(path)])
    assert error.value.code == 2
    assert "cannot read" in capsys.readouterr().err
