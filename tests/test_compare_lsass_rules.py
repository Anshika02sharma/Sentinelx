import pytest
from backend import compare_lsass_rules as rules


def test_load_dataset(tmp_path, monkeypatch):
    file = tmp_path / "sample.csv"
    file.write_text(
        "event_id,granted_access\nE001,0x1f3fff\n",
        encoding="utf-8-sig",
    )
    monkeypatch.setattr(rules, "DATA_FILE", file)

    rows = rules.load_dataset()
    assert len(rows) == 1
    assert rows[0]["event_id"] == "E001"


@pytest.mark.parametrize(
    "rule,mask,user,expected",
    [
        ("Rule A", "0x1f3fff", "", True),
        ("Rule A", "0x1010", "", False),
        ("Rule B", "0x1010", "", True),
        ("Rule B", "0x9999", "", False),
        ("Rule C", "0x1410", r"LAB\USER-ADMIN", True),
        ("Rule C", "0x1410", "normal-user", False),
        ("Rule C", "0x1fffff", "", True),
    ],
)
def test_predict_rule(rule, mask, user, expected):
    row = {"granted_access": mask, "user": user}
    assert rules.predict_rule(row, rule) is expected


def test_unknown_rule_raises_error():
    with pytest.raises(ValueError, match="Unknown rule"):
        rules.predict_rule({}, "Rule X")


def test_evaluate_rule_confusion_matrix():
    rows = [
        {"technique_id": "T1003.001", "ground_truth": "true",
         "granted_access": "0x1f3fff"},
        {"technique_id": "T1003.001", "ground_truth": "false",
         "granted_access": "0x1f3fff"},
        {"technique_id": "T1003.001", "ground_truth": "true",
         "granted_access": "0x9999"},
        {"technique_id": "T1003.001", "ground_truth": "false",
         "granted_access": "0x9999"},
        {"technique_id": "T1003.001", "ground_truth": "unknown",
         "granted_access": "0x1f3fff"},
        {"technique_id": "T9999", "ground_truth": "true",
         "granted_access": "0x1f3fff"},
    ]

    result = rules.evaluate_rule(rows, "Rule A")

    assert (result["TP"], result["FP"]) == (1, 1)
    assert (result["FN"], result["TN"]) == (1, 1)
    assert result["precision"] == 0.5
    assert result["recall"] == 0.5
    assert result["f1"] == 0.5


def test_evaluate_rule_zero_division():
    result = rules.evaluate_rule([], "Rule A")

    assert result["TP"] == 0
    assert result["FP"] == 0
    assert result["FN"] == 0
    assert result["TN"] == 0
    assert result["precision"] == 0
    assert result["recall"] == 0
    assert result["f1"] == 0


def test_show_missed_detections(capsys):
    rows = [
        {"technique_id": "T1003.001", "ground_truth": "true",
         "granted_access": "0x9999", "event_id": "E001",
         "host": "HOST-01"},
        {"technique_id": "T1003.001", "ground_truth": "true",
         "granted_access": "0x1f3fff", "event_id": "E002"},
        {"technique_id": "T1003.001", "ground_truth": "false",
         "granted_access": "0x9999", "event_id": "E003"},
    ]

    rules.show_missed_detections(rows, "Rule A")
    output = capsys.readouterr().out

    assert "MISSED EVENTS: Rule A" in output
    assert "Missed records: 1" in output
    assert "E001" in output
    assert "HOST-01" in output


def test_main_output(monkeypatch, capsys):
    rows = [
        {"technique_id": "T1003.001", "ground_truth": "true",
         "granted_access": "0x1f3fff"},
    ]

    monkeypatch.setattr(rules, "load_dataset", lambda: rows)

    rules.main()
    output = capsys.readouterr().out

    assert "SENTINELX: LSASS RULE COMPARISON" in output
    assert "Labelled LSASS records: 1" in output
    assert "--- Rule A ---" in output
    assert "--- Rule B ---" in output
    assert "--- Rule C ---" in output
    assert "IMPORTANT LIMITATIONS" in output
