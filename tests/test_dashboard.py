from pathlib import Path
from streamlit.testing.v1 import AppTest

APP_PATH = Path(__file__).resolve().parents[1] / "frontend" / "app.py"


def load_dashboard():
    return AppTest.from_file(str(APP_PATH)).run()


def test_dashboard_loads():
    at = load_dashboard()
    assert not at.exception


def test_all_dashboard_pages_render():
    at = load_dashboard()

    pages = [
        "Overview",
        "Event Explorer",
        "Dataset Information",
        "Detection Lab",
    ]

    for page in pages:
        at.radio[0].set_value(page).run()
        assert not at.exception


def test_detection_rule_selection():
    at = load_dashboard()
    at.radio[0].set_value("Detection Lab").run()

    rule_box = at.selectbox[0]
    assert "Rule C" in rule_box.options

    rule_box.set_value("Rule C").run()

    assert at.selectbox[0].value == "Rule C"
    assert not at.exception


def test_lsass_event_selection():
    at = load_dashboard()
    at.radio[0].set_value("Detection Lab").run()

    event_box = at.selectbox[1]

    assert len(event_box.options) >= 2

    second_event = 1
    event_box.set_value(second_event).run()

    assert at.selectbox[1].value == second_event
    assert not at.exception


def test_event_explorer_controls():
    at = load_dashboard()
    at.radio[0].set_value("Event Explorer").run()

    assert len(at.text_input) >= 1
    assert len(at.multiselect) >= 1
    assert not at.exception
