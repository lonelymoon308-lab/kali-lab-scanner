from kls.report import write_csv, write_html, write_json, write_markdown


def sample_report():
    return {
        "tool": "kali-lab-scanner",
        "version": "1.0.0",
        "generated_at": "2026-01-01T00:00:00+00:00",
        "scope": ["127.0.0.1"],
        "ports": [80],
        "scan_type": "socket",
        "duration_seconds": 0.1,
        "open_ports": [{
            "address": "127.0.0.1",
            "port": 80,
            "protocol": "tcp",
            "state": "open",
            "service": "http",
            "banner": "LAB",
        }],
        "summary": {"target_count": 1, "open_count": 1},
    }


def test_write_json(tmp_path):
    path = tmp_path / "report.json"
    write_json(sample_report(), path)
    assert '"open_count": 1' in path.read_text()


def test_write_csv(tmp_path):
    path = tmp_path / "report.csv"
    write_csv(sample_report(), path)
    assert "127.0.0.1,80,tcp" in path.read_text()


def test_write_markdown(tmp_path):
    path = tmp_path / "report.md"
    write_markdown(sample_report(), path)
    assert "# Lab Port Scan Report" in path.read_text()


def test_write_html(tmp_path):
    path = tmp_path / "report.html"
    write_html(sample_report(), path)
    assert "<table>" in path.read_text()
