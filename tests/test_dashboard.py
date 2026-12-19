import json
import threading
from http.server import ThreadingHTTPServer
from urllib.request import Request, urlopen

import pytest

from tinytls.dashboard import DashboardHandler, JOBS, build_command


def test_dashboard_catalog_contains_ten_targeted_tests():
    test_jobs = [job for job in JOBS if job["kind"] == "test"]
    assert len(test_jobs) == 13
    assert sum(not job["id"].startswith("test_dashboard_") for job in test_jobs) == 10
    assert all(job["selector"].startswith("tests/") for job in test_jobs)


def test_dashboard_only_builds_allowlisted_commands():
    command = build_command("test_sequence")
    assert command[-1] == (
        "tests/test_crypto.py::test_aes_gcm_roundtrip_and_sequence_enforcement"
    )
    with pytest.raises(ValueError, match="inconnue"):
        build_command("test_sequence; malicious-command")


def test_dashboard_serves_page_catalog_and_runs_a_test():
    server = ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"
    try:
        with urlopen(f"{base_url}/") as response:
            page = response.read().decode("utf-8")
        assert "TinyTLS Lab" in page
        assert "Lancer tous les tests" in page

        with urlopen(f"{base_url}/api/catalog") as response:
            catalog = json.loads(response.read())
        assert len([job for job in catalog["jobs"] if job["kind"] == "test"]) == 13

        request = Request(
            f"{base_url}/api/run",
            data=json.dumps({"id": "test_cli"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(request) as response:
            result = json.loads(response.read())
        assert result["success"] is True
        assert result["id"] == "test_cli"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
