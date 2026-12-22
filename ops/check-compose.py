"""Smoke test for the disposable GitHub Actions lab. Never uses an operator's queue."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

import httpx

if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("COMPOSE_PROJECT_NAME") != "opensoc-ci":
    raise SystemExit("Run only in the disposable opensoc-ci workflow.")

origin = "http://127.0.0.1:8789"
password = Path(".sites-runtime/lab-password").read_text().strip()
client = httpx.Client(base_url=origin, timeout=30, trust_env=False, headers={"Origin": origin})


def sign_in():
    for _ in range(60):
        try:
            if client.get("/api/overview").status_code == 401:
                break
        except httpx.TransportError:
            pass
        time.sleep(1)
    else:
        raise RuntimeError("Gateway did not start with a closed session")
    assert client.post("/_lab/login", data={"password": password}).status_code == 303
    assert "AlertLantern" in client.get("/").raise_for_status().text


def run(*args, env=None):
    return subprocess.run(args, check=True, env=env, text=True, capture_output=True).stdout


sign_in()
assert client.get("/api/overview").raise_for_status().json()["totals"]["events"] == 0
token = client.post("/api/tokens", json={"name": "Disposable test"}).raise_for_status().json()["token"]
env = {**os.environ, "SOC_URL": origin, "SOC_SITE_BEARER": password, "SOC_INGEST_TOKEN": token}
with tempfile.TemporaryDirectory() as tmp:
    source = Path(tmp) / "dummy.jsonl"
    queue = Path(tmp) / "queue.sqlite"
    source.write_text(json.dumps({"host": "sample.invalid", "message": "scheduled maintenance",
                                  "idempotency_key": "ci-event-1"}) + "\n")
    for attempt in range(2):
        run(sys.executable, "collector/app.py", str(source), "--queue", str(queue), env=env)
        result = json.loads(run(sys.executable, "ops/drain.py", str(queue), "--send-reviewed", env=env))
        assert result["pending"] == 0 and result["ingested"] == 1-attempt and result["duplicates"] == attempt
    print("Isolated forwarding, acknowledgement and duplicate replay passed", flush=True)
    run("docker", "compose", "restart", "dashboard")
    sign_in()
    assert client.get("/api/overview").raise_for_status().json()["totals"]["events"] == 1
    snapshot = Path(tmp) / "backup.json"
    snapshot.write_bytes(client.get("/api/backup/latest").raise_for_status().content)
    report = json.loads(run(sys.executable, "ops/restore.py", str(snapshot), "--output", str(Path(tmp)/"copy.sqlite")))
    assert report["restored"] and report["counts"]["events"] == 1
    print("Restart, session invalidation, data persistence and snapshot recovery passed")
