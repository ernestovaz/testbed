import json
import os
import subprocess
import tempfile
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "docker-compose.yaml"
config = (ROOT / "envoy/envoy.yaml").read_text()
marker = '"mode": "enforce"'
assert config.count(marker) == 1


def run(mode, config_file):
    project = "warden-smoke-" + uuid.uuid4().hex[:16]
    env = os.environ | {"WARDEN_ENVOY_CONFIG": str(config_file), "WARDEN_TEST_MODE": mode}
    compose = ["docker", "compose", "-f", str(COMPOSE), "-p", project]
    try:
        subprocess.run(compose + ["up", "-d", "--no-build", "backend", "envoy"], env=env, check=True)
        subprocess.run(compose + ["run", "--rm", "--no-deps", "client"], env=env, check=True)
        logs = subprocess.run(
            compose + ["logs", "--no-color", "--no-log-prefix", "envoy"],
            env=env, check=True, text=True, capture_output=True,
        ).stdout
        events = []
        for line in logs.splitlines():
            if "warden_event " in line:
                events.append(json.loads(line.split("warden_event ", 1)[1]))
        heavy = [event for event in events if event.get("method") == "eth_getBlockReceipts"]
        decisions = [event["decision"] for event in heavy]
        if mode == "static_shadow":
            assert decisions == ["would_deny"] * 3, decisions
            assert all(event["reason"] == "static_policy" for event in heavy), heavy
        else:
            assert decisions.count("allow") == 3, decisions
            assert decisions.count("deny" if mode == "enforce" else "would_deny") == 3, decisions
            assert all(event["reason"] == ("within_budget" if event["decision"] == "allow" else "admission_limit") for event in heavy), heavy
        assert sum(event.get("reason") == "invalid_request" for event in events) == 8, events
        assert sum(event.get("reason") == "incomplete_body" for event in events) == 1, events
        assert sum(event.get("reason") == "body_limit" for event in events) == 0, events
        assert len({event["context_id"] for event in events}) == len(events), events
        assert all(event["identity"] is None for event in events), events
        truncated = [event for event in events if event["method_truncated"]]
        assert len(truncated) == 1 and truncated[0]["method"] == "m" * 128, truncated
        assert "do-not-log-this-secret" not in logs
        assert all("params" not in event and "id" not in event for event in events), events
        print(f"{mode}: structured decision evidence passed")
    except Exception:
        subprocess.run(compose + ["logs", "--no-color", "--tail", "40", "envoy"], env=env, check=False)
        raise
    finally:
        subprocess.run(compose + ["down", "--remove-orphans"], env=env, check=True)


with tempfile.TemporaryDirectory(prefix="warden-smoke-") as directory:
    config_file = Path(directory) / "envoy.yaml"
    for mode in ("enforce", "shadow", "static_shadow"):
        admission_mode = "enforce" if mode == "static_shadow" else mode
        rendered = config.replace(marker, f'"mode": "{admission_mode}"')
        assert rendered.count('"window_seconds": 3') == 1
        rendered = rendered.replace('"window_seconds": 3', '"window_seconds": 10')
        if mode == "static_shadow":
            assert rendered.count('"log_only": false') == 1
            assert rendered.count('"namespace": "debug"') == 1
            rendered = rendered.replace('"log_only": false', '"log_only": true')
            rendered = rendered.replace('"namespace": "debug"', '"operation": "eth_getBlockReceipts"')
        config_file.write_text(rendered)
        run(mode, config_file)
