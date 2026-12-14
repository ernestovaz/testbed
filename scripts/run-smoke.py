import hashlib
import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

sys.dont_write_bytecode = True
from conformance import CASES, NATIVE_FRAMING, NATIVE_HEAVY_DUPLICATES, check_native_policy, native_elapsed

ROOT = Path(__file__).resolve().parent.parent
COMPOSE = ROOT / "docker-compose.yaml"
def no_published_ports(container):
    host = container["HostConfig"]
    ports = container["NetworkSettings"].get("Ports") or {}
    return not host["PortBindings"] and not host["PublishAllPorts"] and not any(ports.values())


def run(mode, config_file):
    project = "warden-smoke-" + uuid.uuid4().hex
    env = os.environ | {"WARDEN_ENVOY_CONFIG": str(config_file), "WARDEN_TEST_MODE": mode}
    compose = ["docker", "compose", "--profile", "test", "-f", str(COMPOSE), "-p", project]
    client_id = None
    started_mono, started_wall = time.monotonic(), time.time()
    try:
        subprocess.run(compose + ["up", "-d", "--no-build", "backend", "envoy"], env=env, check=True)
        backend_id = subprocess.check_output(compose + ["ps", "-q", "backend"], env=env, text=True).strip()
        envoy_id = subprocess.check_output(compose + ["ps", "-q", "envoy"], env=env, text=True).strip()
        backend, envoy = json.loads(subprocess.check_output(["docker", "inspect", backend_id, envoy_id], text=True))
        frontend_name, backend_name = project + "_frontend", project + "_backend_net"
        networks = json.loads(subprocess.check_output(["docker", "network", "inspect", frontend_name, backend_name], text=True))
        assert all(network["Internal"] and network["Driver"] == "bridge" for network in networks), networks
        assert set(backend["NetworkSettings"]["Networks"]) == {backend_name}, backend
        assert set(envoy["NetworkSettings"]["Networks"]) == {frontend_name, backend_name}, envoy
        assert all(container["State"]["Running"] and no_published_ports(container) for container in (backend, envoy))
        version = subprocess.check_output(compose + ["exec", "-T", "envoy", "envoy", "--version"], env=env, text=True).strip()
        images = json.loads(subprocess.check_output(["docker", "image", "inspect", backend["Image"], envoy["Image"]], text=True))
        for name, image in zip(("Python", "Envoy"), images):
            print(f"{mode}: {name} image={image['Id']} platform={image['Os']}/{image['Architecture']} variant={image.get('Variant', 'not-reported')}")
        print(f"{mode}: Envoy version={version}")
        subnets = [ipaddress.ip_network(item["Subnet"]) for network in networks if network["Name"] == backend_name
                   for item in network["IPAM"]["Config"] if item.get("Subnet")]
        attachment = backend["NetworkSettings"]["Networks"][backend_name]
        addresses = [ipaddress.ip_address(address) for address in (attachment.get("IPAddress"), attachment.get("GlobalIPv6Address")) if address]
        if not addresses or any(
            not address.is_private or address.is_loopback or address.is_link_local or address.is_unspecified
            or address.is_multicast or not any(address.version == subnet.version and address in subnet for subnet in subnets)
            for address in addresses
        ):
            raise RuntimeError(f"backend has no verified private lab address: {addresses}")
        positive = (
            "import json,socket,sys,time\n"
            "for address in json.loads(sys.argv[1]):\n"
            " for attempt in range(40):\n"
            "  try:\n"
            "   socket.create_connection((address,8545),timeout=1).close(); break\n"
            "  except OSError:\n"
            "   if attempt == 39: raise\n"
            "   time.sleep(0.1)\n"
        )
        subprocess.run(compose + ["exec", "-T", "backend", "python3", "-c", positive, json.dumps([str(a) for a in addresses])], env=env, check=True, timeout=60)
        frontend_ip = envoy["NetworkSettings"]["Networks"][frontend_name]["IPAddress"]
        candidate_id = subprocess.check_output(compose + [
            "run", "-d", "--no-deps",
            "-e", "WARDEN_BACKEND_IPS=" + json.dumps([str(a) for a in addresses]),
            "-e", "WARDEN_ENVOY_IP=" + frontend_ip, "client"
        ], env=env, text=True).strip()
        client = json.loads(subprocess.check_output(["docker", "inspect", candidate_id], text=True))[0]
        labels = client["Config"]["Labels"]
        assert labels.get("com.docker.compose.project") == project and labels.get("com.docker.compose.service") == "client", labels
        client_id = client["Id"]
        assert set(client["NetworkSettings"]["Networks"]) == {frontend_name}, client
        assert no_published_ports(client) and not client["HostConfig"]["Privileged"]
        expected_mount = ("bind", str((ROOT / "scripts").resolve()), "/test", False)
        mounts = {(mount["Type"], mount["Source"], mount["Destination"], mount["RW"]) for mount in client["Mounts"]}
        assert mounts == {expected_mount}, mounts
        assert not any(path.is_symlink() or path.is_socket() for path in (ROOT / "scripts").rglob("*"))
        exit_code = subprocess.check_output(["docker", "wait", client_id], text=True, timeout=120).strip()
        subprocess.run(["docker", "logs", client_id], check=True)
        ended_mono, ended_wall = time.monotonic(), time.time()
        elapsed_mono, elapsed_wall = ended_mono - started_mono, ended_wall - started_wall
        if mode == "native":
            print(f"native conformance qualification host startup-to-client-completion: "
                  f"monotonic samples: {started_mono} {ended_mono} elapsed: {elapsed_mono} "
                  f"wall samples: {started_wall} {ended_wall} elapsed: {elapsed_wall}")
            native_elapsed(elapsed_mono, elapsed_wall)
        if exit_code != "0":
            raise RuntimeError(f"client exited with status {exit_code}")
        backend_after = json.loads(subprocess.check_output(["docker", "inspect", backend_id], text=True))[0]
        assert backend_after["State"]["Running"] and backend_after["State"]["StartedAt"] == backend["State"]["StartedAt"]
        observer = "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8545/seen', timeout=3).read().decode())"
        records = json.loads(subprocess.check_output(compose + ["exec", "-T", "backend", "python3", "-c", observer], env=env, text=True))
        assert {item["id"] for item in records if not isinstance(item["id"], (dict, list))} >= {70, 72, 100}, records
        assert not any(item["id"] in (71, 73) for item in records), records
        observed = [(item["id"], item["has_id"]) for item in records if item["method"] == "eth_getBlockReceipts"]
        if mode == "enforce":
            expected = [(1, True), (2, True), (9, True)]
        elif mode == "shadow":
            expected = [(1, True), (2, True), (3, True), (None, False), (None, True), (9, True)]
        elif mode == "native":
            expected = [(1, True), (2, True)]
        else:
            expected = [(1, True), (2, True), (3, True)]
        assert observed == expected, (observed, expected)
        assert not any(item["method"] == "GET" or item["id"] == 90 for item in records), records
        if mode == "baseline":
            assert any(item["method"] == "debug_traceTransaction" and item["id"] == 5 for item in records), records
        else:
            assert not any(item["method"] in ("debug_traceTransaction", "debug_\ntrace", "admin_addPeer", "personal_unlockAccount", "miner_start") for item in records), records
        if mode in ("native", "enforce"):
            arrival_reader = "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8545/arrivals', timeout=3).read().decode())"
            arrivals = json.loads(subprocess.check_output(compose + ["exec", "-T", "backend", "python3", "-c", arrival_reader], env=env, text=True))
            hashes = {item["sha256"] for item in arrivals}
            for case in CASES:
                forwarded = case.native_status in (200, 204) if mode == "native" else case.warden_forward
                observed = hashlib.sha256(case.body.encode()).hexdigest() in hashes
                assert observed == forwarded, (mode, case.name, forwarded, observed)
            print(f"{mode}: shared conformance completed-body observations passed")
        if mode == "native":
            assert {item["id"] for item in records if not isinstance(item["id"], (dict, list))} >= {30, 31, 32, 301}, records
            for name, body, status in NATIVE_HEAVY_DUPLICATES:
                received = hashlib.sha256(body.encode()).hexdigest() in hashes
                assert received == (status == 200), (name, received)
                print(f"native duplicate {name}: completed mock receipt={received}")
            for name, body in NATIVE_FRAMING.items():
                received = hashlib.sha256(body).hexdigest() in hashes
                expected_receipt = name in ('length control', 'chunked control', 'trailers')
                assert received == expected_receipt, (name, expected_receipt, received, arrivals)
                print(f"native framing {name}: completed mock receipt={received}")
            assert hashlib.sha256(b'{"jsonrpc":"2.0","id":41}').hexdigest() not in hashes, arrivals
        print(f"{mode}: trusted backend observer passed")
        logs = subprocess.run(
            compose + ["logs", "--no-color", "--no-log-prefix", "envoy"],
            env=env, check=True, text=True, capture_output=True,
        ).stdout
        events = []
        for line in logs.splitlines():
            if "warden_event " in line:
                events.append(json.loads(line.split("warden_event ", 1)[1]))
        if mode in ("baseline", "native"):
            assert not events, events
            print(f"{mode}: no WARDeN decision events")
            return
        heavy = [event for event in events if event.get("method") == "eth_getBlockReceipts"]
        decisions = [event["decision"] for event in heavy]
        if mode == "static_shadow":
            assert decisions == ["would_deny"] * 3, decisions
            assert all(event["reason"] == "static_policy" for event in heavy), heavy
        else:
            assert decisions.count("allow") == 3, decisions
            assert decisions.count("deny" if mode == "enforce" else "would_deny") == 3, decisions
            assert all(event["reason"] == ("within_budget" if event["decision"] == "allow" else "admission_limit") for event in heavy), heavy
        conformance_invalid = sum(case.warden_status == 400 for case in CASES) if mode == "enforce" else 0
        assert sum(event.get("reason") == "invalid_request" for event in events) == 8 + conformance_invalid, events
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
        if client_id:
            subprocess.run(["docker", "logs", client_id], check=False)
        subprocess.run(compose + ["logs", "--no-color", "--tail", "40", "envoy"], env=env, check=False)
        raise
    finally:
        try:
            if client_id:
                subprocess.run(["docker", "rm", "-f", client_id], check=True)
        finally:
            subprocess.run(compose + ["down", "--remove-orphans"], env=env, check=True)
            remaining_containers = subprocess.check_output(
                ["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={project}"], text=True
            ).split()
            remaining_networks = subprocess.check_output(
                ["docker", "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"], text=True
            ).split()
            if remaining_containers or remaining_networks:
                raise RuntimeError(f"incomplete cleanup for {project}: containers={remaining_containers}, networks={remaining_networks}")


def main():
    config = (ROOT / "envoy/envoy.yaml").read_text()
    marker = '"mode": "enforce"'
    if not __debug__:
        raise RuntimeError("smoke checks require assertions to be enabled")
    assert config.count(marker) == 1
    wasm = '          - name: envoy.filters.http.wasm\n'
    router = '          - name: envoy.filters.http.router\n'
    assert config.count(wasm) == 1 and config.count(router) == 1
    start = config.index(wasm)
    end = config.index(router, start)
    assert sum(line.startswith("          -") for line in config[start:end].splitlines()) == 1, "unexpected filter between WASM and router"
    baseline = (ROOT / "envoy/buffer-only.yaml").read_text()
    assert baseline == config[:start] + config[end:], "buffer-only configuration differs beyond the WASM filter"

    with tempfile.TemporaryDirectory(prefix="warden-smoke-") as directory:
        config_file = Path(directory) / "envoy.yaml"
        for mode in ("native", "baseline", "enforce", "shadow", "static_shadow"):
            if mode == "baseline":
                rendered = baseline
            elif mode == "native":
                rendered = (ROOT / "envoy/native.yaml").read_text()
                check_native_policy(rendered)
            else:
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


if __name__ == '__main__':
    main()
