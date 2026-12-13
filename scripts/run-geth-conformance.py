import json
import os
import subprocess
import stat
from urllib.parse import urlsplit
import sys
import tempfile
import uuid
from pathlib import Path

sys.dont_write_bytecode = True
from geth_fixture import GETH_ARGS, GETH_COMMIT, GETH_IMAGE, inspect_container, render_config, require
from geth_netcheck import check_runtime_dns

ROOT = Path(__file__).resolve().parent.parent
LABEL = 'org.warden.offline-fixture'
PROJECT = 'warden-geth-' + uuid.uuid4().hex
PYTHON = 'python:3.14-slim'
ENVOY = 'envoyproxy/envoy:v1.31-latest'
NETCHECK = (ROOT / 'scripts/geth_netcheck.py').read_text()
RECEIPT = (ROOT / 'scripts/geth_receipt.py').read_text()
CLIENT = NETCHECK + '\n' + (ROOT / 'scripts/geth_client.py').read_text().replace('from geth_receipt import quantity, validate_receipt', RECEIPT)
SEED = NETCHECK + '\n' + (ROOT / 'scripts/geth_seed.py').read_text().replace('from geth_receipt import SENDER, RECIPIENT, PRIORITY, MAX_FEE, hash_value, quantity, validate_receipt', RECEIPT)
COMMON = ['--pull', 'never', '--label', f'{LABEL}={PROJECT}', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges']


DOCKER_HOST = None
GETH_ID = None
ANCHOR_ID = None
CREATED_IDS = set()


def local_preflight():
    for name in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH', 'DOCKER_SSH_COMMAND'):
        require(not os.environ.get(name), f'unsupported Docker override: {name}')
    name = subprocess.check_output(['docker', 'context', 'show'], text=True, timeout=10).strip()
    require(name and '\n' not in name and not name.startswith('-'), 'invalid Docker context name')
    info = json.loads(subprocess.check_output(['docker', 'context', 'inspect', name], text=True, timeout=10))
    require(len(info) == 1 and info[0]['Name'] == name, 'invalid Docker context inspection')
    endpoint = info[0]['Endpoints']['docker']
    host = endpoint['Host']
    uri = urlsplit(host)
    require(uri.scheme == 'unix' and not uri.netloc and uri.path.startswith('/')
            and not uri.query and not uri.fragment and '%' not in uri.path
            and not endpoint.get('SkipTLSVerify'), 'Docker endpoint is not a local unix socket')
    require(stat.S_ISSOCK(os.stat(uri.path).st_mode), 'Docker endpoint is not a socket')
    return host


def docker(*args, timeout=30):
    return subprocess.check_output(['docker', '--host', DOCKER_HOST, *args], text=True, timeout=timeout).strip()


def inspect(container, timeout=30):
    return json.loads(docker('inspect', container, timeout=timeout))[0]


def logs(container):
    return subprocess.check_output(['docker', '--host', DOCKER_HOST, 'logs', container], text=True, stderr=subprocess.STDOUT, timeout=30).strip()


def image(name):
    return json.loads(docker('image', 'inspect', name))[0]


def create(name, args):
    container = docker('create', *COMMON, '--name', PROJECT + '-' + name, *args)
    CREATED_IDS.add(container)
    return container


def audited(obj, image_id, network, mounts, command, entrypoint=..., running=None):
    inspect_container(obj, image_id, network, mounts, command, entrypoint)
    require(obj['Config']['Labels'].get(LABEL) == PROJECT, 'container ownership label')
    if running is not None:
        require(obj['State']['Running'] == running, 'unexpected container state')


def verify_anchor(anchor, python_id, command):
    obj = inspect(anchor)
    audited(obj, python_id, 'none', [], command, None, True)
    require(obj['Id'] == anchor and set(obj['NetworkSettings']['Networks']) == {'none'}, 'anchor identity or attachment')
    namespace = docker('exec', anchor, 'python', '-c', NETCHECK + '\nprint(netcheck())')
    require(namespace.startswith('net:['), 'anchor namespace verification failed')
    return namespace, obj['State']['StartedAt']


def verify_peer(peer, anchor, namespace, image_id, mounts, command, entrypoint):
    obj = inspect(peer)
    audited(obj, image_id, 'container:' + anchor, mounts, command, entrypoint, True)
    require(obj['Id'] == peer, 'peer identity mismatch')
    output = docker('exec', peer, '/bin/sh', '-c', 'readlink /proc/self/ns/net; cat /etc/resolv.conf')
    first, separator, resolver = output.partition('\n')
    require(separator and first == namespace, 'peer network namespace differs from anchor')
    check_runtime_dns(resolver)
    return obj['State']['StartedAt']


def seed(anchor, geth_id, namespace, started, geth_started, python_id, geth_image_id, anchor_cmd):
    def verify():
        require(verify_anchor(anchor, python_id, anchor_cmd) == (namespace, started), 'anchor changed around seed')
        require(verify_peer(geth_id, anchor, namespace, geth_image_id, [], GETH_ARGS, ['geth']) == geth_started,
                'Geth changed around seed')
    verify()
    try:
        output = docker('exec', anchor, 'python', '-c', SEED, namespace, timeout=120)
    except BaseException as original:
        errors = []
        for name, container in (('Geth', geth_id), ('anchor', anchor)):
            try:
                obj = owned(container)
                if obj['State']['Running']:
                    docker('stop', '--time', '1', container, timeout=5)
                require(not owned(container)['State']['Running'], name + ' still running')
            except Exception as error:
                errors.append(name + ': ' + str(error))
        if errors:
            message = 'seed failure; emergency stop/inspection failures: ' + '; '.join(errors)
            print(message, file=sys.stderr, flush=True)
            raise original from RuntimeError(message)
        raise
    verify()
    require(len(output.encode()) <= 65536, 'seed manifest too large')
    manifest = json.loads(output)
    require(isinstance(manifest, dict) and set(manifest) == {'blockHash', 'receipts'}
            and isinstance(manifest['blockHash'], str) and isinstance(manifest['receipts'], list)
            and manifest['receipts'], 'invalid seed manifest')
    print('seed manifest:', output, flush=True)
    return output


def owned(container):
    obj = inspect(container, timeout=5)
    require(obj['Id'] == container and obj['Config']['Labels'].get(LABEL) == PROJECT, 'container ownership mismatch')
    return obj


def cleanup(failed=False):
    errors = []

    def attempt(description, action):
        try:
            return action()
        except Exception as error:
            errors.append(f'{description}: {error}')
            return None

    geth_safe = not GETH_ID
    removed = set()

    def remove(container):
        owned(container)
        docker('rm', '-f', container, timeout=10)
        removed.add(container)
        CREATED_IDS.discard(container)
        return True

    if GETH_ID:
        def stop_geth():
            obj = owned(GETH_ID)
            if obj['State']['Running']:
                docker('stop', '--time', '1', GETH_ID, timeout=5)
            return True
        geth_safe = bool(attempt('stop Geth', stop_geth))
        if not geth_safe:
            geth_safe = bool(attempt('remove Geth after failed stop', lambda: remove(GETH_ID)))
        if not geth_safe:
            geth_safe = bool(attempt('retry removal of Geth', lambda: remove(GETH_ID)))

    def list_containers():
        return docker('ps', '-aq', '--no-trunc', '--filter', f'label={LABEL}={PROJECT}').split()

    containers = attempt('list containers', list_containers)
    if containers is None:
        containers = attempt('retry list containers', list_containers) or []
    containers = set(containers) | CREATED_IDS | {container for container in (GETH_ID, ANCHOR_ID) if container}
    containers -= removed
    if failed and geth_safe:
        for container in sorted(containers):
            def diagnostic(container=container):
                obj = owned(container)
                output = subprocess.check_output(['docker', '--host', DOCKER_HOST, 'logs', '--tail', '60', container], text=True, stderr=subprocess.STDOUT, timeout=5)
                print('failure logs for ' + obj['Name'] + ':\n' + output, file=sys.stderr, flush=True)
            attempt('diagnostics ' + container, diagnostic)
    elif failed:
        errors.append('diagnostics skipped: Geth shutdown or removal not confirmed')
    def remove_peers(containers):
        for container in sorted(containers - removed - {ANCHOR_ID}, key=lambda c: (c != GETH_ID, c)):
            attempt('remove container ' + container, lambda container=container: remove(container))

    remove_peers(containers)
    recovered_containers = attempt('re-list containers before anchor removal', list_containers)
    if recovered_containers is None:
        errors.append('fixture cleanup incomplete: container listing unavailable; anchor retained')
    else:
        peers = containers | set(recovered_containers)
        remove_peers(peers)
        unremoved_peers = peers - removed - {ANCHOR_ID}
        if unremoved_peers:
            errors.append(f'fixture cleanup incomplete: unconfirmed peers={sorted(unremoved_peers)}; anchor retained')
        elif ANCHOR_ID and ANCHOR_ID not in removed:
            attempt('remove container ' + ANCHOR_ID, lambda: remove(ANCHOR_ID))
    volumes = attempt('list volumes', lambda: docker('volume', 'ls', '-q', '--filter', f'label={LABEL}={PROJECT}').split()) or []
    for volume in volumes:
        def remove_volume(volume=volume):
            info = json.loads(docker('volume', 'inspect', volume))[0]
            require(info['Labels'].get(LABEL) == PROJECT and volume == PROJECT, 'volume ownership mismatch')
            docker('volume', 'rm', volume)
        attempt('remove volume ' + volume, remove_volume)
    remaining_containers = attempt('re-list containers', list_containers) if recovered_containers is not None else None
    remaining_volumes = attempt('re-list volumes', lambda: docker('volume', 'ls', '-q', '--filter', f'label={LABEL}={PROJECT}').split())
    if remaining_containers or remaining_volumes:
        errors.append(f'fixture cleanup incomplete: containers={remaining_containers}, volumes={remaining_volumes}')
    if errors:
        raise RuntimeError('fixture cleanup/diagnostic failures: ' + '; '.join(errors))
    print('cleanup verified:', PROJECT, flush=True)


def main():
    global GETH_ID, ANCHOR_ID
    require(__debug__, 'assertions must be enabled')
    geth, python, envoy = (image(name) for name in (GETH_IMAGE, PYTHON, ENVOY))
    labels = geth['Config']['Labels']
    require(GETH_IMAGE in geth['RepoDigests'] and labels.get('version') == '1.17.11-stable' and labels.get('commit') == GETH_COMMIT and not geth['Config'].get('Volumes'), 'Geth image provenance mismatch')
    require(not python['Config'].get('Volumes') and not envoy['Config'].get('Volumes'), 'image volumes are not permitted')
    require(python['Config']['Entrypoint'] is None, 'unexpected Python image entrypoint')
    print('local image IDs:', geth['Id'], python['Id'], envoy['Id'], flush=True)
    wasm = ROOT / 'filter/target/wasm32-wasip1/release/eth_rpc_filter.wasm'
    require(wasm.is_file() and not wasm.is_symlink(), 'missing regular WASM artifact; run just build')
    wasm = str(wasm.resolve())
    anchor_cmd = ['python', '-c', 'import time; time.sleep(3600)']
    anchor = ANCHOR_ID = create('anchor', ['--network', 'none', '--dns', '127.0.0.1', python['Id'], *anchor_cmd])
    audited(inspect(anchor), python['Id'], 'none', [], anchor_cmd, None, False)
    docker('start', anchor)
    namespace, started = verify_anchor(anchor, python['Id'], anchor_cmd)
    print('verified anchor network:', namespace, flush=True)
    geth_id = GETH_ID = create('geth', ['--network', 'container:' + anchor, geth['Id'], *GETH_ARGS])
    audited(inspect(geth_id), geth['Id'], 'container:' + anchor, [], GETH_ARGS, ['geth'], False)
    require(verify_anchor(anchor, python['Id'], anchor_cmd) == (namespace, started), 'anchor changed before Geth start')
    docker('start', geth_id)
    geth_started = verify_peer(geth_id, anchor, namespace, geth['Id'], [], GETH_ARGS, ['geth'])
    manifest = seed(anchor, geth_id, namespace, started, geth_started, python['Id'], geth['Id'], anchor_cmd)
    require(not docker('volume', 'ls', '-q', '--filter', 'name=^' + PROJECT + '$'), 'volume name already exists')
    require(docker('volume', 'create', '--label', f'{LABEL}={PROJECT}', PROJECT) == PROJECT, 'volume creation failed')
    with tempfile.TemporaryDirectory(prefix=PROJECT + '-') as temp:
        for mode, config_name in [('warden', 'envoy.yaml'), ('native', 'native.yaml'), ('buffer-only', 'buffer-only.yaml')]:
            path = Path(temp) / (mode + '.yaml')
            socket_path = '/sockets/' + mode + '.sock'
            path.write_text(render_config((ROOT / 'envoy' / config_name).read_text(), socket_path))
            config = str(path.resolve())
            envoy_cmd = ['-c', '/etc/envoy/envoy.yaml', '--concurrency', '1']
            mounts = [('bind', config, '/etc/envoy/envoy.yaml', False), ('bind', wasm, '/etc/envoy/filter.wasm', False), ('volume', PROJECT, '/sockets', True)]
            envoy_id = create(mode, ['--network', 'container:' + anchor, '--entrypoint', 'envoy', '--mount', f'type=bind,src={config},dst=/etc/envoy/envoy.yaml,readonly', '--mount', f'type=bind,src={wasm},dst=/etc/envoy/filter.wasm,readonly', '--mount', f'type=volume,src={PROJECT},dst=/sockets', envoy['Id'], *envoy_cmd])
            audited(inspect(envoy_id), envoy['Id'], 'container:' + anchor, mounts, envoy_cmd, ['envoy'], False)
            require(verify_anchor(anchor, python['Id'], anchor_cmd) == (namespace, started), 'anchor changed before Envoy start')
            verify_peer(geth_id, anchor, namespace, geth['Id'], [], GETH_ARGS, ['geth'])
            docker('start', envoy_id)
            verify_peer(envoy_id, anchor, namespace, envoy['Id'], mounts, envoy_cmd, ['envoy'])
            verify_peer(geth_id, anchor, namespace, geth['Id'], [], GETH_ARGS, ['geth'])
            client_cmd = ['python', '-c', CLIENT, mode, socket_path, namespace, manifest]
            client_id = create(mode + '-client', ['--network', 'none', '--dns', '127.0.0.1', '--mount', f'type=volume,src={PROJECT},dst=/sockets,readonly', python['Id'], *client_cmd])
            audited(inspect(client_id), python['Id'], 'none', [('volume', PROJECT, '/sockets', False)], client_cmd, None, False)
            docker('start', client_id)
            status = docker('wait', client_id, timeout=60)
            require(status == '0', f'{mode} client exit: {status}')
            client_logs = logs(client_id)
            print(mode + ' client:\n' + client_logs, flush=True)
            audited(inspect(client_id), python['Id'], 'none', [('volume', PROJECT, '/sockets', False)], client_cmd, None, False)
            require(verify_anchor(anchor, python['Id'], anchor_cmd) == (namespace, started), 'anchor changed during client test')
            verify_peer(geth_id, anchor, namespace, geth['Id'], [], GETH_ARGS, ['geth'])
            verify_peer(envoy_id, anchor, namespace, envoy['Id'], mounts, envoy_cmd, ['envoy'])
            envoy_logs = logs(envoy_id)
            events = [json.loads(line.split('warden_event ', 1)[1]) for line in envoy_logs.splitlines() if 'warden_event ' in line]
            if mode == 'warden':
                require(any(e.get('method') == 'debug_traceTransaction' and e.get('decision') == 'deny' and e.get('reason') == 'static_policy' for e in events), 'missing WARDeN static policy event')
                print('WARDeN static denial event verified', flush=True)
            else:
                require(not events, 'unexpected WARDeN event')
            docker('rm', '-f', client_id, envoy_id)
            CREATED_IDS.difference_update((client_id, envoy_id))
    print('offline Geth conformance passed', flush=True)


def run():
    global DOCKER_HOST
    require(__debug__, 'assertions must be enabled')
    DOCKER_HOST = local_preflight()
    if sys.argv[1:] == ['--preflight']:
        print('validated local Docker endpoint:', DOCKER_HOST, flush=True)
        return
    require(not sys.argv[1:], 'unexpected arguments')
    try:
        main()
    except BaseException as original:
        try:
            cleanup(failed=True)
        except Exception as cleanup_error:
            print(str(cleanup_error), file=sys.stderr, flush=True)
            if original.__cause__ is not None:
                cleanup_error.__cause__ = original.__cause__
            raise original from cleanup_error
        raise
    else:
        cleanup()


if __name__ == '__main__':
    run()
