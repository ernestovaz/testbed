import hashlib
import json
import os
import selectors
import subprocess
import stat
from urllib.parse import urlsplit
import sys
import tempfile
import time
import uuid
from pathlib import Path

sys.dont_write_bytecode = True
from conformance import check_native_policy, native_elapsed
from geth_fixture import GETH_ARGS, GETH_COMMIT, GETH_IMAGE, inspect_container, render_config, require
from geth_netcheck import check_runtime_dns

ROOT = Path(__file__).resolve().parent.parent
LABEL = 'org.warden.offline-fixture'
PROJECT = 'warden-geth-' + uuid.uuid4().hex
PYTHON = 'python@sha256:c845af9399020c7e562969a13689e929074a10fd057acd1b1fad06a2fb068e97'
ENVOY = 'envoyproxy/envoy@sha256:caa5b411be1633b90023592a34a7e010c933d6e60206c758f631485e53006865'
NETCHECK = (ROOT / 'scripts/geth_netcheck.py').read_text()
RECEIPT = (ROOT / 'scripts/geth_receipt.py').read_text()
HTTP = (ROOT / 'scripts/geth_http.py').read_text()
def assemble(source, replacements):
    for name, replacement in replacements:
        if source.count(name) != 1:
            raise RuntimeError('expected exactly one helper import: ' + name)
        source = source.replace(name, replacement, 1)
    return NETCHECK + '\n' + source


CLIENT = assemble((ROOT / 'scripts/geth_client.py').read_text(), [
    ('from geth_receipt import quantity, validate_receipt', RECEIPT),
    ('from geth_http import EntityError, StrictHTTPResponse, read_entity', HTTP)])
SEED = assemble((ROOT / 'scripts/geth_seed.py').read_text(), [
    ('from geth_receipt import SENDER, RECIPIENT, PRIORITY, MAX_FEE, hash_value, quantity, validate_receipt', RECEIPT),
    ('from geth_http import StrictHTTPResponse, read_entity', HTTP)])
COMMON = ['--pull', 'never', '--label', f'{LABEL}={PROJECT}', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges']


DOCKER_HOST = None
GETH_ID = None
ANCHOR_ID = None
CREATED_IDS = set()
CAPTURE_LIMIT = 8 * 1024 * 1024


RESULT_LIMIT = 2 * 1024 * 1024
RESULT = bytearray()
EVIDENCE_LIMIT = 256 * 1024
EVIDENCE = bytearray()


def result(*parts):
    data = (' '.join(map(str, parts)) + '\n').encode('utf-8', errors='replace')
    if len(RESULT) + len(data) > RESULT_LIMIT:
        raise RuntimeError('result buffer exceeds limit')
    RESULT.extend(data)


def evidence(message):
    data = message.encode('utf-8', errors='replace')
    remaining = EVIDENCE_LIMIT - len(EVIDENCE)
    EVIDENCE.extend(data[:max(0, remaining)])
    if len(data) > remaining:
        marker = b'\n[evidence truncated]\n'
        EVIDENCE[-len(marker):] = marker


class OutputOverflow(RuntimeError):
    def __init__(self, command, output, stderr=b''):
        super().__init__('subprocess output exceeded capture limit [truncated]: ' + repr(command))
        self.output = output
        self.stderr = stderr


def capture(command, timeout, combined=False):
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    streams = {process.stdout: bytearray(), process.stderr: bytearray()}
    deadline = time.monotonic() + timeout

    def outputs():
        return bytes(streams[process.stdout]), bytes(streams[process.stderr])

    try:
        with selectors.DefaultSelector() as selector:
            for stream in streams:
                selector.register(stream, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    out, err = outputs()
                    raise subprocess.TimeoutExpired(command, timeout, output=out, stderr=err)
                ready = selector.select(remaining)
                if not ready:
                    out, err = outputs()
                    raise subprocess.TimeoutExpired(command, timeout, output=out, stderr=err)
                for key, _ in ready:
                    total = sum(map(len, streams.values()))
                    chunk = os.read(key.fileobj.fileno(), min(65536, CAPTURE_LIMIT + 1 - total))
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    streams[key.fileobj].extend(chunk[:CAPTURE_LIMIT - total])
                    if len(chunk) > CAPTURE_LIMIT - total:
                        out, err = outputs()
                        raise OutputOverflow(command, out, err)
        remaining = deadline - time.monotonic()
        try:
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, timeout)
            status = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as error:
            out, err = outputs()
            raise subprocess.TimeoutExpired(command, timeout, output=out, stderr=err) from error
        out, err = outputs()
        if status:
            raise subprocess.CalledProcessError(status, command, output=out, stderr=err)
        if combined:
            return (out + err).decode('utf-8', errors='replace')
        if err:
            evidence('subprocess stderr (bounded):\n' + err.decode('utf-8', errors='replace') + '\n')
        return out.decode('utf-8', errors='replace')
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        for stream in streams:
            stream.close()


def local_preflight():
    for name in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH', 'DOCKER_SSH_COMMAND'):
        require(not os.environ.get(name), f'unsupported Docker override: {name}')
    name = capture(['docker', 'context', 'show'], timeout=10).strip()
    require(name and '\n' not in name and not name.startswith('-'), 'invalid Docker context name')
    info = json.loads(capture(['docker', 'context', 'inspect', name], timeout=10))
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
    return capture(['docker', '--host', DOCKER_HOST, *args], timeout=timeout).strip()


def inspect(container, timeout=30):
    return json.loads(docker('inspect', container, timeout=timeout))[0]


def logs(container):
    return capture(['docker', '--host', DOCKER_HOST, 'logs', container], timeout=30, combined=True).strip()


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
        output = docker('exec', anchor, 'python', '-c', SEED, namespace, timeout=180)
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
            raise original from RuntimeError(message)
        raise
    verify()
    require(len(output.encode()) <= 65536, 'seed manifest too large')
    manifest = json.loads(output)
    require(isinstance(manifest, dict) and set(manifest) == {'small', 'large'}, 'invalid seed manifest')
    for name, count in (('small', 1), ('large', 8)):
        dataset = manifest[name]
        require(isinstance(dataset, dict) and set(dataset) == {'blockHash', 'receipts'}
                and isinstance(dataset['blockHash'], str) and isinstance(dataset['receipts'], list)
                and len(dataset['receipts']) == count, 'invalid seed manifest dataset')
    result('seed manifest:', output)
    return output


def observations(output, mode):
    records = [json.loads(line[len('observation '):]) for line in output.splitlines() if line.startswith('observation ')]
    require(len(records) == 15 and all(r.get('arm') == mode and r.get('sequence') == i
            for i, r in enumerate(records, 1)), mode + ' incomplete observation sequence')
    return records


def compare_observations(all_records):
    reference = all_records['direct']
    for mode in ('warden', 'native', 'buffer-only'):
        for expected, actual in zip(reference, all_records[mode]):
            require((expected['case'], expected['request_base64'], expected['method'], expected['path'], expected['request_headers'])
                    == (actual['case'], actual['request_base64'], actual['method'], actual['path'], actual['request_headers']),
                    mode + ' request bytes differ from direct')
            if mode == 'buffer-only':
                require((expected['status'], expected['entity_base64']) == (actual['status'], actual['entity_base64']),
                        'buffer-only differs from direct: ' + expected['case'])
            result('comparison:', mode, actual['case'], 'direct', expected['status'], expected['entity_base64'],
                   'arm', actual['status'], actual['entity_base64'])


def check_events(events):
    relevant = [e for e in events if e.get('method') in ('debug_traceTransaction', 'eth_getBlockReceipts')]
    expected = [('eth_getBlockReceipts', 'allow', 'within_budget')] * 2 + [('eth_getBlockReceipts', 'deny', 'admission_limit')] + [('debug_traceTransaction', 'deny', 'static_policy')] * 2
    actual = [(e.get('method'), e.get('decision'), e.get('reason')) for e in relevant]
    require(sorted(actual) == sorted(expected), 'unexpected WARDeN target/debug decisions')
    ids = [e.get('context_id') for e in relevant]
    require(all('identity' in e and e['identity'] is None for e in relevant), 'unexpected WARDeN identity')
    require(all(type(value) is int and 0 < value <= 0xffffffff for value in ids) and len(set(ids)) == len(ids),
            'invalid or duplicate WARDeN context IDs')


def check_policy(mode, text):
    if mode == 'warden':
        start = '                  value: |\n'
        end = '                vm_config:\n'
        require(text.count(start) == 1 and text.count(end) == 1, 'unexpected WARDeN config shape')
        policy = json.loads(text.split(start, 1)[1].split(end, 1)[0])
        require(policy.get('log_only') is False and policy.get('admission') == {
            'method': 'eth_getBlockReceipts', 'max_requests': 2, 'window_seconds': 3, 'mode': 'enforce'},
            'unexpected WARDeN admission settings')
    elif mode == 'native':
        check_native_policy(text)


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
                try:
                    output = capture(['docker', '--host', DOCKER_HOST, 'logs', '--tail', '60', container], timeout=5, combined=True)
                except (subprocess.TimeoutExpired, subprocess.CalledProcessError, OutputOverflow) as error:
                    out = error.output or b''
                    err = error.stderr or b''
                    evidence('failure logs for ' + obj['Name'] + ' (partial; truncated or incomplete):\n'
                             + (out + err).decode('utf-8', errors='replace') + '\n')
                    raise
                evidence('failure logs for ' + obj['Name'] + ':\n' + output + '\n')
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


def fingerprint(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def main():
    global GETH_ID, ANCHOR_ID
    require(__debug__, 'assertions must be enabled')
    geth, python, envoy = (image(name) for name in (GETH_IMAGE, PYTHON, ENVOY))
    labels = geth['Config']['Labels']
    require(GETH_IMAGE in geth['RepoDigests'] and labels.get('version') == '1.17.11-stable' and labels.get('commit') == GETH_COMMIT and not geth['Config'].get('Volumes'), 'Geth image provenance mismatch')
    require(not python['Config'].get('Volumes') and not envoy['Config'].get('Volumes'), 'image volumes are not permitted')
    require(python['Config']['Entrypoint'] is None, 'unexpected Python image entrypoint')
    for name, info in ((GETH_IMAGE, geth), (PYTHON, python), (ENVOY, envoy)):
        result('local image:', name, 'ID:', info['Id'], 'platform:',
               info.get('Os', 'not-reported'), info.get('Architecture', 'not-reported'),
               'variant:', info.get('Variant', 'not-reported'))
    wasm = ROOT / 'filter/target/wasm32-wasip1/release/eth_rpc_filter.wasm'
    require(wasm.is_file() and not wasm.is_symlink(), 'missing regular WASM artifact; run just build')
    wasm = str(wasm.resolve())
    wasm_hash = fingerprint(wasm)
    result('WASM SHA256:', wasm_hash)
    check_native_policy((ROOT / 'envoy/native.yaml').read_text())
    anchor_cmd = ['python', '-c', 'import time; time.sleep(3600)']
    anchor = ANCHOR_ID = create('anchor', ['--network', 'none', '--dns', '127.0.0.1', python['Id'], *anchor_cmd])
    audited(inspect(anchor), python['Id'], 'none', [], anchor_cmd, None, False)
    docker('start', anchor)
    namespace, started = verify_anchor(anchor, python['Id'], anchor_cmd)
    result('verified anchor network:', namespace)
    geth_id = GETH_ID = create('geth', ['--network', 'container:' + anchor, geth['Id'], *GETH_ARGS])
    audited(inspect(geth_id), geth['Id'], 'container:' + anchor, [], GETH_ARGS, ['geth'], False)
    require(verify_anchor(anchor, python['Id'], anchor_cmd) == (namespace, started), 'anchor changed before Geth start')
    docker('start', geth_id)
    geth_started = verify_peer(geth_id, anchor, namespace, geth['Id'], [], GETH_ARGS, ['geth'])
    manifest = seed(anchor, geth_id, namespace, started, geth_started, python['Id'], geth['Id'], anchor_cmd)
    require(verify_anchor(anchor, python['Id'], anchor_cmd) == (namespace, started), 'anchor changed before direct reference')
    require(verify_peer(geth_id, anchor, namespace, geth['Id'], [], GETH_ARGS, ['geth']) == geth_started, 'Geth changed before direct reference')
    direct = docker('exec', anchor, 'python', '-c', CLIENT, 'direct', '-', namespace, manifest, PROJECT, timeout=45)
    result('direct reference:\n' + direct)
    all_records = {'direct': observations(direct, 'direct')}
    require(verify_anchor(anchor, python['Id'], anchor_cmd) == (namespace, started), 'anchor changed during direct reference')
    require(verify_peer(geth_id, anchor, namespace, geth['Id'], [], GETH_ARGS, ['geth']) == geth_started, 'Geth changed during direct reference')
    require(not docker('volume', 'ls', '-q', '--filter', 'name=^' + PROJECT + '$'), 'volume name already exists')
    require(docker('volume', 'create', '--label', f'{LABEL}={PROJECT}', PROJECT) == PROJECT, 'volume creation failed')
    with tempfile.TemporaryDirectory(prefix=PROJECT + '-') as temp:
        for mode, config_name in [('warden', 'envoy.yaml'), ('native', 'native.yaml'), ('buffer-only', 'buffer-only.yaml')]:
            path = Path(temp) / (mode + '.yaml')
            socket_path = '/sockets/' + mode + '.sock'
            rendered = render_config((ROOT / 'envoy' / config_name).read_text(), socket_path)
            check_policy(mode, rendered)
            path.write_text(rendered)
            config_hash = fingerprint(path)
            result(mode + ' rendered config SHA256:', config_hash)
            config = str(path.resolve())
            envoy_cmd = ['-c', '/etc/envoy/envoy.yaml', '--concurrency', '1']
            mounts = [('bind', config, '/etc/envoy/envoy.yaml', False), ('bind', wasm, '/etc/envoy/filter.wasm', False), ('volume', PROJECT, '/sockets', True)]
            envoy_id = create(mode, ['--network', 'container:' + anchor, '--entrypoint', 'envoy', '--mount', f'type=bind,src={config},dst=/etc/envoy/envoy.yaml,readonly', '--mount', f'type=bind,src={wasm},dst=/etc/envoy/filter.wasm,readonly', '--mount', f'type=volume,src={PROJECT},dst=/sockets', envoy['Id'], *envoy_cmd])
            audited(inspect(envoy_id), envoy['Id'], 'container:' + anchor, mounts, envoy_cmd, ['envoy'], False)
            require(verify_anchor(anchor, python['Id'], anchor_cmd) == (namespace, started), 'anchor changed before Envoy start')
            require(verify_peer(geth_id, anchor, namespace, geth['Id'], [], GETH_ARGS, ['geth']) == geth_started, 'Geth changed before arm')
            host_start = time.monotonic()
            wall_start = time.time() if mode == 'native' else None
            docker('start', envoy_id)
            envoy_started = verify_peer(envoy_id, anchor, namespace, envoy['Id'], mounts, envoy_cmd, ['envoy'])
            require(verify_peer(geth_id, anchor, namespace, geth['Id'], [], GETH_ARGS, ['geth']) == geth_started, 'Geth changed at arm start')
            client_cmd = ['python', '-c', CLIENT, mode, socket_path, namespace, manifest, PROJECT]
            client_id = create(mode + '-client', ['--network', 'none', '--dns', '127.0.0.1', '--mount', f'type=volume,src={PROJECT},dst=/sockets,readonly', python['Id'], *client_cmd])
            audited(inspect(client_id), python['Id'], 'none', [('volume', PROJECT, '/sockets', False)], client_cmd, None, False)
            docker('start', client_id)
            try:
                status = docker('wait', client_id, timeout=45)
            except subprocess.TimeoutExpired as error:
                raise RuntimeError(f'INCONCLUSIVE: {mode} client wait timed out; see failure logs') from error
            host_end = time.monotonic()
            wall_end = time.time() if mode == 'native' else None
            require(status == '0', f'INCONCLUSIVE or failed: {mode} client exit: {status}; see failure logs')
            client_logs = logs(client_id)
            result(mode + ' client:\n' + client_logs)
            all_records[mode] = observations(client_logs, mode)
            audited(inspect(client_id), python['Id'], 'none', [('volume', PROJECT, '/sockets', False)], client_cmd, None, False)
            require(verify_anchor(anchor, python['Id'], anchor_cmd) == (namespace, started), 'anchor changed during client test')
            require(verify_peer(geth_id, anchor, namespace, geth['Id'], [], GETH_ARGS, ['geth']) == geth_started, 'Geth changed during arm')
            require(verify_peer(envoy_id, anchor, namespace, envoy['Id'], mounts, envoy_cmd, ['envoy']) == envoy_started, 'Envoy changed during arm')
            require(fingerprint(path) == config_hash and fingerprint(wasm) == wasm_hash,
                    'artifact changed during arm')
            result(mode + ' Geth and Envoy continuity and artifact hashes verified')
            if mode == 'native':
                result('native conformance qualification host startup-to-client-completion:',
                       'monotonic samples:', host_start, host_end, 'elapsed:', host_end - host_start,
                       'wall samples:', wall_start, wall_end, 'elapsed:', wall_end - wall_start)
                native_elapsed(host_end - host_start, wall_end - wall_start)
            envoy_logs = logs(envoy_id)
            events = [json.loads(line.split('warden_event ', 1)[1]) for line in envoy_logs.splitlines() if 'warden_event ' in line]
            if mode == 'warden':
                check_events(events)
                result('WARDeN decision events (context IDs runtime-scoped, no RPC ID):', json.dumps(events))
            else:
                require(not events, 'unexpected WARDeN event')
            docker('rm', '-f', client_id, envoy_id)
            CREATED_IDS.difference_update((client_id, envoy_id))
    compare_observations(all_records)
    result('offline Geth conformance passed')


def run():
    global DOCKER_HOST
    require(__debug__, 'assertions must be enabled')
    DOCKER_HOST = local_preflight()
    if sys.argv[1:] == ['--preflight']:
        print('validated local Docker endpoint:', DOCKER_HOST, flush=True)
        return
    require(not sys.argv[1:], 'unexpected arguments')
    RESULT.clear()
    EVIDENCE.clear()
    original = None
    try:
        main()
    except BaseException as error:
        original = error
        if isinstance(original, (subprocess.TimeoutExpired, subprocess.CalledProcessError, OutputOverflow)):
            for name, data in (('stdout', original.output), ('stderr', original.stderr)):
                if data:
                    if isinstance(data, bytes):
                        data = data.decode('utf-8', errors='replace')
                    evidence('partial command ' + name + ' (incomplete or truncated):\n' + data + '\n')
    cleanup_error = None
    try:
        cleanup(failed=original is not None)
    except Exception as error:
        cleanup_error = error
    output_error = None
    try:
        if RESULT:
            print(RESULT.decode('utf-8', errors='replace'), end='', flush=True)
        if original is None and cleanup_error is None:
            print('cleanup verified:', PROJECT, flush=True)
    except Exception as error:
        output_error = error
    try:
        if EVIDENCE:
            print(EVIDENCE.decode('utf-8', errors='replace'), file=sys.stderr, flush=True)
    except Exception as error:
        if output_error is None:
            output_error = error
    if original is not None:
        if cleanup_error is not None:
            if original.__cause__ is not None:
                cleanup_error.__cause__ = original.__cause__
            raise original from cleanup_error
        raise original
    if cleanup_error is not None:
        raise cleanup_error
    if output_error is not None:
        raise output_error


if __name__ == '__main__':
    run()
