import copy
import unittest
from pathlib import Path

from geth_fixture import inspect_container, render_config
from geth_netcheck import check_runtime_dns


def valid_receipt(tx='0x' + '11' * 32, block='0x' + '22' * 32, index='0x0'):
    from geth_receipt import SENDER, RECIPIENT
    return {'transactionHash': tx, 'blockHash': block, 'blockNumber': '0x1',
            'transactionIndex': index, 'status': '0x1', 'type': '0x2', 'gasUsed': '0x5208',
            'cumulativeGasUsed': '0x5208', 'effectiveGasPrice': '0x77359400',
            'contractAddress': None, 'logs': [], 'logsBloom': '0x' + '0' * 512,
            'from': SENDER, 'to': RECIPIENT}


def valid_manifest():
    blocks = ['0x' + 'aa' * 32, '0x' + 'bb' * 32]
    datasets = []
    for group, count in enumerate((1, 8)):
        receipts = [valid_receipt('0x' + format(group * 8 + i + 1, '064x'), blocks[group], hex(i)) |
                    {'blockNumber': hex(group + 1), 'cumulativeGasUsed': hex(21000 * (i + 1))} for i in range(count)]
        datasets.append({'blockHash': blocks[group], 'receipts': receipts})
    return dict(zip(('small', 'large'), datasets))


def valid_events():
    entries = [('eth_getBlockReceipts', 'allow', 'within_budget'),
               ('eth_getBlockReceipts', 'allow', 'within_budget'),
               ('eth_getBlockReceipts', 'deny', 'admission_limit'),
               ('debug_traceTransaction', 'deny', 'static_policy'),
               ('debug_traceTransaction', 'deny', 'static_policy')]
    return [{'context_id': i, 'method': method, 'decision': decision, 'reason': reason, 'identity': None}
            for i, (method, decision, reason) in enumerate(entries, 1)]


class InspectionTests(unittest.TestCase):
    def setUp(self):
        self.obj = {
            'Image': 'image-id',
            'HostConfig': {'NetworkMode': 'container:anchor-id', 'Privileged': False, 'PublishAllPorts': False,
                           'PortBindings': {}, 'CapDrop': ['ALL'], 'CapAdd': None,
                           'SecurityOpt': ['no-new-privileges'], 'Devices': [], 'PidMode': '', 'IpcMode': 'private',
                           'Dns': [], 'DnsSearch': [], 'DnsOptions': []},
            'Config': {'Cmd': ['geth'], 'Entrypoint': ['geth'], 'Env': ['PATH=/bin'], 'Volumes': None},
            'NetworkSettings': {'Networks': {}, 'Ports': {}}, 'Mounts': [],
        }

    def check(self, obj):
        inspect_container(obj, 'image-id', 'container:anchor-id', [], ['geth'], ['geth'])

    def test_expected_passes(self):
        self.check(self.obj)

    def test_rejects_mutations(self):
        changes = [
            ('HostConfig', 'NetworkMode', 'bridge'), ('HostConfig', 'NetworkMode', 'container:other'),
            ('HostConfig', 'Privileged', True), ('HostConfig', 'PortBindings', {'8545/tcp': [{'HostPort': '8545'}]}),
            ('HostConfig', 'PublishAllPorts', True), ('HostConfig', 'CapAdd', ['NET_ADMIN']),
            ('HostConfig', 'CapDrop', []), ('HostConfig', 'SecurityOpt', ['no-new-privileges', 'seccomp=unconfined']),
            ('HostConfig', 'Devices', [{'PathOnHost': '/dev/null'}]), ('HostConfig', 'PidMode', 'host'),
            ('HostConfig', 'IpcMode', 'host'), ('HostConfig', 'VolumesFrom', ['other']),
            ('NetworkSettings', 'Networks', {'bridge': {}}),
            ('NetworkSettings', 'Ports', {'8545/tcp': [{'HostPort': '8545'}]}),
            ('Config', 'Env', ['HTTPS_PROXY=http://example.invalid']), ('Config', 'Volumes', {'/data': {}}),
            ('Config', 'Cmd', ['geth', '--http.addr=0.0.0.0']),
        ]
        for section, key, value in changes:
            with self.subTest(section=section, key=key, value=value):
                obj = copy.deepcopy(self.obj)
                obj[section][key] = value
                with self.assertRaises(RuntimeError):
                    self.check(obj)
        for mount in [
            {'Type': 'bind', 'Source': '/var/run/docker.sock', 'Destination': '/sock', 'RW': True},
            {'Type': 'volume', 'Name': 'other', 'Destination': '/wallet', 'RW': False},
        ]:
            with self.subTest(mount=mount):
                obj = copy.deepcopy(self.obj)
                obj['Mounts'] = [mount]
                with self.assertRaises(RuntimeError):
                    self.check(obj)

    def test_none_namespace_and_dns(self):
        obj = copy.deepcopy(self.obj)
        obj['HostConfig'].update(NetworkMode='none', Dns=['127.0.0.1'])
        inspect_container(obj, 'image-id', 'none', [], ['geth'], ['geth'])
        for section, key, value in [
            ('HostConfig', 'Dns', ['8.8.8.8']),
            ('HostConfig', 'DnsSearch', ['example.com']),
            ('NetworkSettings', 'Networks', {'bridge': {}}),
        ]:
            bad = copy.deepcopy(obj)
            bad[section][key] = value
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                inspect_container(bad, 'image-id', 'none', [], ['geth'], ['geth'])

    def test_exact_mount_read_only(self):
        obj = copy.deepcopy(self.obj)
        obj['Mounts'] = [{'Type': 'volume', 'Name': 'project', 'Destination': '/sockets', 'RW': False}]
        inspect_container(obj, 'image-id', 'container:anchor-id', [('volume', 'project', '/sockets', False)], ['geth'], ['geth'])
        obj['Mounts'][0]['RW'] = True
        with self.assertRaises(RuntimeError):
            inspect_container(obj, 'image-id', 'container:anchor-id', [('volume', 'project', '/sockets', False)], ['geth'], ['geth'])

    def test_dns_fail_closed(self):
        check_runtime_dns('nameserver 127.0.0.1\n')
        for config in ('', 'nameserver 8.8.8.8', 'nameserver 127.0.0.1\nsearch example.com'):
            with self.subTest(config=config), self.assertRaises(RuntimeError):
                check_runtime_dns(config)

    def test_render_all_configs_and_fail_on_shape_change(self):
        root = Path(__file__).resolve().parent.parent
        for name in ('envoy.yaml', 'native.yaml', 'buffer-only.yaml'):
            text = (root / 'envoy' / name).read_text()
            output = render_config(text, '/sockets/test.sock')
            self.assertIn('path: /sockets/test.sock', output)
            self.assertIn('address: 127.0.0.1', output)
            self.assertIn('type: STATIC', output)
            with self.assertRaises(RuntimeError):
                render_config(text.replace('type: STRICT_DNS', 'type: STATIC'), '/sockets/test.sock')

class NetcheckTests(unittest.TestCase):
    def run_probe(self, *, flags=None, routes='', ipv6_routes='', ipv6_addresses='', dns='nameserver 127.0.0.1\n', env=None):
        from unittest.mock import patch, mock_open
        import geth_netcheck
        files = {
            '/sys/class/net/lo/flags': '0x9', '/sys/class/net/tun0/flags': '0x0',
            '/proc/net/route': 'header\n' + routes, '/proc/net/ipv6_route': ipv6_routes,
            '/proc/net/if_inet6': ipv6_addresses, '/etc/resolv.conf': dns,
        }
        files.update(flags or {})
        def open_file(path, *args, **kwargs):
            return mock_open(read_data=files[path])()
        with patch('geth_netcheck.os.listdir', return_value=['lo', 'tun0']), \
             patch('geth_netcheck.os.path.isfile', side_effect=lambda path: path in files), \
             patch('builtins.open', side_effect=open_file), \
             patch('geth_netcheck.os.readlink', return_value='net:[123]'), \
             patch.dict('os.environ', env or {}, clear=True):
            return geth_netcheck.netcheck()

    def test_routes_interfaces_dns_and_proxy(self):
        loop = '00000000000000000000000000000001'
        zero = '0' * 32
        def route(destination, prefix, flags, iface):
            return f'{destination} {prefix} {zero} 00 {zero} 00000000 00000000 00000000 {flags} {iface}\n'
        self.assertEqual(self.run_probe(ipv6_routes=route(zero, '00', '00000201', 'lo') + route(loop, '80', '00000001', 'lo'), ipv6_addresses=f'{loop} 01 80 10 80 lo\n'), 'net:[123]')
        bad = [
            {'flags': {'/sys/class/net/tun0/flags': '0x1'}},
            {'routes': 'eth0 00000000\n'},
            {'ipv6_routes': route(zero, '00', '00000001', 'eth0')},
            {'ipv6_routes': route(loop, '00', '00000001', 'lo')},
            {'ipv6_addresses': f'{loop} 01 80 10 80 eth0\n'},
            {'ipv6_addresses': f'{zero} 01 80 10 80 lo\n'},
            {'dns': 'nameserver 192.0.2.1\n'}, {'env': {'HTTPS_PROXY': 'http://proxy'}},
        ]
        for mutation in bad:
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                self.run_probe(**mutation)


class ClientEnvelopeTests(unittest.TestCase):
    def test_success_and_error_envelopes(self):
        from geth_client import valid_result, valid_error
        for check, valid in ((lambda r: valid_result(r, 1, 'ok'), {'jsonrpc': '2.0', 'id': 1, 'result': 'ok'}),
                             (lambda r: valid_error(r, 200, 1, -32601), {'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32601, 'message': 'denied'}})):
            self.assertTrue(check({'status': 200, 'json': valid}))
            for mutation in ({'id': True}, {'jsonrpc': '1.0'}, {'jsonrpc': None},
                             {'result': 'ok', 'error': {'code': -32601, 'message': 'denied'}}):
                with self.subTest(mutation=mutation):
                    self.assertFalse(check({'status': 200, 'json': valid | mutation}))
            missing = dict(valid)
            del missing['jsonrpc']
            self.assertFalse(check({'status': 200, 'json': missing}))
        for error in ({'code': -32601}, {'code': True, 'message': 'bad'}):
            self.assertFalse(valid_error({'status': 200, 'json': {'jsonrpc': '2.0', 'id': 1, 'error': error}}, 200, 1, -32601))
        self.assertFalse(valid_error({'status': 400, 'json': {'jsonrpc': '2.0', 'error': {'code': -32600, 'message': 'bad'}}}, 400, None, -32600))




class RunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location('geth_runner', Path(__file__).with_name('run-geth-conformance.py'))
        cls.runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.runner)

    def test_local_context_and_overrides(self):
        import json
        import stat
        from types import SimpleNamespace
        from unittest.mock import patch
        r = self.runner
        context = {'Name': 'desktop-linux', 'Endpoints': {'docker': {'Host': 'unix:///tmp/docker.sock'}}}
        def output(args, **kwargs):
            return 'desktop-linux\n' if args[-1] == 'show' else json.dumps([context])
        with patch.dict('os.environ', {}, clear=True), patch.object(r, 'capture', side_effect=output) as call, patch.object(r.os, 'stat', return_value=SimpleNamespace(st_mode=stat.S_IFSOCK)):
            self.assertEqual(r.local_preflight(), 'unix:///tmp/docker.sock')
            for key in ('DOCKER_HOST', 'DOCKER_CONTEXT', 'DOCKER_TLS', 'DOCKER_TLS_VERIFY', 'DOCKER_CERT_PATH', 'DOCKER_SSH_COMMAND'):
                with self.subTest(key=key), patch.dict('os.environ', {key: 'x'}):
                    call.reset_mock()
                    with self.assertRaises(RuntimeError):
                        r.local_preflight()
                    call.assert_not_called()
            for host in ('tcp://localhost:2375', 'ssh://remote', 'unix://remote/tmp/sock', 'unix:///tmp/sock?x=1'):
                context['Endpoints']['docker']['Host'] = host
                with self.subTest(host=host), self.assertRaises(RuntimeError):
                    r.local_preflight()
            context['Endpoints']['docker']['Host'] = 'unix:///tmp/docker.sock'
            context['Endpoints']['docker']['SkipTLSVerify'] = True
            with self.assertRaises(RuntimeError):
                r.local_preflight()
            context['Endpoints']['docker']['SkipTLSVerify'] = False
            with patch.object(r.os, 'stat', return_value=SimpleNamespace(st_mode=stat.S_IFREG)), self.assertRaises(RuntimeError):
                r.local_preflight()
            context['Name'] = 'different'
            with self.assertRaises(RuntimeError):
                r.local_preflight()

    def test_context_retarget_does_not_redirect_daemon_calls(self):
        import json
        import stat
        from types import SimpleNamespace
        from unittest.mock import patch
        r = self.runner
        context = {'Name': 'desktop-linux', 'Endpoints': {'docker': {'Host': 'unix:///tmp/original.sock'}}}
        calls = []
        listings = []
        def output(args, **kwargs):
            calls.append(args)
            if args == ['docker', 'context', 'show']:
                return 'desktop-linux'
            if args[:3] == ['docker', 'context', 'inspect']:
                return json.dumps([context])
            self.assertEqual(args[:3], ['docker', '--host', 'unix:///tmp/original.sock'])
            if args[3] == 'inspect':
                return json.dumps([{'Id': args[4], 'Name': args[4], 'Config': {'Labels': {r.LABEL: r.PROJECT}}, 'State': {'Running': False}}])
            if args[3] == 'ps':
                listings.append(True)
                return 'anchor' if len(listings) == 1 else ''
            return ''
        def main():
            context['Endpoints']['docker']['Host'] = 'tcp://remote:2375'
            r.docker('image', 'inspect', 'image')
            r.logs('anchor')
            raise ValueError('test failure')
        with patch.dict('os.environ', {}, clear=True), patch.object(r.os, 'stat', return_value=SimpleNamespace(st_mode=stat.S_IFSOCK)), patch.object(r, 'capture', side_effect=output), patch.object(r, 'main', side_effect=main), patch.object(r, 'GETH_ID', None), patch.object(r, 'ANCHOR_ID', 'anchor'), patch('sys.argv', ['runner']):
            with self.assertRaisesRegex(ValueError, 'test failure'):
                r.run()
        self.assertEqual(sum(args[:2] == ['docker', 'context'] for args in calls), 2)
        self.assertTrue(any(args[3:5] == ['logs', 'anchor'] for args in calls if args[:2] == ['docker', '--host']))
        self.assertTrue(any(args[3:7] == ['logs', '--tail', '60', 'anchor'] for args in calls if args[:2] == ['docker', '--host']))
        self.assertTrue(any(args[3:6] == ['rm', '-f', 'anchor'] for args in calls if args[:2] == ['docker', '--host']))

    def test_create_audit_revalidate_start_order_and_failed_gates(self):
        from unittest.mock import patch
        r = self.runner
        geth = {'Id': 'geth-image', 'RepoDigests': [r.GETH_IMAGE], 'Config': {'Labels': {'version': '1.17.11-stable', 'commit': r.GETH_COMMIT}, 'Volumes': None}}
        python = {'Id': 'python-image', 'Config': {'Volumes': None, 'Entrypoint': None}}
        envoy = {'Id': 'envoy-image', 'Config': {'Volumes': None}}
        for failure in ('none', 'audit', 'anchor', 'started'):
            calls = []
            def create(name, args):
                calls.append('create ' + name)
                return name
            def audited(obj, *args):
                calls.append('audit ' + obj)
                if obj == 'geth' and failure == 'audit':
                    raise RuntimeError('failed audit')
            def verify(*args):
                calls.append('verify anchor')
                if failure == 'anchor' and calls.count('verify anchor') == 2:
                    return ('net:[changed]', 'changed')
                if failure == 'started' and calls.count('verify anchor') == 2:
                    return ('net:[1]', 'changed')
                return ('net:[1]', 'start')
            def docker(*args, **kwargs):
                calls.append(' '.join(args))
                return ''
            def peer(*args):
                calls.append('peer')
                raise RuntimeError('stop after start')
            with self.subTest(failure=failure), patch.object(r, 'image', side_effect=[geth, python, envoy]), patch.object(r, 'create', side_effect=create), patch.object(r, 'inspect', side_effect=lambda x: x), patch.object(r, 'audited', side_effect=audited), patch.object(r, 'verify_anchor', side_effect=verify), patch.object(r, 'verify_peer', side_effect=peer), patch.object(r, 'docker', side_effect=docker), patch.object(Path, 'is_file', return_value=True), patch.object(Path, 'is_symlink', return_value=False), patch.object(r, 'fingerprint', return_value='hash'):
                with self.assertRaises(RuntimeError):
                    r.main()
            expected = ['create anchor', 'audit anchor', 'start anchor', 'verify anchor', 'create geth', 'audit geth']
            if failure != 'audit':
                expected.append('verify anchor')
            if failure == 'none':
                expected += ['start geth', 'peer']
            self.assertEqual(calls, expected)

    def test_cleanup_failure_order_and_original_exception(self):
        import json
        import subprocess
        from unittest.mock import patch
        r = self.runner
        calls = []
        containers = ['anchor', 'client', 'envoy', 'geth']
        def inspect(container, timeout=30):
            calls.append('inspect ' + container)
            return {'Id': container, 'Name': container, 'Config': {'Labels': {r.LABEL: r.PROJECT}}, 'State': {'Running': True}}
        def docker(*args, **kwargs):
            calls.append(' '.join(args))
            if args[0] == 'stop':
                raise RuntimeError('stop failed')
            if args[:2] == ('rm', '-f') and args[2] == 'client':
                raise RuntimeError('remove failed')
            if args[0] == 'ps':
                return ' '.join(containers)
            if args[:2] == ('volume', 'ls'):
                return r.PROJECT
            if args[:2] == ('volume', 'inspect'):
                return json.dumps([{'Labels': {r.LABEL: r.PROJECT}}])
            return ''
        def logs(*args, **kwargs):
            calls.append('logs')
            raise subprocess.TimeoutExpired('logs', 5)
        with patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'DOCKER_HOST', 'unix:///tmp/docker.sock'), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch.object(r, 'capture', side_effect=logs):
            with self.assertRaisesRegex(RuntimeError, 'stop Geth.*diagnostics.*remove container'):
                r.cleanup(failed=True)
        self.assertLess(calls.index('stop --time 1 geth'), calls.index('logs'))
        self.assertLess(calls.index('rm -f geth'), calls.index('logs'))
        self.assertIn('rm -f envoy', calls)
        self.assertNotIn('rm -f anchor', calls)
        self.assertEqual(calls.count('rm -f geth'), 1)
        self.assertEqual(calls.count('rm -f envoy'), 1)
        self.assertIn('volume rm ' + r.PROJECT, calls)
        self.assertEqual(sum(c.startswith('ps ') for c in calls), 3)
        with patch.object(r, 'local_preflight', return_value='desktop-linux'), patch.object(r, 'main', side_effect=ValueError('original')), patch.object(r, 'cleanup', side_effect=RuntimeError('cleanup failure')), patch('sys.argv', ['runner']):
            with self.assertRaisesRegex(ValueError, 'original') as result:
                r.run()
            self.assertIn('cleanup failure', str(result.exception.__cause__))
        with patch.object(r, 'local_preflight', side_effect=RuntimeError('preflight')), patch.object(r, 'cleanup') as cleanup, patch('sys.argv', ['runner']):
            with self.assertRaisesRegex(RuntimeError, 'preflight'):
                r.run()
            cleanup.assert_not_called()

    def test_cleanup_successful_stop_before_log_timeout_and_ownership(self):
        import subprocess
        from unittest.mock import patch
        r = self.runner
        calls = []
        def inspect(container, timeout=30):
            label = 'other' if container == 'intruder' else r.PROJECT
            return {'Id': container, 'Name': container, 'Config': {'Labels': {r.LABEL: label}}, 'State': {'Running': True}}
        def docker(*args, **kwargs):
            calls.append(' '.join(args))
            if args[0] == 'ps':
                return 'geth intruder anchor'
            return ''
        def logs(*args, **kwargs):
            calls.append('logs')
            raise subprocess.TimeoutExpired('logs', 5)
        with patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch.object(r, 'capture', side_effect=logs):
            with self.assertRaisesRegex(RuntimeError, 'diagnostics.*ownership mismatch'):
                r.cleanup(failed=True)
        self.assertLess(calls.index('stop --time 1 geth'), calls.index('logs'))
        self.assertNotIn('rm -f intruder', calls)
        self.assertIn('rm -f geth', calls)
        self.assertNotIn('rm -f anchor', calls)

    def test_cleanup_retry_and_failed_initial_listing(self):
        import json
        import subprocess
        from unittest.mock import patch
        r = self.runner
        for recovered in (False, True):
            calls = []
            attempts = {'remove': 0, 'list': 0}
            def inspect(container, timeout=30):
                calls.append('inspect ' + container)
                label = 'other' if container == 'intruder' else r.PROJECT
                return {'Id': container, 'Name': container, 'Config': {'Labels': {r.LABEL: label}}, 'State': {'Running': True}}
            def docker(*args, **kwargs):
                calls.append(' '.join(args))
                if args[0] == 'stop':
                    raise subprocess.TimeoutExpired('stop', 5)
                if args[:3] == ('rm', '-f', 'geth'):
                    attempts['remove'] += 1
                    if not recovered or attempts['remove'] == 1:
                        raise subprocess.TimeoutExpired('rm', 10)
                if args[0] == 'ps':
                    attempts['list'] += 1
                    if attempts['list'] == 1:
                        raise RuntimeError('initial list failed')
                    if attempts['list'] == 2:
                        return 'peer intruder anchor' if recovered else 'geth peer intruder anchor'
                    return 'intruder' if recovered else 'geth intruder'
                if args[:2] == ('volume', 'ls'):
                    return r.PROJECT if calls.count('volume ls -q --filter label=' + r.LABEL + '=' + r.PROJECT) == 1 else ''
                if args[:2] == ('volume', 'inspect'):
                    return json.dumps([{'Labels': {r.LABEL: r.PROJECT}}])
                return ''
            def logs(*args, **kwargs):
                calls.append('logs')
                return ''
            with self.subTest(recovered=recovered), patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch.object(r, 'capture', side_effect=logs):
                with self.assertRaises(RuntimeError) as error:
                    r.cleanup(failed=True)
            message = str(error.exception)
            self.assertIn('stop Geth', message)
            self.assertIn('remove Geth after failed stop', message)
            self.assertIn('list containers: initial list failed', message)
            self.assertGreaterEqual(attempts['remove'], 2)
            self.assertLess(calls.index('rm -f geth'), next(i for i, call in enumerate(calls) if call.startswith('ps ')))
            self.assertIn('rm -f peer', calls)
            self.assertNotIn('rm -f anchor', calls)
            self.assertIn('fixture cleanup incomplete', message)
            self.assertIn('ownership mismatch', message)
            self.assertIn('volume rm ' + r.PROJECT, calls)
            self.assertEqual(attempts['list'], 4)
            if recovered:
                self.assertIn('logs', calls)
                self.assertLess([i for i, call in enumerate(calls) if call == 'rm -f geth'][1], calls.index('logs'))
            else:
                self.assertNotIn('logs', calls)
                self.assertIn('retry removal of Geth', message)
                self.assertIn('diagnostics skipped', message)
                self.assertIn('geth', message)
            self.assertNotIn('rm -f intruder', calls)

    def test_create_tracks_successful_ids(self):
        from unittest.mock import patch
        r = self.runner
        with patch.object(r, 'CREATED_IDS', set(), create=True), patch.object(r, 'docker', side_effect=['anchor-id', 'peer-id', RuntimeError('create failed')]):
            self.assertEqual(r.create('anchor', []), 'anchor-id')
            self.assertEqual(r.create('peer', []), 'peer-id')
            with self.assertRaisesRegex(RuntimeError, 'create failed'):
                r.create('failed', [])
            self.assertEqual(r.CREATED_IDS, {'anchor-id', 'peer-id'})

    def test_cleanup_late_listing_recovery_removes_peers_before_anchor(self):
        from unittest.mock import patch
        r = self.runner
        for geth_recovers in (False, True):
            calls = []
            remaining = {'anchor', 'geth', 'envoy', 'client', 'unknown', 'intruder', 'wrong-id'}
            counts = {'list': 0, 'geth_rm': 0}
            def inspect(container, timeout=30):
                calls.append('inspect ' + container)
                if container not in remaining:
                    raise RuntimeError('already removed')
                label = 'other' if container == 'intruder' else r.PROJECT
                identity = 'different' if container == 'wrong-id' else container
                return {'Id': identity, 'Name': container, 'Config': {'Labels': {r.LABEL: label}}, 'State': {'Running': True}}
            def docker(*args, **kwargs):
                calls.append(' '.join(args))
                if args[0] == 'stop' and geth_recovers:
                    raise RuntimeError('stop unavailable')
                if args[0] == 'ps':
                    counts['list'] += 1
                    if counts['list'] <= 2:
                        raise RuntimeError('listing unavailable')
                    return ' '.join(sorted(remaining))
                if args[:2] == ('rm', '-f'):
                    container = args[2]
                    if container == 'geth':
                        counts['geth_rm'] += 1
                        if geth_recovers and counts['geth_rm'] <= 3:
                            raise RuntimeError('remove unavailable')
                    remaining.remove(container)
                return ''
            def logs(*args, **kwargs):
                calls.append('logs')
                return ''
            with self.subTest(geth_recovers=geth_recovers), patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'CREATED_IDS', {'anchor', 'geth', 'envoy', 'client'}, create=True), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch.object(r, 'capture', side_effect=logs):
                with self.assertRaises(RuntimeError) as error:
                    r.cleanup(failed=True)
            message = str(error.exception)
            self.assertIn('list containers: listing unavailable', message)
            self.assertIn('retry list containers: listing unavailable', message)
            self.assertIn('ownership mismatch', message)
            self.assertEqual(remaining, {'anchor', 'intruder', 'wrong-id'})
            self.assertNotIn('rm -f intruder', calls)
            self.assertNotIn('rm -f wrong-id', calls)
            self.assertNotIn('rm -f anchor', calls)
            self.assertIn('fixture cleanup incomplete', message)
            for peer in ('envoy', 'client', 'unknown'):
                self.assertEqual(calls.count('rm -f ' + peer), 1)
            self.assertEqual(counts['list'], 4)
            if geth_recovers:
                self.assertIn('stop Geth', message)
                self.assertIn('retry removal of Geth', message)
                self.assertIn('diagnostics skipped', message)
                self.assertNotIn('logs', calls)
                self.assertEqual(counts['geth_rm'], 4)
            else:
                self.assertEqual(counts['geth_rm'], 1)
                self.assertIn('logs', calls)

    def test_cleanup_failure_then_recovery_requires_all_peers_removed(self):
        from unittest.mock import patch
        r = self.runner
        for failing_peer in ('geth', 'peer'):
            for recovers in (False, True):
                calls = []
                remaining = {'anchor', 'geth', 'peer', 'unknown'}
                counts = {'list': 0, 'remove': 0}
                def inspect(container, timeout=30):
                    if container not in remaining:
                        raise RuntimeError('already removed')
                    return {'Id': container, 'Name': container, 'Config': {'Labels': {r.LABEL: r.PROJECT}}, 'State': {'Running': True}}
                def docker(*args, **kwargs):
                    calls.append(' '.join(args))
                    if args[0] == 'stop' and failing_peer == 'geth':
                        raise RuntimeError('stop unavailable')
                    if args[0] == 'ps':
                        counts['list'] += 1
                        if counts['list'] <= 2:
                            raise RuntimeError('listing unavailable')
                        return ' '.join(sorted(remaining))
                    if args[:2] == ('rm', '-f'):
                        container = args[2]
                        if container == failing_peer:
                            counts['remove'] += 1
                            if not recovers or counts['remove'] < (4 if failing_peer == 'geth' else 2):
                                raise RuntimeError('remove unavailable')
                        remaining.remove(container)
                    return ''
                def logs(*args, **kwargs):
                    calls.append('logs')
                    return ''
                with self.subTest(failing_peer=failing_peer, recovers=recovers), patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'CREATED_IDS', {'anchor', 'geth', 'peer'}), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch.object(r, 'capture', side_effect=logs):
                    with self.assertRaises(RuntimeError) as error:
                        r.cleanup(failed=True)
                    self.assertEqual(counts['remove'], 4 if failing_peer == 'geth' else 2)
                    self.assertIn('rm -f unknown', calls)
                    if failing_peer == 'geth':
                        self.assertNotIn('logs', calls)
                        self.assertIn('diagnostics skipped', str(error.exception))
                    if recovers:
                        self.assertEqual(remaining, set())
                        for peer in ('geth', 'peer', 'unknown'):
                            self.assertLess(max(i for i, call in enumerate(calls) if call == 'rm -f ' + peer), calls.index('rm -f anchor'))
                    else:
                        self.assertEqual(remaining, {'anchor', failing_peer})
                        self.assertNotIn('rm -f anchor', calls)
                        self.assertIn('fixture cleanup incomplete', str(error.exception))
                        self.assertIn(failing_peer, str(error.exception))

    def test_cleanup_unavailable_listing_fails_without_removing_anchor(self):
        from unittest.mock import patch
        r = self.runner
        calls = []
        def inspect(container, timeout=30):
            return {'Id': container, 'Name': container, 'Config': {'Labels': {r.LABEL: r.PROJECT}}, 'State': {'Running': False}}
        def docker(*args, **kwargs):
            calls.append(' '.join(args))
            if args[0] == 'ps':
                raise RuntimeError('listing unavailable')
            return ''
        with patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'CREATED_IDS', {'geth', 'anchor', 'peer'}, create=True), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch('builtins.print') as output:
            with self.assertRaisesRegex(RuntimeError, 'cleanup.*listing|listing.*cleanup'):
                r.cleanup()
        self.assertIn('rm -f peer', calls)
        self.assertNotIn('rm -f anchor', calls)
        self.assertFalse(any('cleanup verified' in str(call) for call in output.call_args_list))

    def test_cleanup_refuses_unowned_tracked_geth(self):
        from unittest.mock import patch
        r = self.runner
        calls = []
        def inspect(container, timeout=30):
            label = 'other' if container == 'geth' else r.PROJECT
            return {'Id': container, 'Name': container, 'Config': {'Labels': {r.LABEL: label}}, 'State': {'Running': True}}
        def docker(*args, **kwargs):
            calls.append(' '.join(args))
            if args[0] == 'ps':
                return 'geth peer anchor'
            return ''
        with patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch.object(r, 'capture') as logs:
            with self.assertRaises(RuntimeError) as error:
                r.cleanup(failed=True)
        self.assertIn('ownership mismatch', str(error.exception))
        self.assertIn('diagnostics skipped', str(error.exception))
        logs.assert_not_called()
        self.assertNotIn('stop --time 1 geth', calls)
        self.assertNotIn('rm -f geth', calls)
        self.assertIn('rm -f peer', calls)
        self.assertNotIn('rm -f anchor', calls)
        self.assertIn('fixture cleanup incomplete', str(error.exception))

    def test_optimized_entry_fails(self):
        import os
        import subprocess
        import sys
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'docker').write_text('#!/bin/sh\necho called >> "$WARDEN_BLOCKED"\nexit 1\n')
            (root / 'docker').chmod(0o755)
            (root / 'sitecustomize.py').write_text(
                'import os, socket, subprocess\n'
                'open(os.environ["WARDEN_LOADED"], "w").close()\n'
                'def blocked(*args, **kwargs):\n'
                '    open(os.environ["WARDEN_BLOCKED"], "a").write("blocked\\n")\n'
                '    raise RuntimeError("test blocked subprocess or socket")\n'
                'class BlockedSocket(socket.socket):\n'
                '    def __init__(self, *args, **kwargs): blocked(*args, **kwargs)\n'
                'socket.socket = BlockedSocket\n'
                'socket.create_connection = socket.getaddrinfo = blocked\n'
                'subprocess.Popen = blocked\n'
            )
            env = os.environ | {'PATH': directory, 'PYTHONPATH': directory, 'PYTHONNOUSERSITE': '1',
                                'WARDEN_BLOCKED': str(root / 'blocked'), 'WARDEN_LOADED': str(root / 'loaded'),
                                'WARDEN_TEST_MODE': 'native'}
            probe = ('import socket, subprocess\n'
                     'for action in (lambda: socket.socket(), lambda: subprocess.run(["docker", "ps"])):\n'
                     '    try: action()\n'
                     '    except RuntimeError as error: assert "test blocked" in str(error)\n'
                     '    else: raise RuntimeError("sandbox did not block operation")\n')
            subprocess.run([sys.executable, '-B', '-c', probe], env=env, capture_output=True, text=True, check=True, timeout=10)
            self.assertEqual((root / 'blocked').read_text(), 'blocked\nblocked\n')
            (root / 'blocked').unlink()
            for script in ('run-geth-conformance.py', 'geth_client.py', 'run-smoke.py', 'smoke-test.py'):
                (root / 'loaded').unlink(missing_ok=True)
                result = subprocess.run([sys.executable, '-O', '-B', str(Path(__file__).with_name(script))], env=env, capture_output=True, text=True, timeout=10)
                self.assertTrue((root / 'loaded').exists(), script)
                self.assertNotEqual(result.returncode, 0, script)
                self.assertIn('assertions', result.stderr, (script, result.stderr))
                self.assertFalse((root / 'blocked').exists(), script)


class SeedTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location('seed_test_runner', Path(__file__).with_name('run-geth-conformance.py'))
        cls.runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.runner)

    def test_namespace_rejected_before_rpc(self):
        from unittest.mock import patch
        import geth_seed as seed
        with patch.object(seed, 'netcheck', return_value='net:[wrong]', create=True), patch.object(seed, 'rpc') as rpc, patch('sys.argv', ['seed', 'net:[expected]']):
            with self.assertRaises(RuntimeError):
                seed.main()
            rpc.assert_not_called()



    def test_poll_receipt_complete_mutations_and_deadline(self):
        from unittest.mock import patch
        import geth_seed as seed
        tx = '0x' + '11' * 32
        receipt = valid_receipt(tx)
        with patch.object(seed, 'rpc', return_value=receipt):
            self.assertEqual(seed.poll_receipt(tx), receipt)
        mutations = {'transactionHash': '0x' + '33' * 32, 'blockHash': 'wrong', 'blockNumber': '0x01',
                     'transactionIndex': '0x01', 'status': '0x0', 'type': '0x0', 'gasUsed': '0x1',
                     'cumulativeGasUsed': '0x1', 'effectiveGasPrice': 'bad', 'contractAddress': '0x0',
                     'logs': [{}], 'logsBloom': '0x' + '0' * 510, 'from': 'wrong', 'to': 'wrong'}
        for field, value in mutations.items():
            for missing in (False, True):
                changed = dict(receipt)
                if missing:
                    del changed[field]
                else:
                    changed[field] = value
                with self.subTest(field=field, missing=missing), patch.object(seed, 'rpc', return_value=changed):
                    with self.assertRaises(RuntimeError):
                        seed.poll_receipt(tx)
        with patch.object(seed, 'rpc', return_value=receipt) as rpc, patch.object(seed.time, 'monotonic', side_effect=[0, 1, 31]):
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                seed.poll_receipt(tx)
            self.assertEqual(rpc.call_count, 1)
        with patch.object(seed, 'rpc') as rpc, patch.object(seed.time, 'monotonic', side_effect=[0, 31]):
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                seed.poll_receipt(tx)
            rpc.assert_not_called()

    def test_effective_gas_price_bounds(self):
        from unittest.mock import patch
        import geth_seed as seed
        for price in ('0x3b9aca00', '0x77359400'):
            receipt = valid_receipt() | {'effectiveGasPrice': price}
            with self.subTest(price=price), patch.object(seed, 'rpc', return_value=receipt):
                self.assertEqual(seed.poll_receipt(receipt['transactionHash']), receipt)
        for price in ('0x3b9ac9ff', '0x77359401'):
            receipt = valid_receipt() | {'effectiveGasPrice': price}
            with self.subTest(price=price), patch.object(seed, 'rpc', return_value=receipt), self.assertRaisesRegex(RuntimeError, 'effective gas price'):
                seed.poll_receipt(receipt['transactionHash'])



    def test_http_destination_and_host(self):
        from unittest.mock import patch, MagicMock
        import geth_seed as seed
        connection = MagicMock()
        connection.getresponse.return_value.status = 200
        connection.getresponse.return_value.length = 0
        connection.getresponse.return_value.getheaders.side_effect = lambda: [('Content-Length', str(len(connection.getresponse.return_value.read.return_value)))]
        connection.getresponse.return_value.read.return_value = b'{"jsonrpc":"2.0","id":1,"result":"ok"}'
        with patch.object(seed.http.client, 'HTTPConnection', return_value=connection) as constructor:
            self.assertEqual(seed.rpc('eth_chainId', []), 'ok')
        constructor.assert_called_once_with('127.0.0.1', 8545, timeout=3)
        self.assertEqual(connection.request.call_args.args[3]['Host'], 'localhost')
        connection.close.assert_called_once()

    def test_runner_seed_verifies_before_after_and_failure(self):
        from unittest.mock import patch
        r = self.runner
        manifest = '{"small":{"blockHash":"0xabc","receipts":[{}]},"large":{"blockHash":"0xdef","receipts":[{},{},{},{},{},{},{},{}]}}'
        for failure in ('none', 'before', 'seed', 'after', 'geth-before', 'geth-after'):
            calls = []
            def anchor(*args):
                calls.append('anchor')
                if failure == 'before' and calls.count('anchor') == 1 or failure == 'after' and calls.count('anchor') == 2:
                    return ('different', 'start')
                return ('net:[1]', 'start')
            def peer(*args):
                calls.append('peer')
                if failure == 'geth-before' and calls.count('peer') == 1 or failure == 'geth-after' and calls.count('peer') == 2:
                    return 'changed'
                return 'geth-start'
            def docker(*args, **kwargs):
                calls.append('seed')
                if failure == 'seed':
                    raise RuntimeError('send failed')
                return manifest
            state = {'State': {'Running': False}}
            with self.subTest(failure=failure), patch.object(r, 'owned', return_value=state), patch.object(r, 'verify_anchor', side_effect=anchor), patch.object(r, 'verify_peer', side_effect=peer), patch.object(r, 'docker', side_effect=docker):
                if failure == 'none':
                    self.assertEqual(r.seed('anchor', 'geth', 'net:[1]', 'start', 'geth-start', 'python', 'image', []), manifest)
                else:
                    with self.assertRaises(RuntimeError):
                        r.seed('anchor', 'geth', 'net:[1]', 'start', 'geth-start', 'python', 'image', [])
            self.assertEqual(calls, {'none': ['anchor', 'peer', 'seed', 'anchor', 'peer'],
                                     'before': ['anchor'], 'seed': ['anchor', 'peer', 'seed'],
                                     'after': ['anchor', 'peer', 'seed', 'anchor'],
                                     'geth-before': ['anchor', 'peer'],
                                     'geth-after': ['anchor', 'peer', 'seed', 'anchor', 'peer']}[failure])

    def test_main_never_starts_arms_after_seed_failure(self):
        from unittest.mock import patch
        r = self.runner
        geth = {'Id': 'geth-image', 'RepoDigests': [r.GETH_IMAGE], 'Config': {'Labels': {'version': '1.17.11-stable', 'commit': r.GETH_COMMIT}, 'Volumes': None}}
        python = {'Id': 'python-image', 'Config': {'Volumes': None, 'Entrypoint': None}}
        envoy = {'Id': 'envoy-image', 'Config': {'Volumes': None}}
        calls = []
        def create(name, args):
            calls.append('create ' + name)
            return name
        def docker(*args, **kwargs):
            calls.append(' '.join(args))
            return ''
        def seed(*args):
            calls.append('seed')
            raise RuntimeError('seed failure')
        with patch.object(r, 'image', side_effect=[geth, python, envoy]), patch.object(r, 'create', side_effect=create), \
             patch.object(r, 'inspect', side_effect=lambda x: x), patch.object(r, 'audited'), \
             patch.object(r, 'verify_anchor', return_value=('net:[1]', 'start')), patch.object(r, 'verify_peer'), \
             patch.object(r, 'docker', side_effect=docker), patch.object(r, 'seed', side_effect=seed), \
             patch.object(Path, 'is_file', return_value=True), patch.object(Path, 'is_symlink', return_value=False), patch.object(r, 'fingerprint', return_value='hash'):
            with self.assertRaisesRegex(RuntimeError, 'seed failure'):
                r.main()
        self.assertEqual(calls, ['create anchor', 'start anchor', 'create geth', 'start geth', 'seed'])

    def test_main_propagates_valid_seed_manifest_to_all_arms(self):
        import json
        from unittest.mock import patch
        r = self.runner
        geth = {'Id': 'geth-image', 'RepoDigests': [r.GETH_IMAGE], 'Config': {'Labels': {'version': '1.17.11-stable', 'commit': r.GETH_COMMIT}, 'Volumes': None}}
        python = {'Id': 'python-image', 'Config': {'Volumes': None, 'Entrypoint': None}}
        envoy = {'Id': 'envoy-image', 'Config': {'Volumes': None}}
        manifest = json.dumps(valid_manifest())
        events, commands = [], []
        def create(name, args):
            events.append('create ' + name)
            if name.endswith('-client'):
                commands.append(args[args.index('python-image') + 1:])
            return name
        def docker(*args, **kwargs):
            if args[:2] == ('volume', 'create'): return r.PROJECT
            if args[0] == 'wait': return '0'
            if args[0] == 'exec':
                self.assertEqual(args[3:6], ('-c', r.CLIENT, 'direct'))
                self.assertEqual(args[-2:], (manifest, r.PROJECT))
            return ''
        def logs(container):
            if container == 'warden':
                return '\n'.join('warden_event ' + json.dumps(event) for event in valid_events())
            return ''
        with patch.object(r, 'image', side_effect=[geth, python, envoy]), patch.object(r, 'create', side_effect=create), \
             patch.object(r, 'inspect', side_effect=lambda x: x), patch.object(r, 'audited'), \
             patch.object(r, 'verify_anchor', return_value=('net:[1]', 'start')), patch.object(r, 'verify_peer', return_value='geth-start'), \
             patch.object(r, 'docker', side_effect=docker), patch.object(r, 'seed', return_value=manifest) as seed_call, \
             patch.object(r, 'logs', side_effect=logs), patch.object(r, 'observations', return_value=[]), patch.object(r, 'compare_observations'), \
             patch.object(r, 'GETH_ID', None), patch.object(r, 'ANCHOR_ID', None), patch.object(r, 'CREATED_IDS', set()), \
             patch.object(Path, 'is_file', return_value=True), patch.object(Path, 'is_symlink', return_value=False), patch.object(r, 'fingerprint', return_value='hash'), \
             patch.object(r, 'capture', side_effect=AssertionError('subprocess forbidden')):
            r.main()
        seed_call.assert_called_once()
        self.assertEqual(events, ['create anchor', 'create geth', 'create warden', 'create warden-client',
                                  'create native', 'create native-client', 'create buffer-only', 'create buffer-only-client'])
        self.assertEqual(commands, [['python', '-c', r.CLIENT, mode, '/sockets/' + mode + '.sock', 'net:[1]', manifest, r.PROJECT]
                                    for mode in ('warden', 'native', 'buffer-only')])

    def test_arm_restarts_fail_closed(self):
        from unittest.mock import patch
        r = self.runner
        geth = {'Id': 'geth-image', 'RepoDigests': [r.GETH_IMAGE], 'Config': {'Labels': {'version': '1.17.11-stable', 'commit': r.GETH_COMMIT}, 'Volumes': None}}
        python = {'Id': 'python-image', 'Config': {'Volumes': None, 'Entrypoint': None}}
        envoy = {'Id': 'envoy-image', 'Config': {'Volumes': None}}
        for changed_call in (4, 6, 7, 8):
            count = [0]
            def peer(*args):
                count[0] += 1
                return 'changed' if count[0] == changed_call else 'start'
            def docker(*args, **kwargs):
                if args[:2] == ('volume', 'create'): return r.PROJECT
                if args[0] == 'wait': return '0'
                return ''
            with self.subTest(changed_call=changed_call), patch.object(r, 'image', side_effect=[geth, python, envoy]), \
                 patch.object(r, 'create', side_effect=lambda name, args: name), patch.object(r, 'inspect', side_effect=lambda x: x), \
                 patch.object(r, 'audited'), patch.object(r, 'verify_anchor', return_value=('net:[1]', 'start')), \
                 patch.object(r, 'verify_peer', side_effect=peer), patch.object(r, 'docker', side_effect=docker), \
                 patch.object(r, 'seed', return_value='{}'), patch.object(r, 'logs', return_value=''), \
                 patch.object(r, 'observations', return_value=[]), patch.object(r, 'fingerprint', return_value='hash'), \
                 patch.object(Path, 'is_file', return_value=True), patch.object(Path, 'is_symlink', return_value=False):
                with self.assertRaisesRegex(RuntimeError, 'changed'): r.main()
            self.assertEqual(count[0], changed_call)

    def test_rpc_late_success_is_rejected_and_remaining_timeout(self):
        from unittest.mock import patch, MagicMock
        import geth_seed as seed
        connection = MagicMock()
        connection.getresponse.return_value.status = 200
        connection.getresponse.return_value.length = 0
        connection.getresponse.return_value.getheaders.side_effect = lambda: [('Content-Length', str(len(connection.getresponse.return_value.read.return_value)))]
        connection.getresponse.return_value.read.return_value = b'{"jsonrpc":"2.0","id":1,"result":"ok"}'
        with patch.object(seed.http.client, 'HTTPConnection', return_value=connection) as constructor, \
             patch.object(seed.time, 'monotonic', side_effect=[9, 11]):
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                seed.rpc('eth_chainId', [], deadline=10)
            constructor.assert_called_once_with('127.0.0.1', 8545, timeout=1)
            connection.close.assert_called_once()

    def test_seed_exec_failure_stops_geth_then_anchor_and_preserves_error(self):
        import subprocess
        from unittest.mock import patch
        r = self.runner
        for error in (subprocess.TimeoutExpired('docker exec', 120), subprocess.CalledProcessError(1, 'docker exec'), r.OutputOverflow(['docker', 'exec'], b'prefix')):
            for failed in (None, 'geth-stop', 'geth-inspect', 'anchor-stop'):
                calls = []
                running = {'geth': True, 'anchor': True}
                def owned(container):
                    calls.append('inspect ' + container)
                    if failed == 'geth-inspect' and container == 'geth':
                        raise RuntimeError('inspect failed')
                    return {'State': {'Running': running[container]}}
                def docker(*args, **kwargs):
                    if args[0] == 'exec':
                        calls.append('exec')
                        raise error
                    calls.append('stop ' + args[-1])
                    if failed == args[-1] + '-stop':
                        raise RuntimeError('stop failed')
                    running[args[-1]] = False
                    return ''
                with self.subTest(error=error, failed=failed), patch.object(r, 'verify_anchor', return_value=('net:[1]', 'start')), \
                     patch.object(r, 'verify_peer', return_value='geth-start'), patch.object(r, 'owned', side_effect=owned), \
                     patch.object(r, 'docker', side_effect=docker):
                    with self.assertRaises(type(error)) as caught:
                        r.seed('anchor', 'geth', 'net:[1]', 'start', 'geth-start', 'python', 'image', [])
                self.assertIs(caught.exception, error)
                self.assertLess(calls.index('inspect geth'), calls.index('inspect anchor'))
                if failed != 'geth-inspect':
                    self.assertLess(calls.index('stop geth'), calls.index('stop anchor'))
                if failed:
                    self.assertIn('emergency stop/inspection failures', str(caught.exception.__cause__))
                else:
                    self.assertIsNone(caught.exception.__cause__)
                    self.assertFalse(any(running.values()))

    def test_alarm_terminates_blocked_seed_without_network(self):
        import signal
        import subprocess
        import sys
        code = """
import http.client, runpy, signal, socket, sys, time
sys.path.insert(0, SCRIPTS)
original = signal.setitimer
signal.setitimer = lambda which, seconds: original(which, 0.2)
def blocked(*args, **kwargs):
    print('entered blocking I/O', flush=True)
    time.sleep(10)
socket.socket = lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError('socket forbidden'))
http.client.HTTPConnection = blocked
sys.argv = ['seed', 'net:[1]']
runpy.run_path(sys.argv[2] if len(sys.argv) > 2 else PATH, run_name='__main__', init_globals={'netcheck': lambda: 'net:[1]'})
""".replace('SCRIPTS', repr(str(Path(__file__).resolve().parent))).replace('PATH', repr(str(Path(__file__).with_name('geth_seed.py'))))
        result = subprocess.run([sys.executable, '-B', '-c', code], capture_output=True, timeout=5)
        self.assertEqual(result.returncode, -signal.SIGALRM, result.stderr)
        self.assertEqual(result.stdout, b'entered blocking I/O\n')

    def test_seed_failure_real_cleanup_retries_failed_stop(self):
        from unittest.mock import patch
        r = self.runner
        containers = {'geth': True, 'anchor': True}
        calls = []
        original = RuntimeError('exec disconnected')
        def inspect(container, timeout=30):
            calls.append('inspect ' + container)
            return {'Id': container, 'Name': container, 'Config': {'Labels': {r.LABEL: r.PROJECT}},
                    'State': {'Running': containers[container]}}
        def docker(*args, **kwargs):
            calls.append(' '.join(args))
            if args[0] == 'exec':
                raise original
            if args[0] == 'stop':
                if args[-1] == 'geth' and calls.count('stop --time 1 geth') == 1:
                    raise RuntimeError('stop failed')
                containers[args[-1]] = False
            elif args[:2] == ('rm', '-f'):
                del containers[args[-1]]
            elif args[0] == 'ps':
                return ' '.join(containers)
            return ''
        def main():
            r.seed('anchor', 'geth', 'net:[1]', 'start', 'geth-start', 'python', 'image', [])
        with patch.object(r, 'local_preflight', return_value='local'), patch.object(r, 'main', side_effect=main), \
             patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), \
             patch.object(r, 'CREATED_IDS', {'geth', 'anchor'}), patch.object(r, 'inspect', side_effect=inspect), \
             patch.object(r, 'verify_anchor', return_value=('net:[1]', 'start')), \
             patch.object(r, 'verify_peer', return_value='geth-start'), patch.object(r, 'docker', side_effect=docker), \
             patch.object(r, 'capture', return_value=''), patch('sys.argv', ['runner']):
            with self.assertRaisesRegex(RuntimeError, 'exec disconnected') as caught:
                r.run()
        self.assertIs(caught.exception, original)
        self.assertIn('Geth: stop failed', str(original.__cause__))
        self.assertEqual(calls.count('stop --time 1 geth'), 2)
        self.assertLess(calls.index('stop --time 1 geth'), calls.index('stop --time 1 anchor'))
        self.assertLess(calls.index('stop --time 1 anchor'), calls.index('rm -f geth'))
        self.assertLess(calls.index('rm -f geth'), calls.index('rm -f anchor'))
        self.assertEqual(containers, {})

    def test_seed_failure_cleanup_retries_without_losing_original(self):
        from unittest.mock import patch
        r = self.runner
        original = RuntimeError('seed exec failed')
        stop_error = RuntimeError('emergency stop/inspection failures: Geth')
        original.__cause__ = stop_error
        calls = []
        def main():
            calls.append('seed')
            raise original
        def cleanup(failed=False):
            calls.append('cleanup retry')
            raise RuntimeError('cleanup failed')
        with patch.object(r, 'local_preflight', return_value='local'), patch.object(r, 'main', side_effect=main), \
             patch.object(r, 'cleanup', side_effect=cleanup), patch('sys.argv', ['runner']):
            with self.assertRaisesRegex(RuntimeError, 'seed exec failed') as caught:
                r.run()
        self.assertEqual(calls, ['seed', 'cleanup retry'])
        self.assertEqual(str(caught.exception.__cause__), 'cleanup failed')
        self.assertIs(caught.exception.__cause__.__cause__, stop_error)

    def test_indexing_error_is_specific_and_poll_only(self):
        import json
        from unittest.mock import patch, MagicMock
        import geth_seed as seed
        error = {'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32000, 'message': 'transaction indexing is in progress'}}
        connection = MagicMock()
        connection.getresponse.return_value.status = 200
        connection.getresponse.return_value.length = 0
        connection.getresponse.return_value.getheaders.side_effect = lambda: [('Content-Length', str(len(connection.getresponse.return_value.read.return_value)))]
        for method, response, transient in [
            ('eth_getTransactionReceipt', error, True),
            ('eth_sendTransaction', error, False),
            ('eth_getTransactionReceipt', error | {'id': True}, False),
            ('eth_getTransactionReceipt', error | {'result': None}, False),
            ('eth_getTransactionReceipt', error | {'error': {'code': -32001, 'message': 'transaction indexing is in progress'}}, False),
            ('eth_getTransactionReceipt', error | {'error': {'code': -32000, 'message': 'other'}}, False),
        ]:
            connection.getresponse.return_value.read.return_value = json.dumps(response).encode()
            with self.subTest(method=method, response=response), patch.object(seed.http.client, 'HTTPConnection', return_value=connection):
                with self.assertRaises(seed.IndexingInProgress if transient else RuntimeError):
                    seed.rpc(method, [])
        tx = '0x' + '11' * 32
        receipt = valid_receipt(tx)
        with patch.object(seed, 'rpc', side_effect=[seed.IndexingInProgress(), None, receipt]), patch.object(seed.time, 'sleep'):
            self.assertEqual(seed.poll_receipt(tx), receipt)
        with patch.object(seed, 'rpc', side_effect=seed.IndexingInProgress()), patch.object(seed.time, 'monotonic', side_effect=[0, 1, 1, 1, 31]), patch.object(seed.time, 'sleep'):
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                seed.poll_receipt(tx)
        with patch.object(seed, 'rpc', side_effect=RuntimeError('other RPC error')) as rpc:
            with self.assertRaisesRegex(RuntimeError, 'other RPC error'):
                seed.poll_receipt(tx)
            self.assertEqual(rpc.call_count, 1)

class MultiDatasetTests(unittest.TestCase):
    class Chain:
        def __init__(self):
            import geth_seed as seed
            self.seed = seed
            self.blocks = []
            self.sent = []
            self.pending = []
            self.receipts = {}
            self.observed = {}
            self.balance = 10**21
            self.nonce = 0
            self.mutation = None
            self.fail_send = None
            self.mine_after_send = None
            self.add_block([])
            self.add_block([])

        def add_block(self, txs):
            i = len(self.blocks)
            block = {'number': hex(i), 'hash': '0x' + format(100 + i, '064x'),
                     'parentHash': self.blocks[-1]['hash'] if i else '0x' + '00' * 32,
                     'transactions': list(txs), 'baseFeePerGas': hex(500000000),
                     'gasLimit': hex(30000000), 'gasUsed': hex(21000 * len(txs)), 'miner': self.seed.SENDER}
            self.blocks.append(block)
            return block

        def mine(self):
            if not self.pending:
                return
            block = self.add_block([h for h, _ in self.pending])
            for index, (tx_hash, tx) in enumerate(self.pending):
                receipt = valid_receipt(tx_hash, block['hash'], hex(index)) | {
                    'blockNumber': block['number'], 'cumulativeGasUsed': hex(21000 * (index + 1)),
                    'effectiveGasPrice': hex(1500000000)}
                self.receipts[tx_hash] = receipt
                self.observed[tx_hash] = {'hash': tx_hash, **tx, 'type': '0x2', 'chainId': '0x539', 'input': '0x',
                                          'blockHash': block['hash'], 'blockNumber': block['number'],
                                          'transactionIndex': hex(index)}
                self.balance -= 1 + 21000 * 500000000
                self.nonce += 1
            self.pending = []

        def rpc(self, method, params, deadline=None):
            s = self.seed
            if method == 'web3_clientVersion':
                return 'Geth/v1.17.11-stable-8f1cb155/test'
            if method == 'eth_chainId':
                return '0x539'
            if method == 'eth_blockNumber':
                if self.sent and not self.pending:
                    self.add_block([])
                return self.blocks[-1]['number']
            if method == 'eth_getBlockByNumber':
                block = self.blocks[-1] if params[0] == 'latest' else self.blocks[int(params[0], 16)]
                result = copy.deepcopy(block)
                if self.mutation == 'used_genesis' and result['number'] == '0x0':
                    result['transactions'] = ['used']
                if self.mutation == 'used_history' and result['number'] == '0x1':
                    result['transactions'] = ['used']
                if self.mutation == 'snapshot' and params[0] == 'latest' and not self.sent:
                    result['hash'] = '0x' + 'ff' * 32
                return result
            if method == 'eth_accounts':
                return [s.SENDER]
            if method == 'eth_getTransactionCount':
                return hex(self.nonce if params[0] == s.SENDER else 0)
            if method == 'eth_getBalance':
                return hex(self.balance if params[0] == s.SENDER else self.nonce)
            if method == 'eth_getCode':
                return '0x'
            if method == 'eth_sendTransaction':
                tx = params[0]
                self.sent.append(copy.deepcopy(tx))
                if len(self.sent) == self.fail_send:
                    raise TimeoutError('ambiguous send')
                tx_hash = '0x' + format(len(self.sent), '064x')
                self.pending.append((tx_hash, tx))
                if len(self.sent) == self.mine_after_send:
                    self.mine()
                return tx_hash
            if method == 'eth_getTransactionReceipt':
                self.mine()
                receipt = copy.deepcopy(self.receipts[params[0]])
                if self.mutation == 'split' and receipt['transactionIndex'] == '0x1':
                    receipt['blockHash'] = '0x' + 'ff' * 32
                if self.mutation == 'receipt_order' and receipt['transactionIndex'] == '0x1':
                    receipt['transactionIndex'] = '0x2'
                if self.mutation == 'gas' and receipt['transactionIndex'] == '0x1':
                    receipt['cumulativeGasUsed'] = '0xffff'
                return receipt
            if method == 'eth_getTransactionByHash':
                tx = copy.deepcopy(self.observed[params[0]])
                if self.mutation == 'tx_order' and tx['transactionIndex'] == '0x1':
                    tx['nonce'] = '0x8'
                return tx
            if method == 'eth_getBlockByHash':
                block = copy.deepcopy(next(b for b in self.blocks if b['hash'] == params[0]))
                if len(block['transactions']) == 8:
                    if self.mutation == 'missing': block['transactions'].pop()
                    if self.mutation == 'extra': block['transactions'].append('0x' + 'ff' * 32)
                    if self.mutation == 'block_order': block['transactions'].reverse()
                return block
            if method == 'eth_getBlockReceipts':
                block = next(b for b in self.blocks if b['hash'] == params[0])
                result = [copy.deepcopy(self.receipts[h]) for h in block['transactions']]
                if self.mutation == 'reference' and len(result) == 8:
                    result[0]['status'] = '0x0'
                return result
            raise AssertionError(method)

    def run_chain(self, chain):
        import json
        from unittest.mock import patch
        import geth_seed as seed
        with patch.object(seed, 'netcheck', return_value='net:[1]', create=True), \
             patch.object(seed, 'rpc', side_effect=chain.rpc), patch.object(seed.time, 'sleep'), \
             patch('sys.argv', ['seed', 'net:[1]']), patch('builtins.print') as output:
            try:
                seed.main()
            except BaseException:
                self.assertFalse(any('file' not in call.kwargs for call in output.call_args_list))
                raise
            return json.loads(output.call_args.args[0])

    def test_two_groups_and_nine_exact_sends(self):
        import geth_seed as seed
        chain = self.Chain()
        # An empty head arrives after the initial freshness snapshot.
        original = chain.rpc
        def rpc(method, params, deadline=None):
            if method == 'eth_blockNumber' and not chain.sent and chain.blocks[-1]['number'] == '0x1' and getattr(chain, 'prepared', False):
                chain.add_block([])
            if method == 'eth_getBlockByNumber' and params[0] == 'latest':
                chain.prepared = True
            return original(method, params, deadline)
        chain.rpc = rpc
        manifest = self.run_chain(chain)
        self.assertEqual([len(manifest[name]['receipts']) for name in ('small', 'large')], [1, 8])
        self.assertNotEqual(manifest['small']['blockHash'], manifest['large']['blockHash'])
        self.assertEqual([t['nonce'] for t in chain.sent], [hex(i) for i in range(9)])
        for tx in chain.sent:
            self.assertEqual(tx | {'nonce': '0x0'}, {'from': seed.SENDER, 'to': seed.RECIPIENT, 'value': '0x1',
                'gas': seed.GAS, 'nonce': '0x0', 'maxPriorityFeePerGas': seed.PRIORITY, 'maxFeePerGas': seed.MAX_FEE})

    def prepared_chain(self):
        chain = self.Chain()
        original = chain.rpc
        def rpc(method, params, deadline=None):
            if method == 'eth_blockNumber' and not chain.sent and getattr(chain, 'prepared', False):
                chain.add_block([])
            if method == 'eth_getBlockByNumber' and params[0] == 'latest':
                chain.prepared = True
            return original(method, params, deadline)
        chain.rpc = rpc
        return chain

    def test_freshness_rejects_used_history_or_changed_snapshot(self):
        for mutation in ('used_genesis', 'used_history', 'snapshot'):
            chain = self.prepared_chain()
            chain.mutation = mutation
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                self.run_chain(chain)
            self.assertEqual(chain.sent, [])

    def test_fresh_state_regressions_fail_before_send_and_manifest(self):
        import geth_seed as seed
        for mutation in ('version', 'chain', 'account', 'latest_nonce', 'recipient_nonce', 'recipient_code', 'genesis_hash'):
            chain = self.prepared_chain()
            original = chain.rpc
            def rpc(method, params, deadline=None):
                value = original(method, params, deadline)
                if mutation == 'version' and method == 'web3_clientVersion': return 'other'
                if mutation == 'chain' and method == 'eth_chainId': return '0x1'
                if mutation == 'account' and method == 'eth_accounts': return ['0x' + '01' * 20]
                if mutation == 'latest_nonce' and method == 'eth_getTransactionCount' and params == [seed.SENDER, 'latest']: return '0x1'
                if mutation == 'recipient_nonce' and method == 'eth_getTransactionCount' and params == [seed.RECIPIENT, 'latest']: return '0x1'
                if mutation == 'recipient_code' and method == 'eth_getCode': return '0x01'
                if mutation == 'genesis_hash' and method == 'eth_getBlockByNumber' and params[0] == '0x0': value['hash'] = 'bad'
                return value
            chain.rpc = rpc
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                self.run_chain(chain)
            self.assertEqual(chain.sent, [])

    def test_mining_mid_send_splits_canonical_group_without_retry(self):
        chain = self.prepared_chain()
        chain.mine_after_send = 5
        with self.assertRaisesRegex(RuntimeError, 'inconclusive.*group split'):
            self.run_chain(chain)
        self.assertEqual([tx['nonce'] for tx in chain.sent], [hex(i) for i in range(9)])
        self.assertEqual([len(block['transactions']) for block in chain.blocks if block['transactions']], [1, 4, 4])
        split_blocks = [block for block in chain.blocks if len(block['transactions']) == 4]
        self.assertEqual(split_blocks[1]['parentHash'], split_blocks[0]['hash'])
        self.assertEqual(len(chain.receipts), 9)

    def test_each_ambiguous_send_aborts_without_retry_or_manifest(self):
        for number in range(1, 10):
            chain = self.prepared_chain()
            chain.fail_send = number
            with self.subTest(number=number), self.assertRaises(TimeoutError):
                self.run_chain(chain)
            self.assertEqual([t['nonce'] for t in chain.sent], [hex(i) for i in range(number)])

    def test_exact_membership_and_receipt_reference_fail_closed(self):
        for mutation in ('split', 'missing', 'extra', 'block_order', 'receipt_order', 'tx_order', 'gas', 'reference'):
            chain = self.prepared_chain()
            chain.mutation = mutation
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                self.run_chain(chain)
            self.assertEqual(len(chain.sent), 9)

    def test_non_sender_fee_recipient_cost(self):
        import geth_seed as seed
        receipt = valid_receipt() | {'effectiveGasPrice': hex(1500000000)}
        block = {'miner': seed.RECIPIENT, 'baseFeePerGas': hex(500000000)}
        self.assertEqual(seed.cost([receipt], block), 1 + 21000 * 1500000000)
        block['miner'] = seed.SENDER
        self.assertEqual(seed.cost([receipt], block), 1 + 21000 * 500000000)

    def test_transaction_fields_and_canonical_gas_guards(self):
        fields = ('hash', 'from', 'to', 'value', 'nonce', 'type', 'chainId', 'gas', 'maxFeePerGas',
                  'maxPriorityFeePerGas', 'input', 'blockHash', 'blockNumber', 'transactionIndex')
        for field in (*fields, 'block_gas'):
            chain = self.prepared_chain()
            original = chain.rpc
            def rpc(method, params, deadline=None):
                value = original(method, params, deadline)
                if len(chain.sent) == 9 and method == 'eth_getTransactionByHash' and field != 'block_gas':
                    value[field] = 'wrong'
                if len(chain.sent) == 9 and method == 'eth_getBlockByNumber' and isinstance(value, dict) and len(value['transactions']) == 8 and field == 'block_gas':
                    value['gasUsed'] = '0x1'
                return value
            chain.rpc = rpc
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                self.run_chain(chain)
            self.assertEqual(len(chain.sent), 9)

    def test_state_and_history_guards(self):
        from unittest.mock import patch
        import geth_seed as seed
        for mutation in ('pending_nonce', 'sender_balance', 'recipient_balance', 'gas_limit', 'base_fee', 'parent', 'history_bound'):
            chain = self.prepared_chain()
            original = chain.rpc
            def rpc(method, params, deadline=None):
                value = original(method, params, deadline)
                if mutation == 'pending_nonce' and method == 'eth_getTransactionCount' and params == [seed.SENDER, 'pending']: return '0x1'
                if mutation == 'sender_balance' and method == 'eth_getBalance' and params[0] == seed.SENDER: return '0x0'
                if mutation == 'recipient_balance' and method == 'eth_getBalance' and params[0] == seed.RECIPIENT: return '0x1'
                if mutation == 'history_bound' and method == 'eth_blockNumber': return hex(seed.MAX_HISTORY + 1)
                if method == 'eth_getBlockByNumber' and isinstance(value, dict):
                    if mutation == 'gas_limit': value['gasLimit'] = '0x5208'
                    if mutation == 'base_fee': value['baseFeePerGas'] = seed.PRIORITY
                    if mutation == 'parent' and value['number'] == '0x1': value['parentHash'] = '0x' + 'ff' * 32
                return value
            chain.rpc = rpc
            with self.subTest(mutation=mutation), self.assertRaises(RuntimeError):
                self.run_chain(chain)
            self.assertEqual(chain.sent, [])

    def test_missing_receipt_and_duplicate_send_fail_without_retry(self):
        from unittest.mock import patch
        import geth_seed as seed
        head = {'number': '0x0', 'hash': '0x' + 'aa' * 32}
        tx = '0x' + '11' * 32
        with patch.object(seed, 'rpc', return_value=tx) as rpc:
            with self.assertRaisesRegex(RuntimeError, 'duplicate'):
                seed.group(1, 8, head, None)
            self.assertEqual(rpc.call_count, 2)
        with patch.object(seed, 'rpc', return_value=None) as rpc, patch.object(seed.time, 'sleep'), \
             patch.object(seed.time, 'monotonic', side_effect=[0, 0, 0, 31]):
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                seed.poll_receipt(tx, 30)
            self.assertEqual(rpc.call_count, 1)

    def test_overall_deadline_prevents_late_manifest(self):
        from unittest.mock import patch
        import geth_seed as seed
        chain = self.prepared_chain()
        now = [0]
        calls = [0]
        def netcheck():
            calls[0] += 1
            if calls[0] == 2: now[0] = 151
            return 'net:[1]'
        with patch.object(seed, 'netcheck', side_effect=netcheck, create=True), \
             patch.object(seed, 'rpc', side_effect=chain.rpc), patch.object(seed.time, 'sleep'), \
             patch.object(seed.time, 'monotonic', side_effect=lambda: now[0]), \
             patch('sys.argv', ['seed', 'net:[1]']), patch('builtins.print') as output:
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                seed.main()
            self.assertFalse(any('file' not in call.kwargs for call in output.call_args_list))
        self.assertEqual(len(chain.sent), 9)

    def test_group_and_overall_deadlines_prevent_sends(self):
        from unittest.mock import patch
        import geth_seed as seed
        head = {'number': '0x0', 'hash': '0x' + 'aa' * 32}
        with patch.object(seed.time, 'monotonic', return_value=10), patch.object(seed, 'rpc') as rpc:
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                seed.next_empty_head(head, 10)
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                seed.group(0, 1, head, 10)
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                seed.poll_receipt('0x' + '11' * 32, 10)
            rpc.assert_not_called()
        with patch.object(seed, 'netcheck', return_value='net:[1]', create=True), \
             patch.object(seed, 'prepare', return_value=(head, 100)), \
             patch.object(seed.time, 'monotonic', side_effect=[0, 0, 1, 1, 151]), \
             patch.object(seed, 'next_empty_head') as wait, patch('sys.argv', ['seed', 'net:[1]']):
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                seed.main()
            wait.assert_not_called()

    def test_runner_manifest_shape_and_size_bounds(self):
        import json
        from unittest.mock import patch
        import importlib.util
        spec = importlib.util.spec_from_file_location('multi_runner', Path(__file__).with_name('run-geth-conformance.py'))
        runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(runner)
        valid = valid_manifest()
        invalids = [dict(valid, large=valid['large'] | {'receipts': []}),
                    {'small': valid['small']}, dict(valid, extra={}),
                    dict(valid, large=valid['large'] | {'receipts': valid['large']['receipts'][:7]})]
        for manifest in invalids + ['x' * 65537]:
            output = manifest if isinstance(manifest, str) else json.dumps(manifest)
            with self.subTest(output=output[:80]), patch.object(runner, 'verify_anchor', return_value=('net:[1]', 'start')), \
                 patch.object(runner, 'verify_peer', return_value='geth-start'), patch.object(runner, 'docker', return_value=output):
                with self.assertRaises(RuntimeError):
                    runner.seed('anchor', 'geth', 'net:[1]', 'start', 'geth-start', 'python', 'image', [])

    def client_run(self, mode, manifest, mutate=None):
        import errno
        import json
        from unittest.mock import patch
        import geth_client as client
        sent = []
        def post(arm, path, body):
            sent.append(body)
            if body.startswith(b'{"jsonrpc":"2.0","method":"web3_clientVersion"'):
                response = {'jsonrpc': '2.0', 'id': 1, 'result': 'Geth/v1.17.11-stable-8f1cb155/test'}
                return 200, {}, json.dumps(response).encode()
            name = dict((body, name) for name, body in client.cases(manifest))[body]
            ids = {'small': 101, 'large': 102, 'k-plus-one': 103, 'chain': 201, 'chain-array': 202, 'string-id': 'abc', 'debug': 210}
            rpc_id = ids.get(name)
            result = manifest['small']['receipts'] if name == 'small' else manifest['large']['receipts'] if name in ('large', 'k-plus-one') else '0x539'
            status, response = 200, {'jsonrpc': '2.0', 'id': rpc_id, 'result': copy.deepcopy(result)}
            if mode == 'warden' and name in ('null-params', 'duplicate-a-b', 'duplicate-b-a', 'malformed', 'batch', 'debug', 'k-plus-one'):
                code = -32001 if name == 'k-plus-one' else -32601 if name == 'debug' else -32700 if name == 'malformed' else -32600
                status = 429 if name == 'k-plus-one' else 403 if name == 'debug' else 400
                response = {'jsonrpc': '2.0', 'id': rpc_id if name in ('debug', 'k-plus-one') else None, 'error': {'code': code, 'message': 'denied'}}
            if mode == 'native' and name in ('debug', 'k-plus-one'):
                status, response = (403, b'RBAC: access denied') if name == 'debug' else (429, b'local_rate_limited')
            if mode in ('direct', 'buffer-only') and name == 'debug':
                response = {'jsonrpc': '2.0', 'id': 210, 'error': {'code': -32601, 'message': 'unavailable'}}
            if name == 'notification': status, response = 200, b''
            if name == 'debug-notification':
                status, response = (204, b'') if mode == 'warden' else (403, b'RBAC: access denied') if mode == 'native' else (200, b'')
            if mutate:
                status, response = mutate(name, status, response)
            return status, {}, response if isinstance(response, bytes) else json.dumps(response).encode()
        with patch('sys.argv', ['client', mode, '/socket', 'net:[anchor]', json.dumps(manifest), 'run']), \
             patch.object(client, 'netcheck', return_value='net:[anchor]' if mode == 'direct' else 'net:[client]', create=True), \
             patch.object(client.socket, 'create_connection', side_effect=OSError(errno.ECONNREFUSED, 'refused')), \
             patch.object(client.socket, 'socket', side_effect=AssertionError('socket forbidden')), \
             patch.object(client, 'post', side_effect=post), patch.object(client, 'align_window'), patch.object(client, 'check_window'), \
             patch('builtins.print') as output:
            try:
                client.main()
            finally:
                self.sent = sent
                self.output = output.call_args_list
        return sent

    def test_clients_use_same_raw_cases_and_full_receipt_references(self):
        import geth_client as client
        manifest = valid_manifest()
        table = client.cases(manifest)
        bodies = [body for _, body in table]
        self.assertIn(b'"method":"eth_chainId","method":"net_version"', bodies[8])
        self.assertIn(b'"method":"net_version","method":"eth_chainId"', bodies[9])
        for mode in ('direct', 'warden', 'native', 'buffer-only'):
            self.assertEqual(self.client_run(mode, manifest)[1:], bodies)
            for name in ('small', 'large'):
                for mutation in ('empty', 'same-count', 'reversed') if name == 'large' else ('empty', 'same-count'):
                    def mutate(case, status, response):
                        if case == name:
                            if mutation == 'empty': response['result'] = []
                            elif mutation == 'reversed': response['result'].reverse()
                            else: response['result'][0]['status'] = '0x0'
                        return status, response
                    with self.subTest(mode=mode, name=name, mutation=mutation), self.assertRaises(AssertionError):
                        self.client_run(mode, manifest, mutate)
                    self.assertEqual(len(self.sent), 2 if name == 'small' else 3)

    def test_k_plus_one_requires_same_large_result(self):
        manifest = valid_manifest()
        for mode in ('direct', 'buffer-only'):
            def mutate(case, status, response):
                if case == 'k-plus-one': response['result'][0]['status'] = '0x0'
                return status, response
            with self.subTest(mode=mode), self.assertRaises(AssertionError):
                self.client_run(mode, manifest, mutate)
            self.assertEqual(len(self.sent), 4)

    def test_no_retry_after_ambiguous_matrix_send(self):
        import geth_client as client
        manifest = valid_manifest()
        for mode in ('direct', 'warden', 'native', 'buffer-only'):
            for name in ('small', 'large', 'k-plus-one', 'duplicate-a-b'):
                def mutate(case, status, response):
                    if case == name: raise TimeoutError('ambiguous')
                    return status, response
                with self.subTest(mode=mode, name=name), self.assertRaises(client.Inconclusive):
                    self.client_run(mode, manifest, mutate)
                body = dict(client.cases(manifest))[name]
                self.assertEqual(self.sent.count(body), 1)
                self.assertEqual(self.sent[-1], body)
                self.assertTrue(any('"observation":"inconclusive"' in str(call) for call in self.output))

    def test_client_envelope_and_debug_failures(self):
        manifest = valid_manifest()
        for mode in ('direct', 'warden', 'native', 'buffer-only'):
            for name in ('small', 'large', 'chain', 'chain-array', 'string-id'):
                for mutation in ('id', 'version', 'both'):
                    def mutate(case, status, response):
                        if case == name:
                            if mutation == 'id': response['id'] = True
                            elif mutation == 'version': response['jsonrpc'] = '1.0'
                            else: response['error'] = {'code': -1, 'message': 'error'}
                        return status, response
                    with self.subTest(mode=mode, name=name, mutation=mutation), self.assertRaises(AssertionError):
                        self.client_run(mode, manifest, mutate)
            for name in (('debug', 'k-plus-one') if mode in ('native', 'warden') else ('debug',)):
                def mutate(case, status, response):
                    if case == name:
                        if isinstance(response, bytes): response = b'wrong'
                        else: response['id'] = 999
                    return status, response
                with self.subTest(mode=mode, name=name), self.assertRaises(AssertionError):
                    self.client_run(mode, manifest, mutate)

    def test_notifications_exact_status_and_entity(self):
        manifest = valid_manifest()
        for mode in ('direct', 'warden', 'native', 'buffer-only'):
            self.client_run(mode, manifest)
            for name in ('notification', 'debug-notification'):
                for mutation in ('status', 'body'):
                    def mutate(case, status, response):
                        if case == name:
                            if mutation == 'status': status = 500
                            else: response = b'unexpected'
                        return status, response
                    with self.subTest(mode=mode, name=name, mutation=mutation), self.assertRaises(AssertionError):
                        self.client_run(mode, manifest, mutate)

    def test_invalid_manifest_guards_before_network(self):
        import json
        from unittest.mock import patch
        import geth_client as client
        manifest = valid_manifest()
        duplicate_block = copy.deepcopy(manifest)
        duplicate_block['large']['blockHash'] = manifest['small']['blockHash']
        for receipt in duplicate_block['large']['receipts']: receipt['blockHash'] = manifest['small']['blockHash']
        duplicate_tx = copy.deepcopy(manifest)
        duplicate_tx['large']['receipts'][0]['transactionHash'] = manifest['small']['receipts'][0]['transactionHash']
        invalids = [(dict(manifest, large={'blockHash': manifest['large']['blockHash'], 'receipts': []}), 'dataset'),
                    ({'small': manifest['small']}, 'manifest'), (dict(manifest, extra={}), 'manifest'),
                    (duplicate_block, 'duplicate manifest block'), (duplicate_tx, 'duplicate manifest transaction'),
                    (dict(manifest, large=manifest['large'] | {'receipts': manifest['large']['receipts'][:-1]}), 'dataset'),
                    (dict(manifest, small=manifest['small'] | {'receipts': [manifest['small']['receipts'][0] | {'cumulativeGasUsed': '0xffff'}]}), 'sequence'),
                    ('x' * 65537, 'too large')]
        for invalid, message in invalids:
            raw = invalid if isinstance(invalid, str) else json.dumps(invalid)
            with self.subTest(message=message), patch('sys.argv', ['client', 'warden', '/socket', 'net:[anchor]', raw, 'run']), \
                 patch.object(client, 'post') as post, patch.object(client.socket, 'create_connection') as connect:
                with self.assertRaisesRegex((AssertionError, RuntimeError), message): client.main()
                post.assert_not_called()
                connect.assert_not_called()


class MatrixTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location('matrix_runner', Path(__file__).with_name('run-geth-conformance.py'))
        cls.runner = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.runner)

    def test_finite_safe_corpus_and_raw_duplicate_order(self):
        import json
        import geth_client as client
        table = client.cases(valid_manifest())
        self.assertEqual(len(table), 15)
        allowed = {'eth_getBlockReceipts', 'eth_chainId', 'net_version', 'debug_traceTransaction'}
        for name, body in table:
            self.assertLessEqual(len(body), 65536)
            if name == 'malformed':
                with self.assertRaises(ValueError): json.loads(body)
                continue
            pairs = json.loads(body, object_pairs_hook=lambda pairs: pairs)
            def methods(value):
                if isinstance(value, list):
                    for entry in value:
                        if isinstance(entry, tuple) and len(entry) == 2:
                            if entry[0] == 'method': yield entry[1]
                            else: yield from methods(entry[1])
                        else: yield from methods(entry)
            self.assertTrue(set(methods(pairs)) <= allowed, (name, body))
        self.assertEqual(table[8][1], b'{"jsonrpc":"2.0","method":"eth_chainId","method":"net_version","id":205}')
        self.assertEqual(table[9][1], b'{"jsonrpc":"2.0","method":"net_version","method":"eth_chainId","id":206}')
        self.assertEqual([name for name, _ in table[:3]], ['small', 'large', 'k-plus-one'])
        self.assertNotIn(b'latest', b''.join(body for _, body in table))

    def test_parsing_and_http_body_limits(self):
        import http.client
        import io
        from unittest.mock import MagicMock, patch
        import geth_client as client
        import geth_seed as seed
        from geth_http import read_entity, EntityError, StrictHTTPResponse

        class MemorySocket:
            def __init__(self, raw): self.file = io.BytesIO(raw)
            def makefile(self, *args, **kwargs): return self.file

        def response(headers, body=b''):
            result = StrictHTTPResponse(MemorySocket(b'HTTP/1.1 ' + headers + b'\r\n\r\n' + body))
            result.begin()
            self.addCleanup(result.close)
            return result

        valid_json = b'{"jsonrpc":"2.0","id":1,"result":"ok"}'
        self.assertEqual(read_entity(response(b'200 OK\r\nContent-Length: ' + str(len(valid_json)).encode(), valid_json), 100), valid_json)
        with self.assertRaisesRegex(EntityError, 'unsupported Transfer-Encoding'):
            read_entity(response(b'200 OK\r\nTransfer-Encoding: chunked', b'2\r\n{}\r\n0\r\n\r\n'), 100)
        self.assertEqual(read_entity(response(b'204 No Content'), 100), b'')
        bad = [
            (b'200 OK\r\nContent-Length: ' + str(len(valid_json) + 1).encode(), valid_json),
            (b'200 OK', valid_json), (b'200 OK', b''),
            (b'200 OK\r\nContent-Length: 2\r\nContent-Length: 3', b'{}'),
            (b'200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked', b'{}'),
            (b'200 OK\r\nContent-Length: 101', b''),
            (b'200 OK\r\nTransfer-Encoding: chunked', b'2\r\n{}\r\n0\r\n'),
            (b'200 OK\r\nTransfer-Encoding: chunked', b'2\r\n{}\r\n'),
            (b'200 OK\r\nTransfer-Encoding: chunked', b'2\r\n{'),
            (b'204 No Content\r\nContent-Length: 1', b'x'),
        ]
        for headers, body in bad:
            with self.subTest(headers=headers, body=body), self.assertRaises(EntityError):
                read_entity(response(headers, body), 100)
        for method in ('eth_sendTransaction', 'eth_getTransactionReceipt', 'eth_getBlockReceipts'):
            connection = MagicMock()
            connection.getresponse.return_value = response(b'200 OK\r\nContent-Length: ' + str(len(valid_json) + 1).encode(), valid_json)
            with self.subTest(method=method), patch.object(seed.http.client, 'HTTPConnection', return_value=connection), self.assertRaises(EntityError):
                seed.rpc(method, [])
            connection.request.assert_called_once()
            connection.close.assert_called_once()
        for error in (TimeoutError('timeout'), ConnectionResetError('reset')):
            connection = MagicMock()
            result = response(b'200 OK\r\nContent-Length: 8', b'prefix')
            class ConsumedThenFailed:
                def __init__(self, stream): self.stream = stream
                def read(self, amount):
                    self.stream.read(3)
                    raise error
                def flush(self): return self.stream.flush()
                def close(self): return self.stream.close()
            result.fp = ConsumedThenFailed(result.fp)
            connection.getresponse.return_value = result
            with self.subTest(error=error), patch.object(client, 'UnixHTTP', return_value=connection), patch('builtins.print') as output:
                with self.assertRaises(client.Inconclusive): client.observe('warden', '/socket', 'run', 1, 'case', b'{}')
                record = client.json.loads(output.call_args.args[0][len('observation '):])
                self.assertEqual(record['observation'], 'inconclusive')
                self.assertEqual(record['entity_prefix'], 'unavailable')
                self.assertIsNone(record['entity_base64'])
                connection.request.assert_called_once()
                connection.close.assert_called_once()

    def test_strict_headers_and_duplicate_failure_evidence(self):
        import http.client
        import io
        from unittest.mock import MagicMock, patch
        import geth_client as client
        import geth_seed as seed
        from geth_http import StrictHTTPResponse, read_entity

        class MemorySocket:
            def __init__(self, raw): self.file = io.BytesIO(raw)
            def makefile(self, *args, **kwargs): return self.file

        for raw in (b'HTTP/1.1 204 No Content\r\n',
                    b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n',
                    b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\ninvalid header\r\nTransfer-Encoding: chunked\r\n\r\n',
                    b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\rTransfer-Encoding: chunked\r\n\r\n',
                    b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: ok\r\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n',
                    b'HTTP/1.1 200 O\rK\r\nContent-Length: 0\r\n\r\n',
                    b'HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n',
                    b'HTTP/1.1 200 OK\r\nContent-Length: 0\n\r\n',
                    b'HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n'):
            with self.subTest(raw=raw), self.assertRaises(http.client.HTTPException):
                StrictHTTPResponse(MemorySocket(raw)).begin()
        for raw, expected in ((b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}', b'{}'),
                              (b'HTTP/1.1 204 No Content\r\n\r\n', b'')):
            response = StrictHTTPResponse(MemorySocket(raw))
            response.begin()
            self.assertEqual(read_entity(response, 100), expected)
            response.close()
        hidden_framing = (
            b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\rTransfer-Encoding: chunked\r\n\r\n',
            b'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX: ok\r\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n',
        )
        for raw in hidden_framing:
            class MemoryConnection:
                response_class = None
                def request(self, *args): pass
                def getresponse(self):
                    response = self.response_class(MemorySocket(raw))
                    response.begin()
                    return response
                def close(self): pass
            for mode in ('direct', 'unix'):
                with self.subTest(raw=raw, mode=mode), patch.object(client.http.client, 'HTTPConnection', side_effect=lambda *a, **k: MemoryConnection()), \
                     patch.object(client, 'UnixHTTP', side_effect=lambda *a, **k: MemoryConnection()), patch('builtins.print') as output:
                    with self.assertRaises(client.Inconclusive):
                        client.observe(mode, '/socket', 'run', 1, 'notification', b'{}')
                    record = client.json.loads(output.call_args.args[0][len('observation '):])
                    self.assertEqual(record['observation'], 'inconclusive')
            with patch.object(seed.http.client, 'HTTPConnection', side_effect=lambda *a, **k: MemoryConnection()):
                with self.assertRaises(http.client.HTTPException): seed.rpc('eth_chainId', [])
        raw = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\n{}'
        response = StrictHTTPResponse(MemorySocket(raw))
        response.begin()
        connection = MagicMock()
        connection.getresponse.return_value = response
        with patch.object(client, 'UnixHTTP', return_value=connection), patch('builtins.print') as output:
            with self.assertRaises(client.Inconclusive):
                client.observe('warden', '/socket', 'run', 1, 'case', b'{}')
        record = client.json.loads(output.call_args.args[0][len('observation '):])
        self.assertEqual(record['response_headers'], [['Content-Length', '2'], ['Content-Length', '3']])
        self.assertEqual(record['observation'], 'inconclusive')
        self.assertIs(connection.response_class, StrictHTTPResponse)
        chunked = StrictHTTPResponse(MemorySocket(b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{}\r\n0\r\n\r\n'))
        chunked.begin()
        connection = MagicMock()
        connection.getresponse.return_value = chunked
        with patch.object(client, 'UnixHTTP', return_value=connection), patch('builtins.print') as output:
            with self.assertRaises(client.Inconclusive):
                client.observe('warden', '/socket', 'run', 1, 'case', b'{}')
        record = client.json.loads(output.call_args.args[0][len('observation '):])
        self.assertEqual(record['observation'], 'inconclusive')
        self.assertIn('unsupported Transfer-Encoding', record['error'])
        self.assertEqual(record['response_headers'], [['Transfer-Encoding', 'chunked']])
        for mode in ('direct', 'unix'):
            connection = MagicMock()
            connection.getresponse.side_effect = http.client.HTTPException('incomplete headers')
            with patch.object(client.http.client, 'HTTPConnection', return_value=connection), patch.object(client, 'UnixHTTP', return_value=connection):
                with self.assertRaises(http.client.HTTPException): client.post(mode, '/socket', b'{}')
                self.assertIs(connection.response_class, StrictHTTPResponse)
        connection = MagicMock()
        connection.getresponse.side_effect = http.client.HTTPException('incomplete headers')
        with patch.object(seed.http.client, 'HTTPConnection', return_value=connection):
            with self.assertRaises(http.client.HTTPException): seed.rpc('eth_chainId', [])
        self.assertIs(connection.response_class, StrictHTTPResponse)

    def test_inline_programs_and_import_mutants_offline(self):
        import subprocess
        import sys
        r = self.runner
        script = """
import http.client, socket, subprocess, sys
socket.socket = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('socket forbidden'))
socket.create_connection = socket.socket
subprocess.Popen = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('docker forbidden'))
sys.argv = ['fixture']
try:
    exec(compile(sys.stdin.read(), '<inline>', 'exec'), {'__name__': '__main__'})
except (RuntimeError, ValueError) as e:
    assert str(e) in ('invalid seed arguments', 'not enough values to unpack (expected 5, got 0)'), repr(e)
    print('inline imports and entrypoint verified')
else:
    raise AssertionError('entrypoint unexpectedly returned')
"""
        for program in (r.CLIENT, r.SEED):
            result = subprocess.run([sys.executable, '-I', '-c', script], input=program, text=True, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('entrypoint verified', result.stdout)
        for source, imports in ((Path(__file__).with_name('geth_client.py').read_text(),
                                 ('from geth_receipt import quantity, validate_receipt', 'from geth_http import EntityError, StrictHTTPResponse, read_entity')),
                                (Path(__file__).with_name('geth_seed.py').read_text(),
                                 ('from geth_receipt import SENDER, RECIPIENT, PRIORITY, MAX_FEE, hash_value, quantity, validate_receipt', 'from geth_http import StrictHTTPResponse, read_entity'))):
            for name in imports:
                for changed in (source.replace(name, ''), source + '\n' + name):
                    with self.subTest(name=name), self.assertRaisesRegex(RuntimeError, 'exactly one'):
                        r.assemble(changed, [(imports[0], r.RECEIPT), (imports[1], r.HTTP)])

    def test_window_clock_and_native_host_refill(self):
        import geth_client as client
        records = [{'start_wall': 6.1 + i * 0.2, 'end_wall': 6.2 + i * 0.2,
                    'start_monotonic': 10.1 + i * 0.2, 'end_monotonic': 10.2 + i * 0.2} for i in range(3)]
        client.check_window(records)
        for mutation in ('boundary', 'backward-wall', 'backward-mono', 'jump', 'slow'):
            changed = copy.deepcopy(records)
            if mutation == 'boundary': changed[-1]['end_wall'] = 9.1
            if mutation == 'backward-wall': changed[1]['start_wall'] = 6.0
            if mutation == 'backward-mono': changed[1]['start_monotonic'] = 9.0
            if mutation == 'jump': changed[1]['end_wall'] += 0.5
            if mutation == 'slow': changed[-1]['end_monotonic'] += 3
            with self.subTest(mutation=mutation), self.assertRaises(client.Inconclusive): client.check_window(changed)
        from conformance import native_elapsed
        native_elapsed(24.9)
        for end in (-1, 25, 30, 45, 55, float('nan'), float('inf'), float('-inf')):
            with self.subTest(end=end), self.assertRaisesRegex(RuntimeError, 'INCONCLUSIVE'):
                native_elapsed(end)
        for start in (float('nan'), float('inf'), float('-inf')):
            with self.subTest(start=start), self.assertRaisesRegex(RuntimeError, 'INCONCLUSIVE'):
                native_elapsed(1 - start)

    def test_mock_native_elapsed_guard(self):
        from conformance import native_elapsed
        native_elapsed(24.9, 24.9)
        native_elapsed(10, 11)
        for mono, wall in ((25, 25), (30, 30), (45, 45), (55, 55), (-1, 0), (0, -1),
                           (float('nan'), 1), (1, float('nan')), (float('inf'), 1),
                           (1, float('inf')), (float('-inf'), 1), (1, float('-inf')), (10, 11.01)):
            with self.subTest(mono=mono, wall=wall), self.assertRaisesRegex(RuntimeError, 'INCONCLUSIVE'):
                native_elapsed(mono, wall)

    def test_policy_guards(self):
        r = self.runner
        root = Path(__file__).resolve().parent.parent
        warden = render_config((root / 'envoy/envoy.yaml').read_text(), '/socket')
        native = render_config((root / 'envoy/native.yaml').read_text(), '/socket')
        from conformance import check_native_policy
        mock_native = (root / 'envoy/native.yaml').read_text()
        r.check_policy('warden', warden)
        r.check_policy('native', native)
        check_native_policy(mock_native)
        for mode, changed in [('warden', warden.replace('"max_requests": 2', '"max_requests": 3')),
                              ('warden', warden.replace('"window_seconds": 3', '"window_seconds": 60')),
                              ('warden', warden.replace('"mode": "enforce"', '"mode": "shadow"')),
                              ('native', native.replace('max_tokens: 2, tokens_per_fill: 2', 'max_tokens: 3, tokens_per_fill: 2')),
                              ('native', native.replace('tokens_per_fill: 2, fill_interval: 60s', 'tokens_per_fill: 2, fill_interval: 3s')),
                              ('native', native.replace('descriptor_key: method', 'descriptor_key: other')),
                              ('native', native.replace('metadata_namespace: rpc_body, key: method', 'metadata_namespace: rpc_body, key: other'))]:
            with self.subTest(mode=mode), self.assertRaises(RuntimeError): r.check_policy(mode, changed)
        for changed in (mock_native.replace('max_tokens: 2, tokens_per_fill: 2', 'max_tokens: 3, tokens_per_fill: 2'),
                        mock_native.replace('tokens_per_fill: 2, fill_interval: 60s', 'tokens_per_fill: 2, fill_interval: 3s'),
                        mock_native.replace('descriptor_key: method', 'descriptor_key: other')):
            with self.subTest(changed=changed), self.assertRaises(RuntimeError): check_native_policy(changed)

    def test_cached_image_references_and_no_pull(self):
        import re
        root = Path(__file__).resolve().parent.parent
        python = 'python@sha256:c845af9399020c7e562969a13689e929074a10fd057acd1b1fad06a2fb068e97'
        envoy = 'envoyproxy/envoy@sha256:caa5b411be1633b90023592a34a7e010c933d6e60206c758f631485e53006865'
        compose = (root / 'docker-compose.yaml').read_text()
        for service, image in (('backend', python), ('client', python), ('envoy', envoy)):
            section = re.search(r'^  ' + service + r':\n(.*?)(?=^  \S|^\S|\Z)', compose, re.M | re.S).group(1)
            self.assertIn('    image: ' + image + '\n', section)
            self.assertIn('    pull_policy: never\n', section)
        self.assertEqual(self.runner.PYTHON, python)
        self.assertEqual(self.runner.ENVOY, envoy)
        self.assertEqual(self.runner.COMMON[:2], ['--pull', 'never'])

    def test_bounded_capture_overflow_and_timeout_without_network(self):
        import subprocess
        import sys
        from unittest.mock import patch
        r = self.runner
        with patch.object(r, 'CAPTURE_LIMIT', 1024):
            self.assertEqual(r.capture([sys.executable, '-c', 'print("ok")'], timeout=5), 'ok\n')
            with self.assertRaises(r.OutputOverflow) as overflow:
                r.capture([sys.executable, '-c', 'import sys; sys.stdout.write("x" * 2000); sys.stdout.flush()'], timeout=5)
            self.assertEqual(len(overflow.exception.output), 1024)
            self.assertIn('truncated', str(overflow.exception))
            with self.assertRaises(subprocess.TimeoutExpired) as timeout:
                r.capture([sys.executable, '-c', 'import time; print("prefix", flush=True); time.sleep(10)'], timeout=2)
            self.assertEqual(timeout.exception.output, b'prefix\n')

    def test_capture_shared_stream_limit_and_json(self):
        import json
        import subprocess
        import sys
        from unittest.mock import patch
        r = self.runner
        with patch.object(r, 'CAPTURE_LIMIT', 1024), patch.object(r, 'EVIDENCE', bytearray()):
            self.assertEqual(json.loads(r.capture([sys.executable, '-c', 'import sys,json; print(json.dumps(dict(ok=True))); print("diagnostic", file=sys.stderr)'], 5)), {'ok': True})
            self.assertIn(b'diagnostic', r.EVIDENCE)
            for code in ('import sys; sys.stderr.write("e" * 2048); sys.stderr.flush()',
                         'import sys; sys.stdout.write("o" * 700); sys.stderr.write("e" * 700); sys.stdout.flush(); sys.stderr.flush()'):
                with self.subTest(code=code), self.assertRaises(r.OutputOverflow) as caught:
                    r.capture([sys.executable, '-c', code], 5)
                self.assertEqual(len(caught.exception.output) + len(caught.exception.stderr), 1024)
                self.assertTrue(caught.exception.stderr)
            with self.assertRaises(subprocess.TimeoutExpired) as caught:
                r.capture([sys.executable, '-c', 'import sys,time; print("o",flush=True); print("e",file=sys.stderr,flush=True); time.sleep(10)'], 2)
            self.assertEqual((caught.exception.output, caught.exception.stderr), (b'o\n', b'e\n'))

    def test_failure_output_sinks_cannot_prevent_cleanup(self):
        import subprocess
        import threading
        from unittest.mock import patch
        r = self.runner
        for blocked, overflow in ((False, False), (True, False), (False, True)):
            calls = []
            containers = {'geth': True, 'anchor': True}
            entered = threading.Event()
            release = threading.Event()
            class Sink:
                def write(self, text):
                    calls.append('output')
                    entered.set()
                    if blocked:
                        release.wait(5)
                    raise BrokenPipeError('closed')
                def flush(self): pass
            def inspect(container, timeout=30):
                return {'Id': container, 'Name': container, 'Config': {'Labels': {r.LABEL: r.PROJECT}},
                        'State': {'Running': containers[container]}}
            def docker(*args, **kwargs):
                calls.append(' '.join(args))
                if args[0] == 'stop': containers[args[-1]] = False
                elif args[:2] == ('rm', '-f'): del containers[args[-1]]
                elif args[0] == 'ps': return ' '.join(containers)
                return ''
            original = (r.OutputOverflow(['exec'], b'prefix', b'diagnostic') if overflow else
                        subprocess.TimeoutExpired('exec', 1, output=b'prefix', stderr=b'diagnostic'))
            caught = []
            def run():
                try: r.run()
                except BaseException as error: caught.append(error)
            with self.subTest(blocked=blocked, overflow=overflow), patch.object(r, 'local_preflight', return_value='local'), \
                 patch.object(r, 'main', side_effect=original), patch.object(r, 'GETH_ID', 'geth'), \
                 patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'CREATED_IDS', {'geth', 'anchor'}), \
                 patch.object(r, 'EVIDENCE', bytearray()), patch.object(r, 'inspect', side_effect=inspect), \
                 patch.object(r, 'docker', side_effect=docker), patch.object(r, 'capture', return_value='logs'), \
                 patch('sys.argv', ['runner']), patch('sys.stderr', Sink()):
                thread = threading.Thread(target=run)
                thread.start()
                try:
                    self.assertTrue(entered.wait(3))
                    self.assertEqual(containers, {})
                    self.assertLess(calls.index('stop --time 1 geth'), calls.index('rm -f geth'))
                    self.assertLess(calls.index('rm -f geth'), calls.index('rm -f anchor'))
                    self.assertLess(calls.index('rm -f anchor'), calls.index('output'))
                finally:
                    release.set()
                    thread.join(5)
                self.assertFalse(thread.is_alive())
                self.assertEqual(caught, [original])

    def test_real_runner_flow_defers_all_output_until_cleanup(self):
        import json
        import socket
        import subprocess
        import threading
        from contextlib import ExitStack
        from unittest.mock import patch
        import geth_client as client
        r = self.runner
        manifest = json.dumps(valid_manifest())
        geth = {'Id': 'geth-image', 'RepoDigests': [r.GETH_IMAGE], 'Config': {'Labels': {'version': '1.17.11-stable', 'commit': r.GETH_COMMIT}, 'Volumes': None}}
        python = {'Id': 'python-image', 'Config': {'Volumes': None, 'Entrypoint': None}}
        envoy = {'Id': 'envoy-image', 'Config': {'Volumes': None}}
        def records(mode):
            return [{'arm': mode, 'sequence': i, 'case': name, 'request_base64': client.encoded(body),
                     'method': 'POST', 'path': '/', 'request_headers': client.HEADERS,
                     'status': 200, 'entity_base64': client.encoded(b'{}')}
                    for i, (name, body) in enumerate(client.cases(valid_manifest()), 1)]
        def observations(mode):
            return '\n'.join('observation ' + json.dumps(record) for record in records(mode))
        for scenario in ('blocked', 'closed', 'overflow', 'validation', 'validation-blocked', 'validation-cleanup', 'validation-cleanup-closed'):
            calls, writes, caught = [], [], []
            containers = {}
            volume = [False]
            entered, release = threading.Event(), threading.Event()
            class Sink:
                def __init__(self, name): self.name = name
                def write(self, text):
                    calls.append('output ' + self.name)
                    writes.append((self.name, text))
                    entered.set()
                    if scenario in ('blocked', 'validation-blocked') and self.name == 'stdout':
                        release.wait(5)
                    if scenario in ('closed', 'validation-cleanup-closed') and self.name == 'stdout':
                        raise BrokenPipeError('closed')
                    return len(text)
                def flush(self): pass
            def inspect(container, timeout=30):
                return {'Id': container, 'Name': container, 'Config': {'Labels': {r.LABEL: r.PROJECT}},
                        'State': {'Running': containers[container]}}
            def docker(*args, **kwargs):
                calls.append(' '.join(str(arg) if len(str(arg)) < 100 else '<program>' for arg in args))
                if args[0] == 'create':
                    name = args[args.index('--name') + 1][len(r.PROJECT) + 1:]
                    containers[name] = False
                    return name
                if args[0] == 'start': containers[args[1]] = True
                if args[0] == 'stop':
                    if scenario.startswith('validation-cleanup'): raise RuntimeError('stop failed')
                    containers[args[-1]] = False
                if args[:2] == ('rm', '-f'):
                    for name in args[2:]: del containers[name]
                if args[0] == 'ps': return ' '.join(containers)
                if args[:2] == ('volume', 'create'):
                    volume[0] = True
                    return r.PROJECT
                if args[:2] == ('volume', 'ls'): return r.PROJECT if volume[0] else ''
                if args[:2] == ('volume', 'inspect'): return json.dumps([{'Labels': {r.LABEL: r.PROJECT}}])
                if args[:2] == ('volume', 'rm'): volume[0] = False
                if args[0] == 'exec':
                    if args[4] == r.SEED: return manifest
                    if args[4] == r.CLIENT:
                        calls.append('direct observations produced')
                        return 'observation {}' if scenario.startswith('validation') else observations('direct')
                if args[0] == 'wait': return '0'
                return ''
            def logs(container):
                if container.endswith('-client'): return observations(container[:-len('-client')])
                if container == 'warden': return '\n'.join('warden_event ' + json.dumps(event) for event in valid_events())
                return ''
            def run():
                try: r.run()
                except BaseException as error: caught.append(error)
            with self.subTest(scenario=scenario), ExitStack() as stack:
                patches = (
                    patch.object(r, 'local_preflight', return_value='local'),
                    patch.object(r, 'image', side_effect=[geth, python, envoy]), patch.object(r, 'inspect', side_effect=inspect),
                    patch.object(r, 'audited'), patch.object(r, 'verify_anchor', return_value=('net:[1]', 'start')),
                    patch.object(r, 'verify_peer', return_value='geth-start'), patch.object(r, 'docker', side_effect=docker),
                    patch.object(r, 'logs', side_effect=logs), patch.object(r, 'capture', return_value='diagnostic'),
                    patch.object(r, 'GETH_ID', None), patch.object(r, 'ANCHOR_ID', None), patch.object(r, 'CREATED_IDS', set()),
                    patch.object(r, 'RESULT', bytearray()), patch.object(r, 'EVIDENCE', bytearray()),
                    patch.object(r, 'RESULT_LIMIT', 1500 if scenario == 'overflow' else 2 * 1024 * 1024),
                    patch.object(Path, 'is_file', return_value=True), patch.object(Path, 'is_symlink', return_value=False),
                    patch.object(r, 'fingerprint', return_value='hash'), patch('sys.argv', ['runner']),
                    patch('sys.stdout', Sink('stdout')), patch('sys.stderr', Sink('stderr')),
                    patch.object(socket, 'socket', side_effect=AssertionError('socket forbidden')),
                    patch.object(subprocess, 'Popen', side_effect=AssertionError('subprocess forbidden')),
                )
                for item in patches: stack.enter_context(item)
                thread = threading.Thread(target=run)
                thread.start()
                try:
                    self.assertTrue(entered.wait(3))
                    self.assertEqual(containers, {})
                    self.assertFalse(volume[0])
                    self.assertLess(calls.index('stop --time 1 geth'), calls.index('rm -f geth'))
                    self.assertLess(calls.index('rm -f geth'), calls.index('rm -f anchor'))
                    self.assertLess(calls.index('rm -f anchor'), calls.index('output stdout'))
                finally:
                    release.set()
                    thread.join(5)
                self.assertFalse(thread.is_alive())
                if scenario == 'blocked':
                    self.assertFalse(caught)
                    output = ''.join(text for name, text in writes if name == 'stdout')
                    self.assertEqual(output.count('observation '), 60)
                    self.assertEqual(output.count('comparison:'), 45)
                    self.assertIn('offline Geth conformance passed', output)
                    self.assertIn('direct observations produced', calls)
                else:
                    self.assertEqual(len(caught), 1)
                    if scenario == 'closed': self.assertIsInstance(caught[0], BrokenPipeError)
                    elif scenario == 'overflow': self.assertIn('result buffer exceeds limit', str(caught[0]))
                    else:
                        self.assertIn('direct incomplete observation sequence', str(caught[0]))
                        if scenario.startswith('validation-cleanup'): self.assertIn('stop Geth', str(caught[0].__cause__))
                if scenario.startswith('validation') or scenario == 'overflow':
                    self.assertIn('output stderr', calls)
                    self.assertLess(calls.index('rm -f anchor'), calls.index('output stderr'))

    def test_diagnostic_timeout_retains_prefix(self):
        import io
        import subprocess
        from unittest.mock import patch
        r = self.runner
        calls = []
        def docker(*args, **kwargs):
            calls.append(args)
            return ''
        def owned(container):
            return {'Name': container, 'Id': container, 'State': {'Running': True}}
        output = bytearray()
        with patch.object(r, 'EVIDENCE', output), patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', None), patch.object(r, 'CREATED_IDS', {'geth'}), \
             patch.object(r, 'owned', side_effect=owned), patch.object(r, 'docker', side_effect=docker), \
             patch.object(r, 'capture', side_effect=subprocess.TimeoutExpired('logs', 5, output=b'partial evidence')):
            with self.assertRaises(RuntimeError): r.cleanup(failed=True)
        self.assertIn(b'partial evidence', output)
        self.assertIn(b'truncated or incomplete', output)
        self.assertLess(next(i for i, call in enumerate(calls) if call[0] == 'stop'), next(i for i, call in enumerate(calls) if call[0] == 'rm'))

    def test_comparison_identity_and_events(self):
        import geth_client as client
        r = self.runner
        def arm(mode):
            return [{'arm': mode, 'sequence': i, 'case': name, 'request_base64': client.encoded(body),
                     'method': 'POST', 'path': '/', 'request_headers': client.HEADERS,
                     'status': 200, 'entity_base64': client.encoded(b'{}')} for i, (name, body) in enumerate(client.cases(valid_manifest()), 1)]
        all_records = {mode: arm(mode) for mode in ('direct', 'warden', 'native', 'buffer-only')}
        from unittest.mock import patch
        with patch('builtins.print'): r.compare_observations(all_records)
        for mode, field in (('warden', 'request_base64'), ('native', 'path'), ('buffer-only', 'entity_base64')):
            mutated = copy.deepcopy(all_records)
            mutated[mode][0][field] = 'changed'
            with patch('builtins.print'), self.assertRaises(RuntimeError): r.compare_observations(mutated)
        events = valid_events()
        r.check_events(events + [{'method': 'web3_clientVersion'}])
        mutants = [events[:-1], events + [events[0]],
                   [events[0] | {'decision': 'deny'}] + events[1:],
                   [events[0] | {'identity': 'user'}] + events[1:],
                   [{k: v for k, v in events[0].items() if k != 'identity'}] + events[1:],
                   [events[0] | {'context_id': events[1]['context_id']}] + events[1:],
                   [events[0] | {'context_id': True}] + events[1:],
                   [{k: v for k, v in events[0].items() if k != 'context_id'}] + events[1:]]
        for changed in mutants:
            with self.assertRaises(RuntimeError): r.check_events(changed)



class NativeRunnerWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        for name, filename in (('geth', 'run-geth-conformance.py'), ('smoke', 'run-smoke.py')):
            spec = importlib.util.spec_from_file_location('wiring_' + name, Path(__file__).with_name(filename))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            setattr(cls, name, module)

    def test_geth_main_native_timing_and_policy_wiring(self):
        import json
        from contextlib import ExitStack
        from unittest.mock import patch
        r = self.geth
        native_text = (r.ROOT / 'envoy/native.yaml').read_text()
        real_read = Path.read_text
        scenarios = [(24.9, 24.9, None), (25, 25, 'INCONCLUSIVE'), (10, 11.01, 'INCONCLUSIVE'),
                     (10, -1, 'INCONCLUSIVE'), (float('nan'), 1, 'INCONCLUSIVE'),
                     (float('inf'), 1, 'INCONCLUSIVE'), (-1, 1, 'INCONCLUSIVE')]
        for mono, wall, error in scenarios + [(1, 1, 'policy'), (1, 1, 'rendered policy')]:
            with self.subTest(mono=mono, wall=wall, error=error), ExitStack() as stack:
                events = []
                native_reads = []
                geth = {'Id': 'geth-image', 'RepoDigests': [r.GETH_IMAGE], 'Config': {'Labels': {'version': '1.17.11-stable', 'commit': r.GETH_COMMIT}, 'Volumes': None}}
                python = {'Id': 'python-image', 'Config': {'Volumes': None, 'Entrypoint': None}}
                envoy = {'Id': 'envoy-image', 'Config': {'Volumes': None}}
                def create(name, args):
                    events.append('create ' + name)
                    return name
                def docker(*args, **kwargs):
                    events.append(' '.join(args[:2]))
                    if args[:2] == ('volume', 'create'): return r.PROJECT
                    if args[0] == 'wait': return '0'
                    return ''
                def logs(container):
                    return '\n'.join('warden_event ' + json.dumps(event) for event in valid_events()) if container == 'warden' else ''
                def read(path, *args, **kwargs):
                    if path == r.ROOT / 'envoy/native.yaml':
                        native_reads.append(path)
                        if error == 'policy' or (error == 'rendered policy' and len(native_reads) == 2):
                            return native_text.replace('max_tokens: 2, tokens_per_fill: 2', 'max_tokens: 3, tokens_per_fill: 2')
                    return real_read(path, *args, **kwargs)
                mono_values = iter([0, 0, 100, 100 + mono, 0, 0])
                wall_values = iter([1000, 1000 + wall])
                def clock(name, values):
                    events.append(name)
                    return next(values)
                for target, kwargs in [
                    ('image', {'side_effect': [geth, python, envoy]}), ('create', {'side_effect': create}),
                    ('inspect', {'side_effect': lambda x: x}), ('audited', {}),
                    ('verify_anchor', {'return_value': ('net:[1]', 'start')}), ('verify_peer', {'return_value': 'geth-start'}),
                    ('docker', {'side_effect': docker}), ('seed', {'return_value': '{}'}), ('logs', {'side_effect': logs}),
                    ('observations', {'return_value': []}), ('compare_observations', {}),
                    ('GETH_ID', {'new': None}), ('ANCHOR_ID', {'new': None}), ('CREATED_IDS', {'new': set()}),
                    ('RESULT', {'new': bytearray()}), ('fingerprint', {'return_value': 'hash'}),
                    ('capture', {'side_effect': AssertionError('subprocess forbidden')})]:
                    stack.enter_context(patch.object(r, target, **kwargs))
                stack.enter_context(patch.object(Path, 'read_text', read))
                stack.enter_context(patch.object(Path, 'is_file', return_value=True))
                stack.enter_context(patch.object(Path, 'is_symlink', return_value=False))
                stack.enter_context(patch.object(r.time, 'monotonic', side_effect=lambda: clock('mono', mono_values)))
                stack.enter_context(patch.object(r.time, 'time', side_effect=lambda: clock('wall', wall_values)))
                stack.enter_context(patch('subprocess.Popen', side_effect=AssertionError('subprocess forbidden')))
                stack.enter_context(patch('socket.socket', side_effect=AssertionError('socket forbidden')))
                if error:
                    with self.assertRaisesRegex(RuntimeError, 'unexpected native' if 'policy' in error else error):
                        r.main()
                else:
                    r.main()
                    self.assertIn(b'offline Geth conformance passed', r.RESULT)
                    self.assertIn(b'conformance qualification', r.RESULT)
                if error == 'policy':
                    self.assertEqual(len(native_reads), 1)
                    self.assertFalse(any(event.startswith(('create ', 'start ')) for event in events), events)
                    continue
                if error == 'rendered policy':
                    self.assertEqual(len(native_reads), 2)
                    self.assertIn('start warden', events)
                    self.assertNotIn('create native', events)
                    self.assertNotIn('start native', events)
                    continue
                start, wait = events.index('start native'), events.index('wait native-client')
                mono_indices = [i for i, event in enumerate(events) if event == 'mono']
                wall_indices = [i for i, event in enumerate(events) if event == 'wall']
                self.assertLess(mono_indices[2], start)
                self.assertLess(wall_indices[0], start)
                self.assertLess(wait, mono_indices[3])
                self.assertLess(wait, wall_indices[1])

    def test_smoke_main_native_timing_and_policy_wiring(self):
        import hashlib
        import json
        from contextlib import ExitStack
        from types import SimpleNamespace
        from unittest.mock import patch
        from conformance import CASES, NATIVE_HEAVY_DUPLICATES, NATIVE_FRAMING
        r = self.smoke
        native_text = (r.ROOT / 'envoy/native.yaml').read_text()
        real_read = Path.read_text
        scenarios = [(24.9, 24.9, None), (25, 25, 'INCONCLUSIVE'), (10, 11.01, 'INCONCLUSIVE'),
                     (10, -1, 'INCONCLUSIVE'), (float('nan'), 1, 'INCONCLUSIVE'),
                     (float('inf'), 1, 'INCONCLUSIVE'), (-1, 1, 'INCONCLUSIVE')]
        for mono, wall, error in scenarios + [(1, 1, 'policy')]:
            with self.subTest(mono=mono, wall=wall, error=error), ExitStack() as stack:
                events = []
                project = 'warden-smoke-test'
                frontend, backend_net = project + '_frontend', project + '_backend_net'
                host = {'PortBindings': {}, 'PublishAllPorts': False, 'Privileged': False}
                backend = {'Image': 'python-image', 'HostConfig': host, 'State': {'Running': True, 'StartedAt': 'start'},
                           'NetworkSettings': {'Networks': {backend_net: {'IPAddress': '172.20.0.2'}}}}
                envoy = {'Image': 'envoy-image', 'HostConfig': host, 'State': {'Running': True},
                         'NetworkSettings': {'Networks': {frontend: {'IPAddress': '172.21.0.2'}, backend_net: {}}}}
                client = {'Id': 'client-id', 'HostConfig': host, 'Config': {'Labels': {'com.docker.compose.project': project, 'com.docker.compose.service': 'client'}},
                          'NetworkSettings': {'Networks': {frontend: {}}},
                          'Mounts': [{'Type': 'bind', 'Source': str((r.ROOT / 'scripts').resolve()), 'Destination': '/test', 'RW': False}]}
                networks = [{'Name': frontend, 'Internal': True, 'Driver': 'bridge', 'IPAM': {'Config': []}},
                            {'Name': backend_net, 'Internal': True, 'Driver': 'bridge', 'IPAM': {'Config': [{'Subnet': '172.20.0.0/16'}]}}]
                records = [{'id': i, 'has_id': True, 'method': 'other'} for i in (70, 72, 100, 30, 31, 32, 301)]
                records += [{'id': i, 'has_id': True, 'method': 'eth_getBlockReceipts'} for i in (1, 2)]
                bodies = [case.body.encode() for case in CASES if case.native_status in (200, 204)]
                bodies += [body.encode() for _, body, status in NATIVE_HEAVY_DUPLICATES if status == 200]
                bodies += [body for name, body in NATIVE_FRAMING.items() if name in ('length control', 'chunked control', 'trailers')]
                arrivals = [{'sha256': hashlib.sha256(body).hexdigest()} for body in bodies]
                def run_cmd(command, **kwargs):
                    if 'up' in command: events.append('startup')
                    return SimpleNamespace(stdout='')
                def output(command, **kwargs):
                    if command[:2] == ['docker', 'inspect']:
                        if len(command) == 4: return json.dumps([backend, envoy])
                        return json.dumps([client if command[-1] == 'client-id' else backend])
                    if command[:3] == ['docker', 'network', 'inspect']: return json.dumps(networks)
                    if command[:3] == ['docker', 'image', 'inspect']:
                        return json.dumps([{'Id': image, 'Os': 'linux', 'Architecture': 'arm64'} for image in ('python-image', 'envoy-image')])
                    if command[:2] == ['docker', 'wait']:
                        events.append('wait client')
                        return '0'
                    if command[:2] == ['docker', 'ps'] or command[:3] == ['docker', 'network', 'ls']: return ''
                    if 'ps' in command: return 'backend-id' if command[-1] == 'backend' else 'envoy-id'
                    if 'run' in command: return 'client-id'
                    if '--version' in command: return 'Envoy test'
                    if any('/seen' in part for part in command): return json.dumps(records)
                    if any('/arrivals' in part for part in command): return json.dumps(arrivals)
                    raise AssertionError('unexpected mocked command ' + repr(command))
                def read(path, *args, **kwargs):
                    if path == r.ROOT / 'envoy/native.yaml' and error == 'policy':
                        return native_text.replace('max_tokens: 2, tokens_per_fill: 2', 'max_tokens: 3, tokens_per_fill: 2')
                    return real_read(path, *args, **kwargs)
                mono_values, wall_values = iter([100, 100 + mono]), iter([1000, 1000 + wall])
                def clock(name, values):
                    events.append(name)
                    return next(values)
                actual_run = r.run
                def run_native(mode, path):
                    events.append('run ' + mode)
                    if mode == 'native': actual_run(mode, path)
                stack.enter_context(patch.object(r, 'run', side_effect=run_native))
                stack.enter_context(patch.object(r.uuid, 'uuid4', return_value=SimpleNamespace(hex='test')))
                stack.enter_context(patch.object(r.subprocess, 'run', side_effect=run_cmd))
                stack.enter_context(patch.object(r.subprocess, 'check_output', side_effect=output))
                stack.enter_context(patch.object(r.time, 'monotonic', side_effect=lambda: clock('mono', mono_values)))
                stack.enter_context(patch.object(r.time, 'time', side_effect=lambda: clock('wall', wall_values)))
                stack.enter_context(patch.object(Path, 'read_text', read))
                stack.enter_context(patch.object(Path, 'rglob', return_value=[]))
                stack.enter_context(patch('subprocess.Popen', side_effect=AssertionError('subprocess forbidden')))
                stack.enter_context(patch('socket.socket', side_effect=AssertionError('socket forbidden')))
                stack.enter_context(patch('builtins.print'))
                if error:
                    with self.assertRaisesRegex(RuntimeError, 'unexpected native' if error == 'policy' else error):
                        r.main()
                else:
                    r.main()
                if error == 'policy':
                    self.assertFalse(any(event.startswith('run ') for event in events), events)
                    self.assertNotIn('startup', events)
                    self.assertNotIn('mono', events)
                    continue
                start, wait = events.index('startup'), events.index('wait client')
                for clock_name in ('mono', 'wall'):
                    indices = [i for i, event in enumerate(events) if event == clock_name]
                    self.assertEqual(len(indices), 2)
                    self.assertLess(indices[0], start)
                    self.assertLess(wait, indices[1])


if __name__ == '__main__':
    unittest.main()
