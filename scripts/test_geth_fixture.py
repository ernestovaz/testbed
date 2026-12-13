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
        from geth_client import success, error_response
        for check, valid in ((success, {'jsonrpc': '2.0', 'id': 1, 'result': 'ok'}),
                             (error_response, {'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32601, 'message': 'denied'}})):
            self.assertTrue(check(valid))
            for mutation in ({'id': True}, {'jsonrpc': '1.0'}, {'jsonrpc': None},
                             {'result': 'ok', 'error': {'code': -32601, 'message': 'denied'}}):
                with self.subTest(check=check.__name__, mutation=mutation):
                    self.assertFalse(check(valid | mutation))
            missing = dict(valid)
            del missing['jsonrpc']
            self.assertFalse(check(missing))
        self.assertFalse(error_response({'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32601}}))
        self.assertFalse(error_response({'jsonrpc': '2.0', 'id': 1, 'error': {'code': True, 'message': 'bad'}}))

    def test_main_rejects_bad_success_and_denial_responses(self):
        import errno
        import json
        from unittest.mock import patch
        import geth_client as client
        version = {'jsonrpc': '2.0', 'id': 1, 'result': 'Geth/v1.17.11-stable-8f1cb155/linux-arm64/go1.27.4'}
        chain = {'jsonrpc': '2.0', 'id': 1, 'result': '0x539'}
        block_hash = '0x' + 'ab' * 32
        receipt = valid_receipt('0x' + 'cd' * 32, block_hash)
        manifest = json.dumps({'blockHash': block_hash, 'receipts': [receipt]})
        receipts = {'jsonrpc': '2.0', 'id': 1, 'result': [receipt]}
        denial = {'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32601, 'message': 'denied'}}
        methods = ['web3_clientVersion', 'eth_chainId', 'eth_getBlockReceipts', 'debug_traceTransaction']
        for mode in ('warden', 'native', 'buffer-only'):
            valid = [(200, version), (200, chain), (200, receipts),
                     (403, b'RBAC: access denied') if mode == 'native' else (403 if mode == 'warden' else 200, denial)]
            mutations = [(index, mutation) for index in range(3 if mode == 'native' else 4)
                         for mutation in ({'id': True}, {'jsonrpc': '1.0'}, {'jsonrpc': None},
                                          {'result': 'x', 'error': {'code': -32601, 'message': 'denied'}})]
            mutations += [(2, {'result': []}), (2, {'result': [receipt | {'status': '0x0'}]}), (2, {'result': None})]
            if mode == 'native':
                mutations += [(3, b'wrong denial')]
            for index, mutation in [(None, None)] + mutations:
                replies = [(status, dict(body) if isinstance(body, dict) else body) for status, body in valid]
                if index is not None:
                    if isinstance(mutation, dict):
                        replies[index][1].update(mutation)
                    else:
                        replies[index] = (replies[index][0], mutation)
                encoded = [(status, json.dumps(body).encode() if isinstance(body, dict) else body) for status, body in replies]
                with self.subTest(mode=mode, index=index, mutation=mutation), patch('sys.argv', ['client', mode, '/socket', 'net:[anchor]', manifest]), patch.object(client, 'netcheck', return_value='net:[client]', create=True), patch.object(client.socket, 'create_connection', side_effect=OSError(errno.ECONNREFUSED, 'refused')), patch.object(client, 'rpc', side_effect=encoded) as rpc:
                    if index is None:
                        client.main()
                    else:
                        with self.assertRaises(AssertionError) as error:
                            client.main()
                        self.assertIn(repr(replies[index][1]), str(error.exception))
                    expected_count = len(methods) if index is None else index + 1
                    self.assertEqual([call.args[1] for call in rpc.call_args_list], methods[:expected_count])
                    if expected_count >= 3:
                        self.assertEqual(rpc.call_args_list[2].args[2], [block_hash])

    def test_all_arms_reject_missing_result_and_invalid_manifest(self):
        import errno
        import json
        from unittest.mock import patch
        import geth_client as client
        block_hash = '0x' + 'ab' * 32
        manifest = json.dumps({'blockHash': block_hash, 'receipts': [valid_receipt(block=block_hash)]})
        version = {'jsonrpc': '2.0', 'id': 1, 'result': 'Geth/v1.17.11-stable-8f1cb155/linux-arm64/go1.27.4'}
        chain = {'jsonrpc': '2.0', 'id': 1, 'result': '0x539'}
        missing = {'jsonrpc': '2.0', 'id': 1}
        replies = [(200, json.dumps(item).encode()) for item in (version, chain, missing)]
        for mode in ('warden', 'native', 'buffer-only'):
            with self.subTest(mode=mode), patch('sys.argv', ['client', mode, '/socket', 'net:[anchor]', manifest]), \
                 patch.object(client, 'netcheck', return_value='net:[client]', create=True), \
                 patch.object(client.socket, 'create_connection', side_effect=OSError(errno.ECONNREFUSED, 'refused')), \
                 patch.object(client, 'rpc', side_effect=replies) as rpc:
                with self.assertRaises(AssertionError):
                    client.main()
                self.assertEqual([c.args[1] for c in rpc.call_args_list], ['web3_clientVersion', 'eth_chainId', 'eth_getBlockReceipts'])
                self.assertEqual(rpc.call_args_list[-1].args[2], [block_hash])
            for invalid in ({'blockHash': block_hash}, {'blockHash': block_hash, 'receipts': []},
                            {'blockHash': block_hash, 'receipts': [{'blockHash': block_hash}]},
                            {'blockHash': block_hash, 'receipts': [valid_receipt(block=block_hash) | {'cumulativeGasUsed': '0x10000'}]},
                            {'blockHash': block_hash, 'receipts': [valid_receipt(block=block_hash) | {'effectiveGasPrice': '0x77359401'}]}):
                with self.subTest(mode=mode, invalid=invalid), patch('sys.argv', ['client', mode, '/socket', 'net:[anchor]', json.dumps(invalid)]), \
                     patch.object(client, 'rpc') as rpc, patch.object(client.socket, 'create_connection') as connect:
                    with self.assertRaises((AssertionError, RuntimeError)):
                        client.main()
                    rpc.assert_not_called()
                    connect.assert_not_called()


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
        with patch.dict('os.environ', {}, clear=True), patch.object(r.subprocess, 'check_output', side_effect=output) as call, patch.object(r.os, 'stat', return_value=SimpleNamespace(st_mode=stat.S_IFSOCK)):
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
        with patch.dict('os.environ', {}, clear=True), patch.object(r.os, 'stat', return_value=SimpleNamespace(st_mode=stat.S_IFSOCK)), patch.object(r.subprocess, 'check_output', side_effect=output), patch.object(r, 'main', side_effect=main), patch.object(r, 'GETH_ID', None), patch.object(r, 'ANCHOR_ID', 'anchor'), patch('sys.argv', ['runner']):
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
            with self.subTest(failure=failure), patch.object(r, 'image', side_effect=[geth, python, envoy]), patch.object(r, 'create', side_effect=create), patch.object(r, 'inspect', side_effect=lambda x: x), patch.object(r, 'audited', side_effect=audited), patch.object(r, 'verify_anchor', side_effect=verify), patch.object(r, 'verify_peer', side_effect=peer), patch.object(r, 'docker', side_effect=docker), patch.object(Path, 'is_file', return_value=True), patch.object(Path, 'is_symlink', return_value=False):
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
        with patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'DOCKER_HOST', 'unix:///tmp/docker.sock'), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch.object(r.subprocess, 'check_output', side_effect=logs):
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
        with patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch.object(r.subprocess, 'check_output', side_effect=logs):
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
            with self.subTest(recovered=recovered), patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch.object(r.subprocess, 'check_output', side_effect=logs):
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
            with self.subTest(geth_recovers=geth_recovers), patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'CREATED_IDS', {'anchor', 'geth', 'envoy', 'client'}, create=True), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch.object(r.subprocess, 'check_output', side_effect=logs):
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
                with self.subTest(failing_peer=failing_peer, recovers=recovers), patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'CREATED_IDS', {'anchor', 'geth', 'peer'}), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch.object(r.subprocess, 'check_output', side_effect=logs):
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
        with patch.object(r, 'GETH_ID', 'geth'), patch.object(r, 'ANCHOR_ID', 'anchor'), patch.object(r, 'inspect', side_effect=inspect), patch.object(r, 'docker', side_effect=docker), patch.object(r.subprocess, 'check_output') as logs:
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

    def test_fresh_state_failures_before_send(self):
        from unittest.mock import patch
        import geth_seed as seed
        good = ['Geth/v1.17.11-stable-8f1cb155/linux-arm64/go1.27.4', '0x539', '0x0', {'number': '0x0', 'hash': '0x' + 'aa' * 32, 'transactions': [], 'baseFeePerGas': '0x3b9aca00'}, [seed.SENDER], '0x0', '0x0', hex(10**21), '0x0', '0x0', '0x']
        with patch.object(seed, 'rpc', side_effect=good) as rpc:
            seed.prepare()
            self.assertEqual(rpc.call_count, len(good))
        mutants = list(enumerate(['wrong', '0x1', '0x1', good[3] | {'number': '0x1'}, [], '0x1', '0x1', '0x0', '0x1', '0x1', '0x01']))
        mutants += [(3, good[3] | mutation) for mutation in ({'hash': 'bad'}, {'transactions': ['0x1']}, {'baseFeePerGas': '0x77359400'})]
        for index, bad in mutants:
            replies = good.copy()
            replies[index] = bad
            with self.subTest(index=index), patch.object(seed, 'rpc', side_effect=replies) as rpc:
                with self.assertRaises(RuntimeError):
                    seed.prepare()
                self.assertNotIn('eth_sendTransaction', [call.args[0] for call in rpc.call_args_list])

    def test_single_send_on_error_or_timeout(self):
        from unittest.mock import patch
        import geth_seed as seed
        for error in (RuntimeError('RPC error'), TimeoutError('ambiguous')):
            with self.subTest(error=error), patch.object(seed, 'rpc', side_effect=error) as rpc:
                with self.assertRaises(type(error)):
                    seed.transfer(0)
                self.assertEqual(rpc.call_count, 1)
                self.assertEqual(rpc.call_args.args[0], 'eth_sendTransaction')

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

    def test_reference_consistency(self):
        from unittest.mock import patch
        import geth_seed as seed
        receipt = valid_receipt()
        tx = receipt['transactionHash']
        with patch.object(seed, 'rpc', return_value=[receipt]) as rpc:
            self.assertEqual(seed.reference(receipt, [tx]), {'blockHash': receipt['blockHash'], 'receipts': [receipt]})
            rpc.assert_called_once_with('eth_getBlockReceipts', [receipt['blockHash']], deadline=None)
        extra = valid_receipt('0x' + '33' * 32, receipt['blockHash'], '0x1') | {'cumulativeGasUsed': '0xa410'}
        for entries in ([], None, [receipt | {'status': '0x0'}], [receipt | {'blockHash': '0x' + '33' * 32}], [receipt, extra]):
            with self.subTest(entries=entries), patch.object(seed, 'rpc', return_value=entries), self.assertRaises(RuntimeError):
                seed.reference(receipt, [tx])
        with patch.object(seed, 'rpc', return_value=[receipt, extra]):
            self.assertEqual(seed.reference(receipt, [tx, extra['transactionHash']])['receipts'], [receipt, extra])
        with patch.object(seed, 'rpc', return_value=[extra, receipt]), self.assertRaises(RuntimeError):
            seed.reference(receipt, [tx, extra['transactionHash']])

    def test_reference_rejects_inflated_cumulative_gas(self):
        from unittest.mock import patch
        import geth_seed as seed
        first = valid_receipt()
        second = valid_receipt('0x' + '33' * 32, first['blockHash'], '0x1') | {'cumulativeGasUsed': '0xa410'}
        transactions = [first['transactionHash'], second['transactionHash']]
        with patch.object(seed, 'rpc', return_value=[first, second]):
            self.assertEqual(seed.reference(second, transactions)['receipts'], [first, second])
        for index in (0, 1):
            receipts = [dict(first), dict(second)]
            receipts[index]['cumulativeGasUsed'] = '0x10000'
            with self.subTest(index=index), patch.object(seed, 'rpc', return_value=receipts), self.assertRaisesRegex(RuntimeError, 'cumulative'):
                seed.reference(receipts[1], transactions)

    def test_http_destination_and_host(self):
        from unittest.mock import patch, MagicMock
        import geth_seed as seed
        connection = MagicMock()
        connection.getresponse.return_value.status = 200
        connection.getresponse.return_value.read.return_value = b'{"jsonrpc":"2.0","id":1,"result":"ok"}'
        with patch.object(seed.http.client, 'HTTPConnection', return_value=connection) as constructor:
            self.assertEqual(seed.rpc('eth_chainId', []), 'ok')
        constructor.assert_called_once_with('127.0.0.1', 8545, timeout=3)
        self.assertEqual(connection.request.call_args.args[3]['Host'], 'localhost')
        connection.close.assert_called_once()

    def test_runner_seed_verifies_before_after_and_failure(self):
        from unittest.mock import patch
        r = self.runner
        manifest = '{"blockHash":"0xabc","receipts":[{}]}'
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
             patch.object(Path, 'is_file', return_value=True), patch.object(Path, 'is_symlink', return_value=False):
            with self.assertRaisesRegex(RuntimeError, 'seed failure'):
                r.main()
        self.assertEqual(calls, ['create anchor', 'start anchor', 'create geth', 'start geth', 'seed'])

    def test_main_propagates_valid_seed_manifest_to_all_arms(self):
        import errno
        import json
        from unittest.mock import patch
        import geth_client as client
        r = self.runner
        geth = {'Id': 'geth-image', 'RepoDigests': [r.GETH_IMAGE], 'Config': {'Labels': {'version': '1.17.11-stable', 'commit': r.GETH_COMMIT}, 'Volumes': None}}
        python = {'Id': 'python-image', 'Config': {'Volumes': None, 'Entrypoint': None}}
        envoy = {'Id': 'envoy-image', 'Config': {'Volumes': None}}
        receipt = valid_receipt()
        manifest = json.dumps({'blockHash': receipt['blockHash'], 'receipts': [receipt]})
        events = []
        commands = []

        def seed(*args):
            events.append('seed')
            return manifest

        def create(name, args):
            events.append('create ' + name)
            if name.endswith('-client'):
                command = args[args.index('python-image') + 1:]
                commands.append(command)
                mode = name.removesuffix('-client')
                responses = [
                    (200, {'jsonrpc': '2.0', 'id': 1, 'result': 'Geth/v1.17.11-stable-8f1cb155/test'}),
                    (200, {'jsonrpc': '2.0', 'id': 1, 'result': '0x539'}),
                    (200, {'jsonrpc': '2.0', 'id': 1, 'result': [receipt]}),
                    (403, b'RBAC: access denied') if mode == 'native' else
                    (403 if mode == 'warden' else 200, {'jsonrpc': '2.0', 'id': 1, 'error': {'code': -32601, 'message': 'denied'}}),
                ]
                replies = [(status, json.dumps(body).encode() if isinstance(body, dict) else body) for status, body in responses]
                with patch('sys.argv', ['client', *command[3:]]), patch.object(client, 'netcheck', return_value='net:[client]', create=True), \
                     patch.object(client.socket, 'create_connection', side_effect=OSError(errno.ECONNREFUSED, 'refused')), \
                     patch.object(client, 'rpc', side_effect=replies) as rpc:
                    client.main()
                    self.assertEqual([call.args[1] for call in rpc.call_args_list],
                                     ['web3_clientVersion', 'eth_chainId', 'eth_getBlockReceipts', 'debug_traceTransaction'])
                    self.assertEqual(rpc.call_args_list[2].args[2], [receipt['blockHash']])
            return name

        def docker(*args, **kwargs):
            if args[:2] == ('volume', 'create'):
                return r.PROJECT
            if args[0] == 'wait':
                return '0'
            return ''

        def logs(container):
            if container == 'warden':
                return 'warden_event ' + json.dumps({'method': 'debug_traceTransaction', 'decision': 'deny', 'reason': 'static_policy'})
            return ''

        with patch.object(r, 'image', side_effect=[geth, python, envoy]), patch.object(r, 'create', side_effect=create), \
             patch.object(r, 'inspect', side_effect=lambda x: x), patch.object(r, 'audited'), \
             patch.object(r, 'verify_anchor', return_value=('net:[1]', 'start')), \
             patch.object(r, 'verify_peer', return_value='geth-start'), patch.object(r, 'docker', side_effect=docker), \
             patch.object(r, 'seed', side_effect=seed) as seed_call, patch.object(r, 'logs', side_effect=logs), \
             patch.object(r, 'GETH_ID', None), patch.object(r, 'ANCHOR_ID', None), patch.object(r, 'CREATED_IDS', set()), \
             patch.object(Path, 'is_file', return_value=True), patch.object(Path, 'is_symlink', return_value=False), \
             patch.object(r.subprocess, 'check_output', side_effect=AssertionError('subprocess forbidden')), \
             patch.object(client.socket, 'socket', side_effect=AssertionError('socket forbidden')):
            r.main()
        seed_call.assert_called_once()
        self.assertEqual(events, ['create anchor', 'create geth', 'seed', 'create warden', 'create warden-client',
                                  'create native', 'create native-client', 'create buffer-only', 'create buffer-only-client'])
        self.assertEqual(commands, [['python', '-c', r.CLIENT, mode, '/sockets/' + mode + '.sock', 'net:[1]', manifest]
                                    for mode in ('warden', 'native', 'buffer-only')])

    def test_transfer_checks_transaction_and_block(self):
        from unittest.mock import patch
        import geth_seed as seed
        tx = '0x' + '11' * 32
        block_hash = '0x' + '22' * 32
        receipt = valid_receipt(tx, block_hash)
        observed = {'hash': tx, 'from': seed.SENDER, 'to': seed.RECIPIENT, 'value': '0x1', 'nonce': '0x0',
                    'gas': seed.GAS, 'maxFeePerGas': seed.MAX_FEE, 'maxPriorityFeePerGas': seed.PRIORITY,
                    'input': '0x', 'blockHash': block_hash, 'blockNumber': '0x1', 'transactionIndex': '0x0'}
        block = {'hash': block_hash, 'number': '0x1', 'transactions': [tx]}
        for changed in (None, 'value', 'nonce', 'input', 'blockHash', 'transactionIndex', 'block'):
            bad = dict(observed)
            changed_block = dict(block)
            if changed == 'block':
                changed_block['transactions'] = []
            elif changed:
                bad[changed] = 'wrong'
            with self.subTest(changed=changed), patch.object(seed, 'rpc', side_effect=[tx, receipt, bad, changed_block]) as rpc:
                if changed:
                    with self.assertRaises(RuntimeError):
                        seed.transfer(0)
                else:
                    self.assertEqual(seed.transfer(0), (receipt, [tx]))
                self.assertEqual([c.args[0] for c in rpc.call_args_list].count('eth_sendTransaction'), 1)

    def test_main_exact_two_sequential_sends_and_failure(self):
        import json
        from unittest.mock import patch
        import geth_seed as seed
        txs = ['0x' + '11' * 32, '0x' + '22' * 32]
        receipts = [valid_receipt(txs[0], '0x' + '33' * 32),
                    valid_receipt(txs[1], '0x' + '44' * 32) | {'blockNumber': '0x2'}]
        events = []
        for fail in (None, 'send', 'confirm'):
            events.clear()
            def rpc(method, params, deadline=None):
                events.append((method, params))
                if method == 'eth_sendTransaction':
                    nonce = int(params[0]['nonce'], 16)
                    if fail == 'send':
                        raise RuntimeError('first send failed')
                    return txs[nonce]
                if method == 'eth_getTransactionReceipt':
                    if fail == 'confirm':
                        raise RuntimeError('first confirmation failed')
                    return receipts[txs.index(params[0])]
                if method == 'eth_getTransactionByHash':
                    i = txs.index(params[0])
                    receipt = receipts[i]
                    return {'hash': txs[i], 'from': seed.SENDER, 'to': seed.RECIPIENT, 'value': '0x1',
                            'nonce': hex(i), 'gas': seed.GAS, 'maxFeePerGas': seed.MAX_FEE,
                            'maxPriorityFeePerGas': seed.PRIORITY, 'input': '0x', 'blockHash': receipt['blockHash'],
                            'blockNumber': receipt['blockNumber'], 'transactionIndex': '0x0'}
                if method == 'eth_getBlockByHash':
                    i = [r['blockHash'] for r in receipts].index(params[0])
                    return {'hash': params[0], 'number': receipts[i]['blockNumber'], 'transactions': [txs[i]]}
                if method == 'eth_getBlockReceipts':
                    self.assertEqual(params, [receipts[1]['blockHash']])
                    return [receipts[1]]
                self.fail(method)
            with self.subTest(fail=fail), patch.object(seed, 'netcheck', return_value='net:[1]', create=True), \
                 patch.object(seed, 'prepare') as prepare, patch.object(seed, 'rpc', side_effect=rpc), \
                 patch('sys.argv', ['seed', 'net:[1]']), patch('builtins.print') as output:
                if fail:
                    with self.assertRaisesRegex(RuntimeError, 'first'):
                        seed.main()
                else:
                    seed.main()
                    self.assertEqual(json.loads(output.call_args.args[0]), {'blockHash': receipts[1]['blockHash'], 'receipts': [receipts[1]]})
                prepare.assert_called_once()
            sends = [params[0] for method, params in events if method == 'eth_sendTransaction']
            self.assertEqual(len(sends), 1 if fail else 2)
            for i, tx in enumerate(sends):
                self.assertEqual(tx, {'from': seed.SENDER, 'to': seed.RECIPIENT, 'value': '0x1', 'gas': seed.GAS,
                                      'nonce': hex(i), 'maxPriorityFeePerGas': seed.PRIORITY, 'maxFeePerGas': seed.MAX_FEE})
            if not fail:
                methods = [method for method, _ in events]
                self.assertEqual(methods, ['eth_sendTransaction', 'eth_getTransactionReceipt', 'eth_getTransactionByHash',
                                           'eth_getBlockByHash', 'eth_sendTransaction', 'eth_getTransactionReceipt',
                                           'eth_getTransactionByHash', 'eth_getBlockByHash', 'eth_getBlockReceipts'])

    def test_startup_and_overall_deadlines_prevent_send(self):
        from unittest.mock import patch
        import geth_seed as seed
        for clock, transfer_result in (([0, 0, 1, 31], None), ([0, 0, 1, 1, 91], None)):
            with self.subTest(clock=clock), patch.object(seed, 'netcheck', return_value='net:[1]', create=True), \
                 patch.object(seed, 'prepare'), patch.object(seed, 'transfer') as transfer, \
                 patch.object(seed.time, 'monotonic', side_effect=clock), patch('sys.argv', ['seed', 'net:[1]']):
                with self.assertRaisesRegex(RuntimeError, 'deadline'):
                    seed.main()
                transfer.assert_not_called()
        with patch.object(seed, 'rpc') as rpc, patch.object(seed.time, 'monotonic', return_value=90):
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                seed.transfer(1, 90)
            rpc.assert_not_called()
        with patch.object(seed, 'netcheck', return_value='net:[1]', create=True), patch.object(seed, 'prepare'), \
             patch.object(seed, 'transfer', return_value=(valid_receipt(), [])) as transfer, \
             patch.object(seed.time, 'monotonic', side_effect=[0, 0, 1, 1, 1, 91]), patch('sys.argv', ['seed', 'net:[1]']):
            with self.assertRaisesRegex(RuntimeError, 'deadline'):
                seed.main()
            self.assertEqual(transfer.call_count, 1)

    def test_rpc_late_success_is_rejected_and_remaining_timeout(self):
        from unittest.mock import patch, MagicMock
        import geth_seed as seed
        connection = MagicMock()
        connection.getresponse.return_value.status = 200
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
        for error in (subprocess.TimeoutExpired('docker exec', 120), subprocess.CalledProcessError(1, 'docker exec')):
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
             patch.object(r.subprocess, 'check_output', return_value=''), patch('sys.argv', ['runner']):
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


if __name__ == '__main__':
    unittest.main()
