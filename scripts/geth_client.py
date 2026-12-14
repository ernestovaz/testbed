import base64
import errno
import http.client
import json
import signal
import socket
import sys
import time

from geth_receipt import quantity, validate_receipt
from geth_http import EntityError, StrictHTTPResponse, read_entity

MAX_BODY = 256 * 1024
HEADERS = {'Content-Type': 'application/json', 'Host': 'localhost'}


class Inconclusive(RuntimeError):
    pass


class ResponseFailure(Inconclusive):
    def __init__(self, message, status, headers, body):
        super().__init__(message)
        self.status, self.headers, self.body = status, headers, body


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=3)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(3)
        self.sock.connect(self.path)


def cases(manifest):
    small = json.dumps(manifest['small']['blockHash']).encode()
    large = json.dumps(manifest['large']['blockHash']).encode()
    target = b'{"jsonrpc":"2.0","method":"eth_getBlockReceipts","params":['
    return [
        ('small', target + small + b'],"id":101}'),
        ('large', target + large + b'],"id":102}'),
        ('k-plus-one', target + large + b'],"id":103}'),
        ('chain', b'{"jsonrpc":"2.0","method":"eth_chainId","id":201}'),
        ('chain-array', b'{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":202}'),
        ('string-id', b'{"jsonrpc":"2.0","method":"eth_chainId","id":"abc"}'),
        ('null-id', b'{"jsonrpc":"2.0","method":"eth_chainId","id":null}'),
        ('null-params', b'{"jsonrpc":"2.0","method":"eth_chainId","params":null,"id":204}'),
        ('duplicate-a-b', b'{"jsonrpc":"2.0","method":"eth_chainId","method":"net_version","id":205}'),
        ('duplicate-b-a', b'{"jsonrpc":"2.0","method":"net_version","method":"eth_chainId","id":206}'),
        ('malformed', b'not json'),
        ('batch', b'[{"jsonrpc":"2.0","method":"eth_chainId","id":209}]'),
        ('notification', b'{"jsonrpc":"2.0","method":"eth_chainId"}'),
        ('debug', b'{"jsonrpc":"2.0","method":"debug_traceTransaction","params":[],"id":210}'),
        ('debug-notification', b'{"jsonrpc":"2.0","method":"debug_traceTransaction","params":[]}'),
    ]


def encoded(body):
    return base64.b64encode(body).decode('ascii')


def parsed(body):
    try:
        return json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None


def post(mode, path, body):
    if len(body) > 65536:
        raise Inconclusive('request body exceeds limit')
    connection = http.client.HTTPConnection('127.0.0.1', 8545, timeout=3) if mode == 'direct' else UnixHTTP(path)
    connection.response_class = StrictHTTPResponse
    response = None
    data = b''
    try:
        connection.request('POST', '/', body, HEADERS)
        response = connection.getresponse()
        headers = response.getheaders()
        try:
            data = read_entity(response, MAX_BODY)
        except EntityError as error:
            raise ResponseFailure(str(error), response.status, headers, error.prefix) from error
        return response.status, headers, data
    finally:
        connection.close()


def observe(mode, path, run_id, sequence, name, body):
    record = {'run_id': run_id, 'arm': mode, 'sequence': sequence, 'case': name,
              'method': 'POST', 'path': '/', 'request_headers': HEADERS, 'request_base64': encoded(body),
              'start_wall': time.time(), 'start_monotonic': time.monotonic(),
              'status': None, 'response_headers': [], 'entity_base64': None, 'entity_prefix': 'unavailable', 'json': None, 'json_valid': False}
    try:
        status, headers, entity = post(mode, path, body)
        record.update(status=status, response_headers=headers, entity_base64=encoded(entity), entity_prefix='complete',
                      json=parsed(entity), observation='response' if entity else 'empty_response')
        try:
            json.loads(entity)
            record['json_valid'] = True
        except (ValueError, UnicodeDecodeError):
            pass
    except (OSError, http.client.HTTPException, Inconclusive) as error:
        if isinstance(error, ResponseFailure):
            record.update(status=error.status, response_headers=error.headers)
            if error.body is not None:
                record.update(entity_base64=encoded(error.body), entity_prefix='available_partial', json=parsed(error.body))
        record.update(observation='inconclusive', error=type(error).__name__ + ': ' + str(error))
        raise Inconclusive(name + ': transport or response ambiguity') from error
    finally:
        record['end_wall'] = time.time()
        record['end_monotonic'] = time.monotonic()
        print('observation ' + json.dumps(record, separators=(',', ':')), flush=True)
    return record


def valid_result(record, rpc_id, result):
    response = record['json']
    return (record['status'] == 200 and isinstance(response, dict) and response.get('jsonrpc') == '2.0'
            and 'id' in response and type(response.get('id')) is type(rpc_id) and response.get('id') == rpc_id
            and 'result' in response and 'error' not in response
            and json.dumps(response['result'], sort_keys=True, separators=(',', ':'))
            == json.dumps(result, sort_keys=True, separators=(',', ':')))


def valid_error(record, status, rpc_id, code):
    response = record['json']
    return (record['status'] == status and isinstance(response, dict) and response.get('jsonrpc') == '2.0'
            and 'id' in response and type(response.get('id')) is type(rpc_id) and response.get('id') == rpc_id
            and 'result' not in response and isinstance(response.get('error'), dict)
            and type(response['error'].get('code')) is int and response['error']['code'] == code
            and isinstance(response['error'].get('message'), str))


def check_case(mode, name, record, manifest):
    if name in ('small', 'large') or name == 'k-plus-one' and mode in ('direct', 'buffer-only'):
        dataset = 'small' if name == 'small' else 'large'
        rpc_id = {'small': 101, 'large': 102, 'k-plus-one': 103}[name]
        assert valid_result(record, rpc_id, manifest[dataset]['receipts']), (mode, name, record)
    elif name == 'k-plus-one' and mode == 'warden':
        assert valid_error(record, 429, 103, -32001), (mode, name, record)
    elif name == 'k-plus-one' and mode == 'native':
        assert record['status'] == 429 and record['entity_base64'] == encoded(b'local_rate_limited'), (mode, name, record)
    elif name in ('chain', 'chain-array', 'string-id'):
        rpc_id = {'chain': 201, 'chain-array': 202, 'string-id': 'abc'}[name]
        assert valid_result(record, rpc_id, '0x539'), (mode, name, record)
    elif mode == 'warden' and name in ('null-params', 'duplicate-a-b', 'duplicate-b-a', 'malformed', 'batch'):
        assert valid_error(record, 400, None, -32700 if name == 'malformed' else -32600), (mode, name, record)
    elif name == 'debug' and mode == 'warden':
        assert valid_error(record, 403, 210, -32601), (mode, name, record)
    elif name == 'debug' and mode == 'native':
        assert record['status'] == 403 and record['entity_base64'] == encoded(b'RBAC: access denied'), (mode, name, record)
    elif name == 'debug' and mode in ('direct', 'buffer-only'):
        assert valid_error(record, 200, 210, -32601), (mode, name, record)
    elif name == 'notification':
        assert record['status'] == 200 and record['entity_base64'] == encoded(b''), (mode, name, record)
    elif name == 'debug-notification':
        status, entity = (204, b'') if mode == 'warden' else (403, b'RBAC: access denied') if mode == 'native' else (200, b'')
        assert record['status'] == status and record['entity_base64'] == encoded(entity), (mode, name, record)


def check_window(records):
    start, end = records[0], records[-1]
    points = [(r[key + '_wall'], r[key + '_monotonic']) for r in records for key in ('start', 'end')]
    wall = end['end_wall'] - start['start_wall']
    monotonic = end['end_monotonic'] - start['start_monotonic']
    if (monotonic >= 3 or int(start['start_wall'] // 3) != int(end['end_wall'] // 3)
            or any(w2 < w1 or m2 < m1 or abs((w2 - w1) - (m2 - m1)) > 0.1
                   for (w1, m1), (w2, m2) in zip(points, points[1:]))
            or abs(wall - monotonic) > 0.1):
        raise Inconclusive('WARDeN burst crossed epoch or clock moved')


def align_window():
    before_wall, before_mono = time.time(), time.monotonic()
    delay = 3 - (before_wall % 3) + 0.03
    time.sleep(delay)
    wall, mono = time.time(), time.monotonic()
    if mono < before_mono or wall < before_wall or abs((wall - before_wall) - (mono - before_mono)) > 0.1 or wall % 3 > 0.3:
        raise Inconclusive('WARDeN epoch alignment uncertain')


def main():
    if not __debug__:
        raise RuntimeError('assertions must be enabled')
    mode, path, anchor_namespace, raw_manifest, run_id = sys.argv[1:]
    assert mode in ('direct', 'warden', 'native', 'buffer-only'), 'invalid mode'
    assert len(raw_manifest.encode()) <= 65536, 'manifest too large'
    manifest = json.loads(raw_manifest)
    assert isinstance(manifest, dict) and set(manifest) == {'small', 'large'}, 'invalid manifest'
    hashes = set()
    for name, count in (('small', 1), ('large', 8)):
        dataset = manifest[name]
        assert (isinstance(dataset, dict) and set(dataset) == {'blockHash', 'receipts'}
                and isinstance(dataset['blockHash'], str) and len(dataset['blockHash']) == 66
                and dataset['blockHash'].startswith('0x') and all(c in '0123456789abcdef' for c in dataset['blockHash'][2:])
                and isinstance(dataset['receipts'], list) and len(dataset['receipts']) == count
                and all(isinstance(receipt, dict) and receipt.get('blockHash') == dataset['blockHash'] for receipt in dataset['receipts'])), 'invalid manifest dataset'
        cumulative_gas = 0
        for index, receipt in enumerate(dataset['receipts']):
            validate_receipt(receipt, receipt.get('transactionHash'))
            assert receipt['transactionHash'] not in hashes, 'duplicate manifest transaction'
            hashes.add(receipt['transactionHash'])
            cumulative_gas += quantity(receipt['gasUsed'])
            assert (receipt['blockNumber'] == dataset['receipts'][0]['blockNumber'] and receipt['transactionIndex'] == hex(index)
                    and quantity(receipt['cumulativeGasUsed']) == cumulative_gas), 'invalid manifest receipt sequence'
    assert manifest['small']['blockHash'] != manifest['large']['blockHash'], 'duplicate manifest block'
    client_namespace = netcheck()
    if mode == 'direct':
        assert client_namespace == anchor_namespace, 'direct namespace differs from anchor'
    else:
        assert client_namespace != anchor_namespace, 'client shares Geth namespace'
        try:
            socket.create_connection(('127.0.0.1', 8545), timeout=1).close()
        except OSError as error:
            if error.errno != errno.ECONNREFUSED:
                raise
        else:
            raise RuntimeError('client reached own loopback port 8545')
    print('client network namespace:', client_namespace, flush=True)
    readiness = b'{"jsonrpc":"2.0","method":"web3_clientVersion","params":[],"id":1}'
    deadline = time.monotonic() + 15
    while True:
        try:
            status, _, body = post(mode, path, readiness)
            response = parsed(body)
            if status == 200 and isinstance(response, dict) and response.get('jsonrpc') == '2.0' and type(response.get('id')) is int and response['id'] == 1 and isinstance(response.get('result'), str) and response['result'].startswith('Geth/v1.17.11-stable-8f1cb155/'):
                print('readiness version:', response['result'], flush=True)
                break
        except (OSError, http.client.HTTPException):
            pass
        if time.monotonic() >= deadline:
            raise Inconclusive('readiness deadline')
        time.sleep(0.2)
    if mode == 'warden':
        align_window()
    records = []
    for sequence, (name, body) in enumerate(cases(manifest), 1):
        record = observe(mode, path, run_id, sequence, name, body)
        records.append(record)
        if sequence == 3 and mode == 'warden':
            check_window(records)
            print('WARDeN sampled epoch qualified (subject to arm continuity):', int(records[0]['start_wall'] // 3), 'wall', records[0]['start_wall'], records[2]['end_wall'], 'monotonic', records[0]['start_monotonic'], records[2]['end_monotonic'], flush=True)
        check_case(mode, name, record, manifest)


if __name__ == '__main__':
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, 35)
    main()
