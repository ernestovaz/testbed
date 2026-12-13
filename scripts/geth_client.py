import errno
import http.client
import json
import socket
import sys
import time

from geth_receipt import quantity, validate_receipt


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=3)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(3)
        self.sock.connect(self.path)


def rpc(path, method, params):
    connection = UnixHTTP(path)
    connection.request('POST', '/', json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}), {'Content-Type': 'application/json'})
    response = connection.getresponse()
    result = response.status, response.read()
    connection.close()
    return result


def envelope(response):
    return (isinstance(response, dict) and response.get('jsonrpc') == '2.0'
            and type(response.get('id')) is int and response['id'] == 1)


def success(response):
    return envelope(response) and 'result' in response and 'error' not in response


def error_response(response):
    if not envelope(response) or 'result' in response or not isinstance(response.get('error'), dict):
        return False
    error = response['error']
    return type(error.get('code')) is int and isinstance(error.get('message'), str)


def main():
    if not __debug__:
        raise RuntimeError('assertions must be enabled')
    mode, path, anchor_namespace, raw_manifest = sys.argv[1:]
    assert len(raw_manifest.encode()) <= 65536, 'manifest too large'
    manifest = json.loads(raw_manifest)
    assert (isinstance(manifest, dict) and set(manifest) == {'blockHash', 'receipts'}
            and isinstance(manifest['blockHash'], str) and len(manifest['blockHash']) == 66
            and manifest['blockHash'].startswith('0x') and all(c in '0123456789abcdef' for c in manifest['blockHash'][2:])
            and isinstance(manifest['receipts'], list) and manifest['receipts']
            and all(isinstance(receipt, dict) and receipt.get('blockHash') == manifest['blockHash'] for receipt in manifest['receipts'])), 'invalid manifest'
    cumulative_gas = 0
    for index, receipt in enumerate(manifest['receipts']):
        validate_receipt(receipt, receipt.get('transactionHash'))
        cumulative_gas += quantity(receipt['gasUsed'])
        assert receipt['transactionIndex'] == hex(index) and quantity(receipt['cumulativeGasUsed']) == cumulative_gas, 'invalid manifest receipt sequence'
    client_namespace = netcheck()
    if client_namespace == anchor_namespace:
        raise RuntimeError('client shares the Geth network namespace')
    print('client network namespace:', client_namespace, flush=True)
    try:
        socket.create_connection(('127.0.0.1', 8545), timeout=1).close()
    except OSError as error:
        if error.errno != errno.ECONNREFUSED:
            raise
        print('client own loopback: connection refused', flush=True)
    else:
        raise RuntimeError('client reached own loopback port 8545')

    for attempt in range(100):
        try:
            status, body = rpc(path, 'web3_clientVersion', [])
        except (OSError, http.client.HTTPException):
            time.sleep(0.2)
            continue
        if status == 200:
            break
        time.sleep(0.2)
    else:
        raise RuntimeError('Geth/Envoy startup timeout')
    response = json.loads(body)
    assert success(response) and isinstance(response['result'], str) and response['result'].startswith('Geth/v1.17.11-stable-8f1cb155/'), response
    version_response = response
    for method, params, expected in [('eth_chainId', [], '0x539'), ('eth_getBlockReceipts', [manifest['blockHash']], manifest['receipts'])]:
        status, body = rpc(path, method, params)
        response = json.loads(body)
        assert (status == 200 and success(response)
                and json.dumps(response['result'], sort_keys=True, separators=(',', ':'))
                == json.dumps(expected, sort_keys=True, separators=(',', ':'))), (method, status, response)
        print(method, response, flush=True)
    print('web3_clientVersion', version_response, flush=True)
    status, body = rpc(path, 'debug_traceTransaction', [])
    print(mode, 'debug response:', status, repr(body), flush=True)
    if mode == 'warden':
        response = json.loads(body)
        assert status == 403 and error_response(response) and response['error']['code'] == -32601, (status, response)
    elif mode == 'native':
        assert status == 403 and body == b'RBAC: access denied', (status, body)
    else:
        response = json.loads(body)
        assert status == 200 and error_response(response) and response['error']['code'] == -32601, (status, response)


if __name__ == '__main__':
    main()
