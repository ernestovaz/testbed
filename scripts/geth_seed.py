import http.client
import json
import socket
import signal
import sys
import time

from geth_receipt import SENDER, RECIPIENT, PRIORITY, MAX_FEE, hash_value, quantity, validate_receipt
GAS = '0x5208'


class IndexingInProgress(Exception):
    pass


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def same_json(a, b):
    return json.dumps(a, sort_keys=True, separators=(',', ':')) == json.dumps(b, sort_keys=True, separators=(',', ':'))


def remaining(deadline):
    if deadline is None:
        return 3
    seconds = deadline - time.monotonic()
    require(seconds > 0, 'deadline exceeded')
    return min(3, seconds)


def rpc(method, params, deadline=None):
    connection = http.client.HTTPConnection('127.0.0.1', 8545, timeout=remaining(deadline))
    try:
        connection.request('POST', '/', json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}),
                           {'Content-Type': 'application/json', 'Host': 'localhost'})
        response = connection.getresponse()
        body = response.read(1024 * 1024 + 1)
        require(response.status == 200 and len(body) <= 1024 * 1024, 'RPC HTTP status or response size')
        result = json.loads(body)
        valid_envelope = (isinstance(result, dict) and result.get('jsonrpc') == '2.0'
                          and type(result.get('id')) is int and result['id'] == 1)
        if (valid_envelope and method == 'eth_getTransactionReceipt' and 'result' not in result
                and result.get('error') == {'code': -32000, 'message': 'transaction indexing is in progress'}):
            raise IndexingInProgress()
        require(valid_envelope and 'result' in result and 'error' not in result, 'RPC error or invalid envelope: ' + repr(result))
        remaining(deadline)
        return result['result']
    finally:
        connection.close()


def prepare(deadline=None):
    def call(method, params):
        return rpc(method, params, deadline=deadline)
    version = call('web3_clientVersion', [])
    require(isinstance(version, str) and version.startswith('Geth/v1.17.11-stable-8f1cb155/'), 'unexpected Geth version')
    require(call('eth_chainId', []) == '0x539', 'unexpected chain')
    require(call('eth_blockNumber', []) == '0x0', 'chain is not fresh')
    block = call('eth_getBlockByNumber', ['latest', False])
    require(isinstance(block, dict) and block.get('number') == '0x0' and hash_value(block.get('hash'))
            and block.get('transactions') == [], 'unexpected genesis head')
    require(quantity(block.get('baseFeePerGas')) <= int(MAX_FEE, 16) - int(PRIORITY, 16), 'base fee exceeds fixed fee budget')
    accounts = call('eth_accounts', [])
    require(isinstance(accounts, list) and len(accounts) == 1 and isinstance(accounts[0], str) and accounts[0].lower() == SENDER, 'unexpected developer account')
    require(call('eth_getTransactionCount', [SENDER, 'latest']) == '0x0', 'sender latest nonce not fresh')
    require(call('eth_getTransactionCount', [SENDER, 'pending']) == '0x0', 'sender pending nonce not fresh')
    require(quantity(call('eth_getBalance', [SENDER, 'latest'])) >= 2 * (int(GAS, 16) * int(MAX_FEE, 16) + 1), 'insufficient developer balance')
    require(call('eth_getTransactionCount', [RECIPIENT, 'latest']) == '0x0', 'recipient nonce not fresh')
    require(call('eth_getBalance', [RECIPIENT, 'latest']) == '0x0', 'recipient balance not fresh')
    require(call('eth_getCode', [RECIPIENT, 'latest']) == '0x', 'recipient has code')


def poll_receipt(tx_hash, overall_deadline=None):
    deadline = time.monotonic() + 30
    if overall_deadline is not None:
        deadline = min(deadline, overall_deadline)
    while True:
        remaining(deadline)
        try:
            receipt = rpc('eth_getTransactionReceipt', [tx_hash], deadline=deadline)
        except IndexingInProgress:
            receipt = None
        remaining(deadline)
        if receipt is None:
            time.sleep(min(0.2, remaining(deadline)))
            continue
        validate_receipt(receipt, tx_hash)
        return receipt


def transfer(nonce, deadline=None):
    tx = {'from': SENDER, 'to': RECIPIENT, 'value': '0x1', 'gas': GAS, 'nonce': hex(nonce),
          'maxPriorityFeePerGas': PRIORITY, 'maxFeePerGas': MAX_FEE}
    remaining(deadline)
    tx_hash = rpc('eth_sendTransaction', [tx], deadline=deadline)
    require(hash_value(tx_hash), 'invalid send transaction hash')
    receipt = poll_receipt(tx_hash, deadline)
    observed = rpc('eth_getTransactionByHash', [tx_hash], deadline=deadline)
    require(isinstance(observed, dict) and observed.get('hash') == tx_hash
            and isinstance(observed.get('from'), str) and observed['from'].lower() == SENDER
            and isinstance(observed.get('to'), str) and observed['to'].lower() == RECIPIENT
            and observed.get('value') == '0x1' and observed.get('nonce') == hex(nonce)
            and observed.get('gas') == GAS and observed.get('maxFeePerGas') == MAX_FEE
            and observed.get('maxPriorityFeePerGas') == PRIORITY and observed.get('input') == '0x'
            and observed.get('blockHash') == receipt['blockHash'] and observed.get('blockNumber') == receipt['blockNumber']
            and observed.get('transactionIndex') == receipt['transactionIndex'], 'transaction data mismatch')
    block = rpc('eth_getBlockByHash', [receipt['blockHash'], False], deadline=deadline)
    index = quantity(receipt['transactionIndex'])
    require(isinstance(block, dict) and block.get('hash') == receipt['blockHash'] and block.get('number') == receipt['blockNumber']
            and isinstance(block.get('transactions'), list) and index < len(block['transactions'])
            and all(hash_value(item) for item in block['transactions'])
            and len(set(block['transactions'])) == len(block['transactions'])
            and block['transactions'][index] == tx_hash, 'receipt block or index mismatch')
    print('confirmed transaction', tx_hash, 'block', receipt['blockHash'], 'number', receipt['blockNumber'],
          'index', receipt['transactionIndex'], file=sys.stderr, flush=True)
    return receipt, block['transactions']


def reference(receipt, transactions, deadline=None):
    block_hash = receipt['blockHash']
    receipts = rpc('eth_getBlockReceipts', [block_hash], deadline=deadline)
    require(isinstance(receipts, list) and receipts and len(receipts) == len(transactions), 'block receipts missing or count mismatch')
    seen = set()
    cumulative_gas = 0
    for index, entry in enumerate(receipts):
        require(isinstance(entry, dict) and entry.get('blockHash') == block_hash
                and entry.get('blockNumber') == receipt['blockNumber'] and entry.get('transactionIndex') == hex(index)
                and entry.get('transactionHash') == transactions[index] and entry['transactionHash'] not in seen, 'invalid block receipt')
        validate_receipt(entry, transactions[index])
        cumulative_gas += quantity(entry['gasUsed'])
        require(quantity(entry['cumulativeGasUsed']) == cumulative_gas, 'invalid cumulative gas sequence')
        seen.add(entry['transactionHash'])
    index = quantity(receipt['transactionIndex'])
    require(index < len(receipts) and same_json(receipts[index], receipt), 'individual and block receipts mismatch')
    return {'blockHash': block_hash, 'receipts': receipts}


def main():
    require(__debug__ and len(sys.argv) == 2, 'invalid seed arguments')
    overall = time.monotonic() + 90
    expected = sys.argv[1]
    require(netcheck() == expected, 'seed namespace mismatch')
    deadline = min(time.monotonic() + 30, overall)
    while True:
        remaining(deadline)
        try:
            prepare(deadline)
            remaining(deadline)
            break
        except (ConnectionRefusedError, socket.timeout) as error:
            if time.monotonic() >= deadline:
                raise RuntimeError('Geth startup timeout') from error
            time.sleep(min(0.2, remaining(deadline)))
    remaining(overall)
    first, _ = transfer(0, overall)
    remaining(overall)
    second, transactions = transfer(1, overall)
    require(first['transactionHash'] != second['transactionHash'], 'duplicate transaction hash')
    manifest = reference(second, transactions, overall)
    remaining(overall)
    require(netcheck() == expected, 'seed namespace changed')
    output = json.dumps(manifest, separators=(',', ':'))
    require(len(output.encode()) <= 65536, 'manifest too large')
    print(output, flush=True)


if __name__ == '__main__':
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, 100)
    main()
