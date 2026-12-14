import http.client
import json
import socket
import signal
import sys
import time

from geth_receipt import SENDER, RECIPIENT, PRIORITY, MAX_FEE, hash_value, quantity, validate_receipt
from geth_http import StrictHTTPResponse, read_entity
GAS = '0x5208'
MAX_HISTORY = 64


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
    connection.response_class = StrictHTTPResponse
    try:
        connection.request('POST', '/', json.dumps({'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}),
                           {'Content-Type': 'application/json', 'Host': 'localhost'})
        response = connection.getresponse()
        body = read_entity(response, 1024 * 1024)
        require(response.status == 200, 'RPC HTTP status')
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


def block_at(number, deadline):
    block = rpc('eth_getBlockByNumber', [hex(number), False], deadline=deadline)
    require(isinstance(block, dict) and block.get('number') == hex(number) and hash_value(block.get('hash'))
            and isinstance(block.get('transactions'), list), 'invalid canonical block')
    return block


def empty_history(start, end, deadline):
    require(end >= quantity(start['number']) and end <= MAX_HISTORY, 'canonical history out of bounds')
    previous = start
    for number in range(quantity(start['number']) + 1, end + 1):
        block = block_at(number, deadline)
        require(block.get('parentHash') == previous['hash'] and block['transactions'] == [], 'nonempty or discontinuous history')
        previous = block
    return previous


def state(nonce, balance, deadline):
    call = lambda method, params: rpc(method, params, deadline=deadline)
    require(call('eth_getTransactionCount', [SENDER, 'latest']) == hex(nonce), 'sender latest nonce mismatch')
    require(call('eth_getTransactionCount', [SENDER, 'pending']) == hex(nonce), 'sender pending nonce mismatch')
    sender_balance = quantity(call('eth_getBalance', [SENDER, 'latest']))
    require(sender_balance >= (9 - nonce) * (int(GAS, 16) * int(MAX_FEE, 16) + 1), 'insufficient developer balance')
    if balance is not None:
        require(sender_balance == balance, 'sender balance mismatch')
    require(call('eth_getTransactionCount', [RECIPIENT, 'latest']) == '0x0', 'recipient nonce mismatch')
    require(call('eth_getBalance', [RECIPIENT, 'latest']) == hex(nonce), 'recipient balance mismatch')
    require(call('eth_getCode', [RECIPIENT, 'latest']) == '0x', 'recipient has code')
    return sender_balance


def fee_budget(block):
    base = quantity(block.get('baseFeePerGas'))
    require(base + (base + 7) // 8 <= int(MAX_FEE, 16) - int(PRIORITY, 16), 'next base fee exceeds fixed fee budget')
    require(quantity(block.get('gasLimit')) >= 8 * int(GAS, 16), 'block gas limit too low')


def prepare(deadline=None):
    call = lambda method, params: rpc(method, params, deadline=deadline)
    version = call('web3_clientVersion', [])
    require(isinstance(version, str) and version.startswith('Geth/v1.17.11-stable-8f1cb155/'), 'unexpected Geth version')
    require(call('eth_chainId', []) == '0x539', 'unexpected chain')
    genesis = block_at(0, deadline)
    require(genesis['transactions'] == [], 'used genesis')
    number = quantity(call('eth_blockNumber', []))
    head = empty_history(genesis, number, deadline)
    accounts = call('eth_accounts', [])
    require(isinstance(accounts, list) and len(accounts) == 1 and isinstance(accounts[0], str) and accounts[0].lower() == SENDER, 'unexpected developer account')
    balance = state(0, None, deadline)
    latest = call('eth_getBlockByNumber', ['latest', False])
    require(isinstance(latest, dict) and latest.get('number') == head['number'] and latest.get('hash') == head['hash'], 'inconclusive: fresh snapshot changed')
    return head, balance


def next_empty_head(previous, deadline):
    while True:
        remaining(deadline)
        number = quantity(rpc('eth_blockNumber', [], deadline=deadline))
        head = empty_history(previous, number, deadline)
        if number > quantity(previous['number']):
            fee_budget(head)
            return head
        time.sleep(min(0.2, remaining(deadline)))


def poll_receipt(tx_hash, deadline=None):
    if deadline is None:
        deadline = time.monotonic() + 30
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


def group(start_nonce, count, previous, deadline):
    hashes = []
    for nonce in range(start_nonce, start_nonce + count):
        tx = {'from': SENDER, 'to': RECIPIENT, 'value': '0x1', 'gas': GAS, 'nonce': hex(nonce),
              'maxPriorityFeePerGas': PRIORITY, 'maxFeePerGas': MAX_FEE}
        remaining(deadline)
        tx_hash = rpc('eth_sendTransaction', [tx], deadline=deadline)
        require(hash_value(tx_hash) and tx_hash not in hashes, 'invalid or duplicate send transaction hash')
        hashes.append(tx_hash)
    receipts = [poll_receipt(tx_hash, deadline) for tx_hash in hashes]
    first = receipts[0]
    block_hash, block_number = first['blockHash'], first['blockNumber']
    block = rpc('eth_getBlockByHash', [block_hash, False], deadline=deadline)
    require(isinstance(block, dict) and block.get('hash') == block_hash and block.get('number') == block_number
            and block.get('transactions') == hashes, 'inconclusive: block membership mismatch or group split')
    cumulative = 0
    for index, (tx_hash, receipt) in enumerate(zip(hashes, receipts)):
        require(receipt['blockHash'] == block_hash and receipt['blockNumber'] == block_number
                and receipt['transactionIndex'] == hex(index), 'inconclusive: receipt block or order mismatch')
        cumulative += quantity(receipt['gasUsed'])
        require(quantity(receipt['cumulativeGasUsed']) == cumulative, 'invalid cumulative gas sequence')
        observed = rpc('eth_getTransactionByHash', [tx_hash], deadline=deadline)
        require(isinstance(observed, dict) and observed.get('hash') == tx_hash
                and isinstance(observed.get('from'), str) and observed['from'].lower() == SENDER
                and isinstance(observed.get('to'), str) and observed['to'].lower() == RECIPIENT
                and observed.get('value') == '0x1' and observed.get('nonce') == hex(start_nonce + index)
                and observed.get('type') == '0x2' and observed.get('chainId') == '0x539'
                and observed.get('gas') == GAS and observed.get('maxFeePerGas') == MAX_FEE
                and observed.get('maxPriorityFeePerGas') == PRIORITY and observed.get('input') == '0x'
                and observed.get('blockHash') == block_hash and observed.get('blockNumber') == block_number
                and observed.get('transactionIndex') == hex(index), 'transaction data mismatch')
    reference = rpc('eth_getBlockReceipts', [block_hash], deadline=deadline)
    require(isinstance(reference, list) and len(reference) == count and same_json(reference, receipts), 'block receipt reference mismatch')
    number = quantity(block_number)
    require(number > quantity(previous['number']), 'group did not follow timing head')
    parent = empty_history(previous, number - 1, deadline)
    canonical = block_at(number, deadline)
    require(canonical.get('hash') == block_hash and canonical.get('parentHash') == parent['hash']
            and canonical.get('transactions') == hashes and quantity(canonical.get('gasUsed')) == cumulative,
            'group block not canonical or gas mismatch')
    print('verified group', count, 'block', block_hash, 'number', block_number, 'transactions', hashes, file=sys.stderr, flush=True)
    return {'blockHash': block_hash, 'receipts': reference}, canonical


def cost(receipts, block):
    miner = block.get('miner')
    require(isinstance(miner, str) and len(miner) == 42 and miner.startswith('0x')
            and all(c in '0123456789abcdefABCDEF' for c in miner[2:]), 'invalid block fee recipient')
    base = quantity(block.get('baseFeePerGas'))
    total = 0
    for receipt in receipts:
        price = quantity(receipt['effectiveGasPrice'])
        require(price >= base, 'effective gas price below base fee')
        tip = price - base if miner.lower() == SENDER else 0
        total += 1 + quantity(receipt['gasUsed']) * (price - tip)
    return total


def main():
    require(__debug__ and len(sys.argv) == 2, 'invalid seed arguments')
    overall = time.monotonic() + 150
    expected = sys.argv[1]
    require(netcheck() == expected, 'seed namespace mismatch')
    deadline = min(time.monotonic() + 30, overall)
    while True:
        remaining(deadline)
        try:
            head, balance = prepare(deadline)
            remaining(deadline)
            break
        except (ConnectionRefusedError, socket.timeout) as error:
            if time.monotonic() >= deadline:
                raise RuntimeError('Geth startup timeout') from error
            time.sleep(min(0.2, remaining(deadline)))
    remaining(overall)
    deadline = min(time.monotonic() + 45, overall)
    head = next_empty_head(head, deadline)
    state(0, balance, deadline)
    small, head = group(0, 1, head, deadline)
    balance -= cost(small['receipts'], head)
    state(1, balance, deadline)
    remaining(overall)
    deadline = min(time.monotonic() + 45, overall)
    head = next_empty_head(head, deadline)
    state(1, balance, deadline)
    require(block_at(quantity(small['receipts'][0]['blockNumber']), deadline)['hash'] == small['blockHash'], 'small block no longer canonical')
    large, head = group(1, 8, head, deadline)
    require(small['blockHash'] != large['blockHash'] and small['receipts'][0]['transactionHash'] not in
            [r['transactionHash'] for r in large['receipts']], 'datasets overlap')
    balance -= cost(large['receipts'], head)
    state(9, balance, deadline)
    require(block_at(quantity(small['receipts'][0]['blockNumber']), deadline)['hash'] == small['blockHash'], 'small block no longer canonical')
    remaining(overall)
    require(netcheck() == expected, 'seed namespace changed')
    output = json.dumps({'small': small, 'large': large}, separators=(',', ':'))
    require(len(output.encode()) <= 65536, 'manifest too large')
    remaining(overall)
    print(output, flush=True)


if __name__ == '__main__':
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    signal.setitimer(signal.ITIMER_REAL, 160)
    main()
