import re

SENDER = '0x71562b71999873db5b286df957af199ec94617f7'
RECIPIENT = '0x000000000000000000000000000000000000dead'
PRIORITY = '0x3b9aca00'
MAX_FEE = '0x77359400'


def hash_value(value):
    return isinstance(value, str) and re.fullmatch(r'0x[0-9a-f]{64}', value) is not None


def quantity(value):
    if not isinstance(value, str) or re.fullmatch(r'0x(?:0|[1-9a-f][0-9a-f]*)', value) is None:
        raise RuntimeError('invalid quantity')
    return int(value, 16)


def validate_receipt(receipt, tx_hash):
    if not (isinstance(receipt, dict) and hash_value(tx_hash) and receipt.get('transactionHash') == tx_hash
            and hash_value(receipt.get('blockHash')) and receipt.get('status') == '0x1'
            and receipt.get('type') == '0x2' and receipt.get('gasUsed') == '0x5208'
            and 'contractAddress' in receipt and receipt['contractAddress'] is None
            and receipt.get('logs') == [] and receipt.get('logsBloom') == '0x' + '0' * 512
            and isinstance(receipt.get('from'), str) and receipt['from'].lower() == SENDER
            and isinstance(receipt.get('to'), str) and receipt['to'].lower() == RECIPIENT):
        raise RuntimeError('invalid plain-transfer receipt')
    quantity(receipt.get('blockNumber'))
    quantity(receipt.get('transactionIndex'))
    if quantity(receipt.get('cumulativeGasUsed')) < 21000:
        raise RuntimeError('invalid cumulative gas')
    if not int(PRIORITY, 16) <= quantity(receipt.get('effectiveGasPrice')) <= int(MAX_FEE, 16):
        raise RuntimeError('invalid effective gas price')
