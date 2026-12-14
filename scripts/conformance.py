import math
from typing import NamedTuple


class Case(NamedTuple):
    name: str
    body: str
    native_status: int
    warden_status: int
    warden_forward: bool = False


CASES = (
    Case("missing params", '{"jsonrpc":"2.0","method":"eth_chainId","id":201}', 200, 200, True),
    Case("empty array params", '{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":202}', 200, 200, True),
    Case("array params", '{"jsonrpc":"2.0","method":"eth_chainId","params":[1],"id":203}', 200, 200, True),
    Case("empty object params", '{"jsonrpc":"2.0","method":"eth_chainId","params":{},"id":204}', 200, 200, True),
    Case("object params", '{"jsonrpc":"2.0","method":"eth_chainId","params":{"x":1},"id":205}', 200, 200, True),
    Case("string id", '{"jsonrpc":"2.0","method":"eth_chainId","id":"abc"}', 200, 200, True),
    Case("large id", '{"jsonrpc":"2.0","method":"eth_chainId","id":18446744073709551617}', 200, 200, True),
    Case("null id", '{"jsonrpc":"2.0","method":"eth_chainId","id":null}', 200, 200, True),
    Case("allowed notification", '{"jsonrpc":"2.0","method":"eth_chainId"}', 204, 204, True),
    Case("missing version", '{"method":"eth_chainId","id":210}', 403, 400),
    Case("wrong version", '{"jsonrpc":"1.0","method":"eth_chainId","id":211}', 403, 400),
    Case("numeric version", '{"jsonrpc":2.0,"method":"eth_chainId","id":212}', 403, 400),
    Case("null version", '{"jsonrpc":null,"method":"eth_chainId","id":213}', 403, 400),
    Case("missing method", '{"jsonrpc":"2.0","id":214}', 403, 400),
    Case("empty method", '{"jsonrpc":"2.0","method":"","id":215}', 403, 400),
    Case("numeric method", '{"jsonrpc":"2.0","method":7,"id":216}', 403, 400),
    Case("boolean method", '{"jsonrpc":"2.0","method":true,"id":217}', 403, 400),
    Case("null method", '{"jsonrpc":"2.0","method":null,"id":218}', 403, 400),
    Case("array method", '{"jsonrpc":"2.0","method":[],"id":219}', 403, 400),
    Case("object method", '{"jsonrpc":"2.0","method":{},"id":220}', 403, 400),
    Case("string params", '{"jsonrpc":"2.0","method":"eth_chainId","params":"","id":221}', 403, 400),
    Case("number params", '{"jsonrpc":"2.0","method":"eth_chainId","params":0,"id":222}', 403, 400),
    Case("boolean params", '{"jsonrpc":"2.0","method":"eth_chainId","params":false,"id":223}', 403, 400),
    Case("null params", '{"jsonrpc":"2.0","method":"eth_chainId","params":null,"id":224}', 200, 400),
    Case("true id", '{"jsonrpc":"2.0","method":"eth_chainId","id":true}', 403, 400),
    Case("false id", '{"jsonrpc":"2.0","method":"eth_chainId","id":false}', 403, 400),
    Case("object id", '{"jsonrpc":"2.0","method":"eth_chainId","id":{"bad":1}}', 200, 400),
    Case("array id", '{"jsonrpc":"2.0","method":"eth_chainId","id":[1]}', 200, 400),
    Case("duplicate method allowed last", '{"jsonrpc":"2.0","method":"debug_traceTransaction","method":"eth_chainId","id":225}', 200, 400),
    Case("duplicate method blocked last", '{"jsonrpc":"2.0","method":"eth_chainId","method":"debug_traceTransaction","id":226}', 403, 400),
    Case("duplicate version valid last", '{"jsonrpc":"1.0","jsonrpc":"2.0","method":"eth_chainId","id":227}', 200, 400),
    Case("duplicate version invalid last", '{"jsonrpc":"2.0","jsonrpc":"1.0","method":"eth_chainId","id":228}', 403, 400),
    Case("batch", '[{"jsonrpc":"2.0","method":"eth_chainId","id":229}]', 403, 400),
    Case("malformed", 'not json', 403, 400),
    Case("blocked notification", '{"jsonrpc":"2.0","method":"debug_traceTransaction"}', 403, 204),
    Case("blocked null id", '{"jsonrpc":"2.0","method":"debug_traceTransaction","id":null}', 403, 403),
    Case("blocked string id", '{"jsonrpc":"2.0","method":"debug_traceTransaction","id":"abc"}', 403, 403),
    Case("blocked large id", '{"jsonrpc":"2.0","method":"debug_traceTransaction","id":18446744073709551617}', 403, 403),
    Case("escaped blocked namespace", '{"jsonrpc":"2.0","method":"admin\\u005faddPeer","id":230}', 403, 403),
)


NATIVE_HEAVY_DUPLICATES = (
    ('heavy first', '{"jsonrpc":"2.0","id":301,"method":"eth_getBlockReceipts","method":"eth_chainId"}', 200),
    ('heavy last', '{"jsonrpc":"2.0","id":302,"method":"eth_chainId","method":"eth_getBlockReceipts"}', 429),
)

NATIVE_FRAMING = {
    'length incomplete': b'{"jsonrpc":"2.0","id":991,"method":"eth_chainId"}',
    'chunked incomplete': b'{"jsonrpc":"2.0","id":992,"method":"eth_chainId"}',
    'length control': b'{"jsonrpc":"2.0","id":993,"method":"eth_chainId"}',
    'trailers': b'{"jsonrpc":"2.0","id":994,"method":"eth_chainId"}',
    'chunked control': b'{"jsonrpc":"2.0","id":995,"method":"eth_chainId"}',
}


def native_elapsed(elapsed_mono, elapsed_wall=None):
    elapsed = (elapsed_mono,) if elapsed_wall is None else (elapsed_mono, elapsed_wall)
    if (any(not math.isfinite(value) or not 0 <= value < 25 for value in elapsed)
            or (elapsed_wall is not None and abs(elapsed_wall - elapsed_mono) > 1)):
        raise RuntimeError('INCONCLUSIVE: native refill bound or clock uncertainty')


def check_native_policy(text):
    section = '''          - name: envoy.filters.http.local_ratelimit
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
              stat_prefix: native_rpc
              token_bucket: { max_tokens: 1000000, tokens_per_fill: 1000000, fill_interval: 60s }
              always_consume_default_token_bucket: false
              filter_enabled:
                default_value: { numerator: 100, denominator: HUNDRED }
              filter_enforced:
                default_value: { numerator: 100, denominator: HUNDRED }
              descriptors:
              - entries: [{ key: method, value: eth_getBlockReceipts }]
                token_bucket: { max_tokens: 2, tokens_per_fill: 2, fill_interval: 60s }
              local_rate_limit_per_downstream_connection: false
'''
    route = '''                  rate_limits:
                  - actions:
                    - metadata:
                        descriptor_key: method
                        source: DYNAMIC
                        metadata_key:
                          key: rpc_body
                          path: [{ key: method }]
'''
    method = '''                - selectors: [{ key: method }]
                  on_present: { metadata_namespace: rpc_body, key: method }
'''
    if not (text.count(section) == 1 and text.count('envoy.filters.http.local_ratelimit') == 1
            and text.count(route) == 1 and text.count(method) == 1):
        raise RuntimeError('unexpected native rate limit settings')
