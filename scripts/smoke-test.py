import errno
import http.client
import json
import os
import socket
import time

if not __debug__:
    raise RuntimeError("smoke checks require assertions to be enabled")

MODE = os.environ["WARDEN_TEST_MODE"]
METHOD = "eth_getBlockReceipts"


def send(body, method="POST", path="/"):
    conn = http.client.HTTPConnection("envoy", 10000, timeout=3)
    conn.request(method, path, body, {"Content-Type": "application/json"})
    response = conn.getresponse()
    result = response.status, response.read()
    conn.close()
    return result


def split_request(first, second, *, chunked=False, trailers=False):
    conn = http.client.HTTPConnection("envoy", 10000, timeout=5)
    conn.putrequest("POST", "/")
    conn.putheader("Content-Type", "application/json")
    if chunked:
        conn.putheader("Transfer-Encoding", "chunked")
        if trailers:
            conn.putheader("Trailer", "X-Test")
    else:
        conn.putheader("Content-Length", str(len(first) + len(second)))
    conn.endheaders()
    try:
        if chunked:
            conn.send(f"{len(first):x}\r\n".encode() + first + b"\r\n")
            time.sleep(0.15)
            conn.send(f"{len(second):x}\r\n".encode() + second + b"\r\n")
            conn.send(b"0\r\n" + (b"X-Test: value\r\n" if trailers else b"") + b"\r\n")
        else:
            conn.send(first)
            time.sleep(0.15)
            conn.send(second)
    except BrokenPipeError:
        pass
    response = conn.getresponse()
    result = response.status, response.read()
    conn.close()
    return result


def request(method, request_id=..., params=None):
    body = {"jsonrpc": "2.0", "method": method}
    if request_id is not ...:
        body["id"] = request_id
    if params is not None:
        body["params"] = params
    return send(json.dumps(body))


def expect(status, actual):
    assert actual[0] == status, (status, actual)
    return actual[1]


for attempt in range(40):
    try:
        status, body = request("eth_chainId", 100, [])
        if status == 200 and json.loads(body)["result"] == "ok":
            break
    except (OSError, ValueError, KeyError):
        pass
    time.sleep(0.25)
else:
    raise AssertionError("proxy did not forward the ready request")

resolver = [line.split("#", 1)[0].split() for line in open("/etc/resolv.conf", encoding="utf-8")]
searches = [line[1:] for line in resolver if line and line[0] in ("search", "domain")]
options = [option for line in resolver if line and line[0] == "options" for option in line[1:]]
assert all(search in ([], ["."]) for search in searches), searches
if not searches or searches[-1] == []:
    assert "." not in socket.gethostname().rstrip("."), "hostname may supply an implicit DNS search domain"
assert [option for option in options if option.startswith("ndots:")] == ["ndots:1"], options
assert not os.environ.get("LOCALDOMAIN") and not os.environ.get("RES_OPTIONS")

addresses = json.loads(os.environ["WARDEN_BACKEND_IPS"])
assert addresses, "no backend address supplied"
frontend_ip = os.environ["WARDEN_ENVOY_IP"]
frontend_resolved = {item[4][0] for item in socket.getaddrinfo("envoy", 10000, type=socket.SOCK_STREAM)}
assert frontend_ip in frontend_resolved, (frontend_ip, frontend_resolved)
try:
    resolved = {item[4][0] for item in socket.getaddrinfo("backend", 8545, type=socket.SOCK_STREAM)}
except socket.gaierror as error:
    if error.errno not in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)):
        raise RuntimeError(f"backend DNS lookup was not a definitive negative: {error}") from error
    dns_result = f"no address: {error}"
else:
    raise AssertionError(f"backend name unexpectedly resolved from frontend: {sorted(resolved)}")
for address in addresses:
    try:
        connection = socket.create_connection((address, 8545), timeout=1)
    except OSError as error:
        if not isinstance(error, TimeoutError) and error.errno not in (
            errno.ECONNREFUSED, errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ETIMEDOUT
        ):
            raise RuntimeError(f"inconclusive direct probe for {address}: {error}") from error
        print(f"direct probe for {address}: {type(error).__name__} ({error.errno})")
        continue
    connection.close()
    raise AssertionError(f"client reached backend directly at {address}")
print(f"frontend Envoy DNS: {sorted(frontend_resolved)}; backend DNS {dns_result}")
print(f"direct TCP to backend private addresses did not connect: {addresses}")

probe = json.dumps({"jsonrpc": "2.0", "method": "eth_chainId", "id": 90})
expect(404, send(probe, "GET", "/seen"))
expect(404, send(probe, "POST", "/seen"))
expect(404, send(probe, "GET", "/"))

first = b'{"jsonrpc":"2.0",'
second = b'"id":70,"method":"eth_chainId"}'
expect(200, split_request(first, second))
expect(200, split_request(first, b'"id":72,"method":"eth_chainId"}', chunked=True))
complete = b'{"jsonrpc":"2.0","id":71,"method":"eth_chainId"}'
expect(413, split_request(complete, b' ' * 65537))
expect(413, split_request(complete, b' ' * 65537, chunked=True))
if MODE == "baseline":
    for request_id in (1, 2, 3):
        expect(200, request(METHOD, request_id, ["latest"]))
    expect(200, request("debug_traceTransaction", 5, []))
    print("buffer-only: RPC requests forwarded without method policy")
    raise SystemExit(0)
expect(400, split_request(first, b'"id":73,"method":"eth_chainId"}', chunked=True, trailers=True))
expect(200, request("m" * 130, 81, ["do-not-log-this-secret"]))

assert json.loads(expect(400, send('not json')))["error"]["code"] == -32700
for body in (
    b'{"jsonrpc":"2.0","method":"eth_getBlockReceipts","extra":"\xff"}',
    b'{"jsonrpc":"2.0","method":"eth_getBlockReceipts","extra":{"nested":"\xff"}}',
):
    assert json.loads(expect(400, send(body)))["error"]["code"] == -32700
assert json.loads(expect(400, send('{"jsonrpc":"2.0","id":10,"method":"eth_getBlockReceipts","params":null}')))["error"]["code"] == -32600
expect(400, send('{"jsonrpc":"2.0","id":11,"method":"eth_getBlockReceipts","method":"eth_chainId"}'))
expect(400, send('[{"jsonrpc":"2.0","id":12,"method":"eth_getBlockReceipts"}]'))
expect(400, send('["2.0",13,"eth_getBlockReceipts",[]]'))
expect(400, send('{"jsonrpc":"2.0","id":{"$serde_json::private::Number":"1"},"method":"eth_getBlockReceipts"}'))
expect(200, request("eth_chainId", 14, {"$serde_json::private::Number": "1"}))
expect(413, send('x' * 65537))

if MODE != "static_shadow":
    assert expect(204, request("debug_traceTransaction")) == b""
    for method in ("admin_addPeer", "personal_unlockAccount", "miner_start"):
        assert json.loads(expect(403, request(method, 20)))["error"]["code"] == -32601
    large_id = 18446744073709551617
    body = json.loads(expect(403, request("debug_traceTransaction", large_id)))
    assert body["id"] == large_id and body["error"]["code"] == -32601

if MODE == "static_shadow":
    for request_id in (1, 2, 3):
        expect(200, request(METHOD, request_id, ["latest"]))
    print("static shadow: blocked policy produces only static-policy decisions")
    raise SystemExit(0)

remaining = 10 - (time.time() % 10)
if remaining < 8:
    time.sleep(remaining + 0.1)

start = time.time()
responses = [
    request(METHOD, 1, ["latest"]),
    request(METHOD, 2, ["latest"]),
    request(METHOD, 3, ["latest"]),
    request(METHOD, params=["latest"]),
    request(METHOD, None, ["latest"]),
]
end = time.time()
assert end >= start and int(start // 10) == int(end // 10), "inconclusive: requests crossed a window or clock moved backward"
expect(200, responses[0])
expect(200, responses[1])
if MODE == "enforce":
    response = json.loads(expect(429, responses[2]))
    assert response["id"] == 3 and response["error"]["code"] == -32001
    assert expect(204, responses[3]) == b""
    response = json.loads(expect(429, responses[4]))
    assert response["id"] is None and response["error"]["code"] == -32001
else:
    expect(200, responses[2])
    assert expect(204, responses[3]) == b""
    expect(200, responses[4])
expect(200, request("eth_chainId", 4, []))
expect(200, request("eth_getblockreceipts", 6, ["latest"]))
assert json.loads(expect(403, request("debug_traceTransaction", 5, [])))["error"]["code"] == -32601

time.sleep(10 - (time.time() % 10) + 0.1)
expect(200, request(METHOD, 9, ["latest"]))
print(f"{MODE}: method budget, non-target traffic, notification and reset passed")
