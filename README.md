# WARDeN admission testbed

A research prototype for method-aware admission and decision evidence in a Proxy-WASM HTTP filter. The local testbed uses standalone Envoy and a synthetic JSON-RPC backend; it is not a production gateway, an Istio deployment, or evidence of node protection or performance.

```text
client -> [internal frontend] -> Envoy + WARDeN -> [internal backend] -> synthetic backend
```

The client connects only to the frontend network, the backend only to the backend network, and Envoy to both. There are no published ports. A trusted host-side test runner uses `docker compose exec` to read the mock backend's `/seen` endpoint; the client has no Docker socket. The test proxy route accepts only `POST /`, not the observer endpoint.

The client sets `ndots:1` with a root-only DNS search configuration so Docker's resolver on the tested runtime returns a no-address result for the unavailable single-label `backend` name while resolving `envoy`. The smoke check verifies the effective resolver options and fails on a temporary resolver error or unexpected backend resolution. This DNS option does not prevent forwarding of dotted names and is not an Internet-egress control; behavior can vary with Docker and resolver versions.

## Policy

`envoy/envoy.yaml` configures ordered, first-match method/namespace rules. An unmatched method is blocked. `log_only` forwards a static-policy denial and records `would_deny`; it does not consume an admission budget.

The optional `admission` object applies a fixed-window budget to **one exact, case-sensitive method**, after static policy allows the request:

```json
{
  "method": "eth_getBlockReceipts",
  "max_requests": 2,
  "window_seconds": 3,
  "mode": "enforce"
}
```

Both numbers must be positive integers. The method must be nonempty, at most 256 bytes and not `*`. The first `max_requests` matching valid requests in each epoch-aligned window are admitted. Later attempts are denied with HTTP 429 and JSON-RPC error `-32001`; `shadow` mode instead forwards them and records `would_deny`. Other methods do not consume this budget. Omit `admission` to disable it. Example values are for the smoke test, not recommended production limits.

The counter is shared across streams of **one filter root/worker**, not keyed by client or authenticated identity. The Compose configuration explicitly uses one Envoy worker. Reconfiguration creates a new counter for new streams; in-flight streams retain their previous configuration and counter. Restart resets state. Multiple workers, filter instances or replicas do not share a budget. Epoch-aligned windows can admit bursts around a boundary; they are not sliding-window or concurrency limits. A backward host-clock step is clamped to the latest observed admission time; a forward jump can reset the window.

The configured Envoy native buffer runs **before** WARDeN and limits request bodies to 64 KiB. WARDeN requires a complete body callback and rejects unexpected partial callbacks or request trailers rather than inspecting a prefix. The buffer may return HTTP 413 before WARDeN runs, so such rejections do not produce a `warden_event`; its deployment and overhead are part of the system. WARDeN rejects malformed JSON-RPC, duplicate known top-level fields and batches, and requires `params`, if present, to be an array or object. It does not establish full parser equivalence with a real node. A denied valid notification has HTTP 204 and no JSON-RPC response body; a request with explicit `id: null` receives a JSON-RPC error with `id: null`. These choices and unsupported forms can affect compatibility.

## Buffer-only reference

`envoy/buffer-only.yaml` keeps the same route and 64 KiB Envoy buffer but removes WARDeN and its static/admission rules. It is an **unprotected overhead reference**, not an equivalent security baseline. The smoke runner verifies the configuration differs only by the WASM filter and checks that three target-method requests and a `debug` request reach the mock; it does not measure performance.

## Native Envoy comparison

`envoy/native.yaml` is a separate, pure-native capability arm: the same buffer is followed by JSON-to-metadata, RBAC and a local token-bucket limiter. It checks for the string version `2.0` and a nonempty string method, rejects scalar string/number/boolean `params` and boolean IDs, blocks the same four namespace prefixes and limits `eth_getBlockReceipts` without WARDeN. Its example bucket has capacity two and a 60-second fill interval; a finite fallback bucket also applies to other traffic. These values are for conformance checks, not tuned limits. The observations below used `envoyproxy/envoy:v1.31-latest` image ID `sha256:caa5b411be1633b90023592a34a7e010c933d6e60206c758f631485e53006865`, Envoy 1.31.10. The tag is mutable; the smoke runner prints the actual image ID and version for each run, and a different version may produce different results without establishing a security conclusion. Full client-controlled method and version, scalar IDs and invalid scalar params can be stored as untrusted per-request dynamic metadata; these values may be sensitive and other configured Envoy components could access them. The filter can also log warnings for missing or non-scalar fields.

This arm is **not equivalent** to WARDeN and is not a complete JSON-RPC validator. On the tested image, JSON-to-metadata cannot distinguish `params: null` from array/object params for these rules, so null passes; object and array IDs also pass. Duplicate fields are not rejected: the tested duplicate method and version cases use the last value, and a request with a blocked first method and allowed last method reached the mock. After the two-token heavy burst, heavy-first/allowed-last is forwarded while allowed-first/heavy-last is rate-limited: the selected last field governs the bucket. An upstream parser might interpret duplicates differently; these mock observations do not demonstrate different-upstream dispatch. Batches in the selected tests are rejected, but the checks do not establish general parser equivalence or cover every malformed form.

The native RBAC and rate-limit local replies in these tests are plain-text HTTP 403 and 429, respectively, without the RPC ID; even a blocked or over-limit notification receives an HTTP error body, unlike WARDeN's empty 204. A token bucket has different refill semantics from an epoch-aligned fixed window, and native counters and WARDeN events are different evidence. The shared conformance cases compare responses and completed-body observations on a synthetic backend, including positive forwards; they do not measure refill behavior, compare native counters with WARDeN events, or establish a security or performance result. Neither this arm nor the buffer-only reference replaces patched nodes or other safeguards. eRPC comparison remains future work.

## Decision evidence

Each inspected request emits a `warden_event` JSON object in the Envoy log, with method, decision (`allow`, `deny`, or `would_deny`), reason, and Proxy-WASM context ID. Invalid requests have a null method. Methods longer than 128 characters are truncated and marked. Parameters and JSON-RPC IDs are not logged; identity is `null` because this testbed does not authenticate a workload. Context IDs are scoped to the proxy runtime and must not be treated as globally unique across restarts or replicas. The event is a decision, not proof of backend dispatch, response outcome, malicious intent, or transaction inclusion. Log delivery and retention are not guaranteed.

## Check

Requires `just`, Rust with `rustfmt`, `wasm32-wasip1`, Docker Compose, host Python 3.9 or newer and locally available `envoyproxy/envoy:v1.31-latest` and `python:3.14-slim` images. Ordinary Cargo commands may fetch dependencies; image pulling is disabled in the Compose configuration.

```sh
just check  # unit tests, WASM build, formatting and Compose validation
just test   # check, then isolated Envoy/backend/client smoke tests
```

The smoke test creates uniquely named temporary Compose projects and internal networks without published ports. It inspects the running network attachments, verifies an allowed proxy request and backend observation, attempts direct access to each actual private backend IP from the frontend client, and checks that the mock's observer endpoints are not exposed through Envoy. It exercises the native comparison, buffer-only reference, enforced and shadow admission, static-policy shadow precedence, invalid input, notification handling, window reset and structured evidence. The mock records completed request-body hashes before parsing and method/ID after successful parsing; its unkeyed hashes are correlatable and guessable for low-entropy bodies, not anonymization. Missing records do not rule out partial receipt or prove real-node dispatch. On the identified Envoy 1.31.10 image, native ingress probes for incomplete content-length and chunked bodies reached EOF without response bytes and had no completed mock receipt; complete bodies with trailers and both framing controls returned HTTP 200 with the mock response and had completed receipts. The checks require these specific outcomes; a timeout is inconclusive and fails the test. These observations cannot exclude partial receipt. Cleanup is checked per project; forced termination or cleanup failure may leave resources behind. No real node, public RPC or real funds are used. Existing images use mutable tags; pin versions before any research measurement.

Docker `internal` networks reduce ordinary external routing, but are not a complete offline-security guarantee: the host/gateway, Docker's DNS and daemon, or additional attached networks can provide other paths. The host and test runner remain trusted. This smoke test does not establish isolation from those paths or measure the cost of the policy.

## Opt-in offline Geth conformance

```sh
just test                # existing mock suite; does not start Geth
just geth-conformance    # build WASM and run the separate local Geth fixture
```

The fixture requires locally cached `python:3.14-slim`, `envoyproxy/envoy:v1.31-latest`, and the official stable release image `ethereum/client-go@sha256:737481a9112bf727fb90956f008ffc8d2e014cd27e436b2561b1d77815f358b1` (v1.17.11, release commit label `8f1cb1550562e2066276b9b815af025758e03926`). It validates the digest and release labels locally, prints image IDs, and never pulls. The Python and Envoy tags are mutable; record their printed IDs when interpreting results. Host Python 3.9+, Docker Desktop's local Linux daemon, cached Cargo dependencies, and the same build prerequisites as `just test` are required. The runner rejects endpoint/TLS environment overrides and requires the selected context to resolve to an existing local Unix socket before daemon access or the build. The run revalidates and pins that Unix URI for all subsequent daemon commands; a local socket can itself be forwarded, so the host and daemon remain trusted. This recipe sets `CARGO_NET_OFFLINE=true` for its build only; Cargo offline mode prevents dependency fetching but does not sandbox networking by host build scripts, proc macros, or other trusted build tools.

An inert Python anchor starts with `--network none` and loopback DNS. Geth and Envoy join the exact live anchor namespace; neither joins a bridge or publishes a port. The runner inspects the actual containers before startup, checks the running anchor's namespace and requires only loopback to be UP, no IPv4 routes listed in `/proc/net/route`, no usable non-loopback IPv6 routes or non-loopback IPv6 addresses, loopback-only DNS and no proxy environment. It verifies the live Geth and Envoy namespace identities, resolver files, privileges, mounts and ports again. DOWN kernel tunnel interfaces are allowed. All containers drop ALL capabilities and use no-new-privileges. Envoy runs its binary directly because the image wrapper's stdout/stderr ownership changes require capabilities.

Each arm renders its existing filter configuration with only the listener and upstream changed: Envoy listens on a distinct Unix socket in a new project-owned named volume and connects to Geth at `127.0.0.1:8545`. Envoy mounts the socket volume read-write and the WASM and generated configuration read-only; Geth has no mounts. A separate client uses its own `none` namespace and mounts only the socket volume read-only. It checks its own isolation and confirms its own loopback port 8545 refuses connections before making AF_UNIX HTTP requests. The Docker host, daemon and named-socket participants are trusted; this is not a hostile-host sandbox. No host firewall is changed. Cleanup checks the unique project-labelled containers and volume, prioritizes Geth shutdown and skips diagnostics unless shutdown or removal is confirmed; forced termination or daemon failure may leave resources behind.

Geth uses `--dev` with a temporary container datadir, disabled discovery and peers, and HTTP limited to loopback with `eth,net,web3`. It creates an ephemeral synthetic funded account, not a user wallet; the fixture sends no transactions. For each WARDeN, native and buffer-only arm, the fixture checks Geth v1.17.11, chain ID `0x539` and empty latest-block receipts. WARDeN returns a local JSON-RPC method denial and a static-policy event; native returns HTTP 403 `RBAC: access denied`. Buffer-only returns HTTP 200 with JSON-RPC `-32601` for the unavailable debug method. These responses and decision events do not prove backend dispatch or non-dispatch. This small fixture does not establish Engine API absence, general compatibility, security equivalence or performance, and does not use a public RPC, real keys or real funds.

The Envoy [HTTP Wasm](https://www.envoyproxy.io/docs/envoy/v1.31.0/api-v3/extensions/filters/http/wasm/v3/wasm.proto) and [local rate-limit](https://www.envoyproxy.io/docs/envoy/v1.31.0/api-v3/extensions/filters/http/local_ratelimit/v3/local_rate_limit.proto) filters have an unknown security posture in the referenced Envoy documentation, which recommends trusted upstream and downstream. The testbed does not establish safety for adversarial traffic or coverage of bypass paths, WebSocket, IPC, Engine API or peer-to-peer traffic.
