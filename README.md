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

`envoy/buffer-only.yaml` keeps the same route and 64 KiB Envoy buffer but removes WARDeN and its static/admission rules. It is an **unprotected overhead reference**, not an equivalent security baseline. The smoke runner verifies the configuration differs only by the WASM filter and checks that three target-method requests and a `debug` request reach the mock; it does not measure performance. Native rate-limit and eRPC comparisons remain future work.

## Decision evidence

Each inspected request emits a `warden_event` JSON object in the Envoy log, with method, decision (`allow`, `deny`, or `would_deny`), reason, and Proxy-WASM context ID. Invalid requests have a null method. Methods longer than 128 characters are truncated and marked. Parameters and JSON-RPC IDs are not logged; identity is `null` because this testbed does not authenticate a workload. Context IDs are scoped to the proxy runtime and must not be treated as globally unique across restarts or replicas. The event is a decision, not proof of backend dispatch, response outcome, malicious intent, or transaction inclusion. Log delivery and retention are not guaranteed.

## Check

Requires `just`, Rust with `rustfmt` and `wasm32-wasip1`, Docker Compose, host Python 3.9 or newer and locally available `envoyproxy/envoy:v1.31-latest` and `python:3.14-slim` images. Image pulling is disabled in the Compose configuration.

```sh
just check  # unit tests, WASM build, formatting and Compose validation
just test   # check, then isolated Envoy/backend/client smoke tests
```

The smoke test creates uniquely named temporary Compose projects and internal networks without published ports. It inspects the running network attachments, verifies an allowed proxy request and backend observation, attempts direct access to each actual private backend IP from the frontend client, and checks that `/seen` is not exposed through Envoy. It also exercises the buffer-only reference, enforced and shadow admission, static-policy shadow precedence, invalid input, notification handling, window reset and structured evidence. The mock observer records only requests it successfully parses, so missing malformed requests do not prove non-receipt. Cleanup is checked per project; forced termination or cleanup failure may leave resources behind. No real node, public RPC or real funds are used. Existing images use mutable tags; record image IDs and pin versions before any research measurement.

Docker `internal` networks reduce ordinary external routing, but are not a complete offline-security guarantee: the host/gateway, Docker's DNS and daemon, or additional attached networks can provide other paths. The host and test runner remain trusted. This smoke test does not establish isolation from those paths or measure the cost of the policy.

The Envoy HTTP Wasm filter's [security posture](https://www.envoyproxy.io/docs/envoy/v1.31.0/api-v3/extensions/filters/http/wasm/v3/wasm.proto) is documented as unknown and recommended only for trusted upstream and downstream. The testbed does not establish safety for adversarial traffic or coverage of bypass paths, WebSocket, IPC, Engine API or peer-to-peer traffic.
