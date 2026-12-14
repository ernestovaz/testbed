# WARDeN admission testbed

WARDeN is a research prototype for method-aware JSON-RPC admission and decision evidence using a Proxy-WASM HTTP filter. This standalone Envoy testbed is not a production gateway or an Istio deployment. Conformance results do not establish node protection or performance.

## Policy

`envoy/envoy.yaml` configures ordered, first-match method and namespace rules; unmatched methods are blocked. Static-policy `log_only` forwards a denial as `would_deny` without consuming an admission budget.

The optional `admission` object limits one exact, case-sensitive method after static policy allows it:

```json
{
  "method": "eth_getBlockReceipts",
  "max_requests": 2,
  "window_seconds": 3,
  "mode": "enforce"
}
```

The numbers must be positive integers, and the method must be nonempty, at most 256 bytes and not `*`. The first `max_requests` matching valid requests in an epoch-aligned window are admitted; later requests receive HTTP 429 and JSON-RPC error `-32001`. In `shadow` mode they are forwarded and recorded as `would_deny`. Other methods do not consume the budget; omit `admission` to disable it. These example limits are for conformance, not production.

The counter is per filter root/worker, not per client or authenticated identity. Compose uses one Envoy worker; workers, filter instances and replicas do not share state. Restart or reconfiguration resets the counter for new streams; in-flight streams retain their previous counter. The fixed window permits boundary bursts and is not a sliding-window or concurrency limit. Backward clock steps are clamped; forward jumps can reset the window.

An Envoy buffer limits bodies to 64 KiB before WARDeN. WARDeN requires a complete body, rejects unexpected partial callbacks and trailers, and rejects malformed JSON-RPC, duplicate known top-level fields and batches. If present, `params` must be an array or object. A valid denied notification receives HTTP 204 without a body; an explicit `id: null` receives a JSON-RPC error with that ID. Buffer rejections can occur before WARDeN and have no `warden_event`. Full parser equivalence with a node is not established.

## Comparison arms

- **Buffer-only** (`envoy/buffer-only.yaml`): the same route and body buffer without WARDeN. This is an unprotected reference, not an equivalent security baseline.
- **Native Envoy** (`envoy/native.yaml`): buffer, JSON-to-metadata, RBAC and a local token bucket, without custom code. The example target bucket holds two tokens with a 60-second fill interval; a finite fallback bucket also affects other traffic. These are conformance settings, not tuned limits.

Native Envoy is a **different control**, not equivalent to WARDeN. Its token bucket and WARDeN's epoch window have different timing and state semantics; validation, local replies and evidence also differ. On the tested image, native permits `params: null`, object/array IDs and tested duplicate fields that WARDeN rejects. It uses the last tested duplicate value; an upstream parser could select another method, affecting policy or budgeting, though different-upstream dispatch was not demonstrated. Its tested RBAC and rate-limit replies are plain-text HTTP 403 and 429, including for notifications. Selected method, version and scalar values may become untrusted dynamic metadata and be accessible to other Envoy components. These observations do not establish general parser behavior or upstream dispatch. Neither comparison arm replaces patched nodes or other safeguards.

## Decision evidence

WARDeN logs a `warden_event` for each inspected request with its method, decision, reason and Proxy-WASM context ID. Invalid requests have a null method; long methods are truncated. Parameters and RPC IDs are not logged, and identity is null because the testbed does not authenticate clients. Context IDs are scoped to a proxy runtime, not globally unique. An event is a proxy decision—not proof of node dispatch, a response outcome, malicious intent or transaction inclusion. Log delivery and retention are not guaranteed.

## Check

Requires `just`, Rust with `rustfmt` and the `wasm32-wasip1` target, Docker Compose, host Python 3.9+, and these locally cached images:

- `python@sha256:c845af9399020c7e562969a13689e929074a10fd057acd1b1fad06a2fb068e97`
- `envoyproxy/envoy@sha256:caa5b411be1633b90023592a34a7e010c933d6e60206c758f631485e53006865`

```sh
just check  # unit tests, WASM build, formatting and Compose validation
just test   # check plus mock smoke tests; does not start Geth
```

Compose does not pull images, but ordinary Cargo commands may fetch dependencies. The pinned references resolved to Linux/arm64 on the tested cache; a multi-platform digest can resolve to different platform-specific content. Record the printed image IDs and platforms. A digest does not establish provenance or trust.

The smoke test uses separate internal frontend and backend networks, without published ports. Only Envoy joins both; a trusted host runner observes the synthetic backend through Docker. The client has no Docker socket, and the proxy route accepts only `POST /`. The runner verifies network attachments, reachability, policy, comparison arms and evidence, then checks project-scoped cleanup. Forced termination or cleanup failure may leave resources behind.

Internal networks are not a complete offline guarantee: the host, gateway, daemon, DNS or other network attachments can provide paths. On the tested runtime, the client's `ndots:1` and root-only DNS search configuration make the unavailable single-label backend name return no address; this is not an Internet-egress control. The mock records completed-body hashes, which are correlatable and guessable, not anonymized. Missing records cannot exclude partial receipt or prove real-node dispatch.

## Opt-in offline Geth conformance

```sh
just geth-conformance
```

This separate fixture is **not a benchmark**. In addition to the prerequisites above, it requires cached Cargo dependencies, a local Linux Docker daemon and the locally cached `ethereum/client-go@sha256:737481a9112bf727fb90956f008ffc8d2e014cd27e436b2561b1d77815f358b1` image (Geth v1.17.11). The runner validates its digest and release labels, prints resolved image IDs and platforms and hashes of WASM and rendered configurations, and never pulls images. It requires an existing local Docker Unix socket and rejects endpoint/TLS overrides. A local socket can be forwarded: the host, daemon, images and socket participants must be trusted. The build uses Cargo offline mode, which does not sandbox trusted build scripts or other host tools.

An inspected `network none` anchor provides the network namespace for Geth and Envoy; a separate `network none` client reaches Envoy through a project-owned Unix socket volume. No port is published or host firewall changed. The runner audits container identities, network namespace, loopback-only routing and DNS, privileges, mounts and ports. It checks cleanup of owned containers and volumes; forced termination or daemon failures may leave resources behind. This is not a hostile-host sandbox.

Geth runs a fresh development chain with a simulated beacon, disabled discovery and peers, and HTTP bound to loopback. It unlocks its publicly known developer key; never expose that endpoint outside the isolated namespace or use real credentials or funds. The seeder verifies chain and account state before sending synthetic transfers, then validates canonical blocks and receipts. The fixture requires one block with exactly one receipt and another with exactly eight; split or inconsistent groups fail rather than being retried or partially accepted. These small fixtures do not establish an expensive workload.

The direct Geth reference and three fresh proxy arms receive the same read-only request corpus and fixed block hashes. The first two target calls must return the validated receipts; the third must succeed directly and through buffer-only, and receive a local 429 through WARDeN and native. The corpus also tests selected invalid requests, duplicate fields, batches and notifications. Responses and WARDeN events are checked separately; neither a direct reference, empty reply, local denial nor event proves node dispatch or non-dispatch. Unsupported response framing, timeouts and uncertain observations are inconclusive. Captured HTTP entities are not complete wire captures.

WARDeN's target sequence must fit within one sampled three-second epoch. Both runners also require native startup through client completion to take **strictly less than 25 seconds**, checked with host wall and monotonic clocks; uncertain timing fails inconclusively. The native bound is conservative for the configured two-token/60-second bucket, based on the studied Envoy 1.31.10 [limiter implementation](https://github.com/envoyproxy/envoy/blob/v1.31.10/source/extensions/filters/common/local_ratelimit/local_ratelimit_impl.cc) and [runtime feature defaults](https://github.com/envoyproxy/envoy/blob/v1.31.10/source/common/runtime/runtime_features.cc). It is not a refill measurement or proof of the active runtime override. Clock samples cannot detect transient changes between samples, and host/daemon timing remains trusted. No target call is retried after an inconclusive run.

The Envoy [HTTP Wasm](https://www.envoyproxy.io/docs/envoy/v1.31.0/api-v3/extensions/filters/http/wasm/v3/wasm.proto) and [local rate-limit](https://www.envoyproxy.io/docs/envoy/v1.31.0/api-v3/extensions/filters/http/local_ratelimit/v3/local_rate_limit.proto) documentation describes an unknown security posture and recommends trusted upstream and downstream. This testbed does not establish safety for adversarial traffic, general compatibility, policy equivalence, or coverage of bypass paths and other transports.
