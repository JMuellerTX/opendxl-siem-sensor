# Security Detection Domain — Technical Implementation Documentation

## 1. Domain Overview

The **Security Detection Domain** is the analytical core of the `opendxl-siem-sensor`. It is implemented entirely within the module [`src/detections.rs`](../../../../src/detections.rs) (1,297 lines, the largest and most complex module in the codebase, complexity score 0.9). Its responsibility is to take each decoded DXL event and determine whether it represents a security anomaly, emitting normalized **OCSF detection findings** for every threat it identifies.

The domain is *stateful*: it maintains in-memory registries of known brokers, registered services, and per-client / per-topic rate windows so that it can detect not only single-message anomalies (e.g. a spoofed broker topic) but also temporal ones (e.g. a service that has exceeded its TTL).

The domain sits between the **Event Ingestion Domain** (which parses raw MQTT payloads into DXL messages) and the **Event Normalization Domain** (which serializes findings into OCSF/CEF). It is invoked from the orchestration layer in `main.rs`, which feeds each decoded payload into the engine and dispatches the resulting `OcsfEvent` records to the active sinks.

### Business Value
The domain provides real-time, high-fidelity threat detection for OpenDXL endpoint security fabrics. It enables security teams to identify unauthorized access, service hijacking, spoofed broker activity, and weak (legacy) encryption **without modifying any existing client**, supporting compliance and rapid incident response.

---

## 2. Core Data Structures

### 2.1 `DetectionEngine`

The engine struct is defined at `detections.rs` L55–L63:

```rust
pub struct DetectionEngine {
    grace_period_mins: u32,
    allowed_thumbprints: Vec<String>,
    sensitive_topics: Vec<String>,
    pub services: HashMap<String, ServiceState>,
    client_rates: HashMap<String, VecDeque<i64>>,
    topic_rates: HashMap<String, VecDeque<i64>>,
    pub brokers: HashMap<String, serde_json::Value>,
}
```

| Field | Type | Purpose |
|-------|------|---------|
| `grace_period_mins` | `u32` | Extra time (minutes) allowed beyond a service's TTL before a timeout alert fires. Sourced from `config.service_ttl_grace_period_mins`. |
| `allowed_thumbprints` | `Vec<String>` | Whitelist of normalized certificate thumbprints. Empty means thumbprint checking is disabled. |
| `sensitive_topics` | `Vec<String>` | Additional topics to subscribe to / watch, sourced from config. |
| `services` | `HashMap<String, ServiceState>` | Live registry of registered services keyed by service GUID. |
| `client_rates` | `HashMap<String, VecDeque<i64>>` | Sliding time windows of per-client event timestamps for rate limiting. |
| `topic_rates` | `HashMap<String, VecDeque<i64>>` | Sliding time windows of per-topic event timestamps for rate limiting. |
| `brokers` | `HashMap<String, serde_json::Value>` | Known broker identities (GUID → broker state JSON), seeded during registry sync. |

### 2.2 `ServiceState`

Defined at `detections.rs` L65–L72:

```rust
pub struct ServiceState {
    pub guid: String,
    pub service_type: String,
    pub client_guid: Option<String>,
    pub registration_time_secs: i64,
    pub ttl_mins: u32,
    pub reported: bool,
}
```

- `guid` — the service GUID (map key).
- `service_type` — human-readable service type string.
- `client_guid` — the client that owns the registration (used for hijack detection).
- `registration_time_secs` — epoch seconds at which the service was registered.
- `ttl_mins` — the service's declared time-to-live in minutes.
- `reported` — flag preventing duplicate timeout alerts once a service has already been reported.

### 2.3 Known Broker Topic Constants

The engine defines a fixed set of legitimate broker event topics. The public constants are at `detections.rs` L23–L29:

```rust
pub const TOPIC_CLIENT_CONNECT: &str = "/mcafee/event/dxl/clientregistry/connect";
pub const TOPIC_CLIENT_DISCONNECT: &str = "/mcafee/event/dxl/clientregistry/disconnect";
pub const TOPIC_SVC_REGISTER: &str = "/mcafee/event/dxl/svcregistry/register";
pub const TOPIC_SVC_UNREGISTER: &str = "/mcafee/event/dxl/svcregistry/unregister";
pub const TOPIC_FABRIC_CHANGE: &str = "/mcafee/event/dxl/fabricchange";
pub const TOPIC_BROKER_STATE: &str = "/mcafee/event/dxl/brokerregistry/brokerstate";
pub const TOPIC_REVOCATION_LIST: &str = "/mcafee/event/dxl/revocation/list";
```

These are aggregated into the private allow-list `KNOWN_BROKER_EVENT_TOPICS` (L31–L47), which additionally includes `brokerstatetopics`, `topicadded`, `topicremoved`, `eventsubscribernotfound`, `dumpbrokerstate`, `dumpservicestate`, and the tenant-limit topics. The helper `is_known_broker_event_topic` (L49) performs the membership test:

```rust
pub fn is_known_broker_event_topic(topic: &str) -> bool {
    KNOWN_BROKER_EVENT_TOPICS.contains(&topic)
}
```

### 2.4 Identity / Thumbprint Normalization Helpers

- `normalize_thumbprint` (L7) — trims, strips `:` separators, lowercases.
- `normalize_identity` (L11) — extracts the head token before `:`, strips `{}` braces, removes `:`, lowercases.
- `is_hex_thumbprint` (L18) — returns `true` when the head token is exactly 40 ASCII hex digits:

```rust
pub fn is_hex_thumbprint(id: &str) -> bool {
    let head = id.trim().split(':').next().unwrap_or("");
    head.len() == 40 && head.bytes().all(|b| b.is_ascii_hexdigit())
}
```

These helpers are central to spoofing detection: a legitimate broker publishes under its GUID, whereas a spoofing client typically presents a 40-character hex thumbprint or a GUID that does not match its claimed identity.

### 2.5 Rate-Limiting Bound

`MAX_RATE_KEYS` (L53) caps the number of tracked rate keys at `10_000`, bounding memory growth of the `client_rates` / `topic_rates` maps.

---

## 3. Public Interface

| Method | Signature | Line | Purpose |
|--------|-----------|------|---------|
| `new` | `pub fn new(config: &DxlConfig) -> Self` | L75 | Construct the engine from configuration. |
| `is_known_broker` | `pub fn is_known_broker(&self, id: &str) -> bool` | L92 | Test whether an identity is a registered broker. |
| `report_spoofed_broker_event` | `pub fn report_spoofed_broker_event(&self, topic: &str, source_client_id: &str, reason: &str) -> OcsfEvent` | L96–L99 | Build a single "Spoofed Broker Event" finding. |
| `process_event` | `pub fn process_event(&mut self, topic: &str, payload: &serde_json::Value, source_client_id: &str) -> Vec<OcsfEvent>` | L120–L123 | Convenience wrapper delegating to `process_event_with_cert` with `None` cert. |
| `process_event_with_cert` | `pub fn process_event_with_cert(&mut self, topic: &str, payload: &serde_json::Value, source_client_id: &str, cert_thumbprint: Option<&str>) -> Vec<OcsfEvent>` | L129–L132 | Primary per-event detection entry point. |
| `poll_timeouts` | `pub fn poll_timeouts(&mut self) -> Vec<OcsfEvent>` | L498 | Generate TTL-expiry alerts using the current wall clock. |
| `poll_timeouts_at` | `pub fn poll_timeouts_at(&mut self, now_secs: i64) -> Vec<OcsfEvent>` | L502 | Testable variant of `poll_timeouts` with an injected clock. |
| `get_service_name` | `pub fn get_service_name(&self, guid: &str) -> Option<String>` | L626 | Look up a service's type by GUID. |
| `process_sync_response` | `pub fn process_sync_response(&mut self, payload: &serde_json::Value) -> Vec<OcsfEvent>` | L630 | Seed/update the `services` map from a registry sync response. |
| `process_broker_sync_response` | `pub fn process_broker_sync_response(&mut self, payload: &serde_json::Value)` | L688 | Seed/update the `brokers` map from a broker registry sync response. |

---

## 4. Detection Logic

### 4.1 Construction (`new`, L75)

`new` reads from `DxlConfig`:
- `grace_period_mins` ← `config.service_ttl_grace_period_mins`
- `allowed_thumbprints` ← each `config.allowed_thumbprints` entry passed through `normalize_thumbprint`, with empty entries filtered out
- `sensitive_topics` ← `config.sensitive_topics.clone()`
- `services`, `client_rates`, `topic_rates`, `brokers` ← initialized empty

### 4.2 Primary Event Processing (`process_event_with_cert`, L129)

The method returns a `Vec<OcsfEvent>` (zero or more findings). It computes `now` (millisecond epoch), a default `OcsfMetadata`, and resolves `publisher_id` to the certificate thumbprint when present, otherwise the `source_client_id`. The detection pipeline proceeds through the following ordered checks:

#### (a) Spoofed Broker Event Guard
For any topic beginning with `/mcafee/event/dxl/`:
1. If the topic is **not** in `KNOWN_BROKER_EVENT_TOPICS`, emit a **"Spoofed Broker Event"** finding ("published to unrecognized broker event topic") and return.
2. If `source_client_id` is empty, emit a **"Spoofed Broker Event"** finding ("empty source_client_id") and return.
3. For `TOPIC_BROKER_STATE` specifically, emit a spoof finding when any of the following hold:
   - `source_client_id` is a hex thumbprint (`is_hex_thumbprint`), or
   - the payload's claimed `guid` is a hex thumbprint, or
   - the claimed `guid` mismatches `source_client_id`, or
   - the brokers map is non-empty and `source_client_id` is not a known broker.
4. For all other known broker topics, emit a spoof finding when the brokers map is non-empty and `source_client_id` is not a known broker.

#### (b) Unknown Certificate Thumbprint
Only active when `allowed_thumbprints` is non-empty. Three sub-checks:
1. **Connect events** (`TOPIC_CLIENT_CONNECT`): read `certThumbprint` (falling back to the head of `clientGuid`); if the normalized value is not in the allow-list, emit **"Unknown Certificate Thumbprint"**.
2. **Non-broker publishers**: for topics *not* under `/mcafee/event/dxl/`, if the publisher is not a known broker and the normalized `publisher_id` is not allowed, emit **"Unknown Certificate Thumbprint"**.
3. **Service registration** (`TOPIC_SVC_REGISTER`): iterate the payload's `certificates` array; each unrecognized thumbprint emits a finding.

#### (f) Legacy Cipher Suite
For `TOPIC_CLIENT_CONNECT`, if the `cipher` field starts with `TLS_RSA_` and does **not** contain `ECDHE`, emit a **"Legacy Cipher Suite"** finding, attaching the thumbprint (from `certThumbprint` or the head of `clientGuid`).

#### (a) Service Registration Tracking & Hijack Protection
For `TOPIC_SVC_REGISTER`, when `serviceGuid`, `serviceType`, `ttlMins`, and `registrationTime` are all present:
- Resolve the new owner from `clientGuid`.
- If a service with the same GUID already exists and its `client_guid` differs (after `normalize_identity`) from the new owner, emit a **"Service Hijack Attempt"** finding.
- Otherwise, insert/refresh a `ServiceState` in the `services` map with `reported: false`.

For `TOPIC_SVC_UNREGISTER`, when the service exists in the map it is removed. Because the broker's own TTL Reaper fires `svcregistry/unregister` exactly at `(ttlMins + grace) * 60`, the engine checks whether the service was already past its `registration_time_secs + ttl*60 + grace*60` expiry and, if so and not yet `reported`, emits a **"Service TTL Expired"** finding so the broker event does not preempt `poll_timeouts()`.

### 4.3 Timeout Polling (`poll_timeouts` / `poll_timeouts_at`, L498 / L502)

`poll_timeouts` uses the current wall clock; `poll_timeouts_at` accepts an injected `now_secs` for deterministic testing. Both iterate the `services` map and, for each service whose `registration_time_secs + ttl_mins*60 + grace_period_mins*60` is in the past and not yet `reported`, emit a **"Service TTL Expired"** finding and mark `reported = true`. This is invoked periodically from the `main.rs` event loop (on a 10-second timeout) so that TTL-expiry detections fire even when no MQTT traffic arrives.

### 4.4 Registry Sync Seeding
- `process_sync_response` (L630) populates the `services` map from a service-registry sync response, establishing the baseline for hijack and TTL detection.
- `process_broker_sync_response` (L688) populates the `brokers` map from a broker-registry sync response, establishing the baseline for spoofed-broker detection.

Both are called during the `subscribe_and_sync` phase in `main.rs` after the MQTT `ConnAck`, so that subsequent anomaly detection operates against a known-good baseline.

---

## 5. Detection Finding Types

The engine emits OCSF findings (built via the internal `build_detection` helper) with the following finding titles:

| Finding Title | Trigger Condition |
|---------------|-------------------|
| **Spoofed Broker Event** | Unrecognized broker topic, empty source ID, or non-broker identity publishing on a broker topic (incl. `brokerstate` spoofing). |
| **Unknown Certificate Thumbprint** | A connect, service-register, or non-broker publisher presents a thumbprint absent from `allowed_thumbprints`. |
| **Legacy Cipher Suite** | A connect event uses a `TLS_RSA_*` cipher without `ECDHE`. |
| **Service Hijack Attempt** | A service GUID is re-registered by a different client than the current owner. |
| **Service TTL Expired** | A service exceeds `ttlMins + grace_period_mins` without re-registration. |

Each finding is wrapped in an `OcsfEvent` carrying `OcsfMetadata` and an associated identity (thumbprint or client GUID) where available.

---

## 6. Interaction with Other Domains

```mermaid
sequenceDiagram
    participant MAIN as "main.rs (Orchestrator)"
    participant DXL as "DXL Parser (dxl.rs)"
    participant DE as "DetectionEngine (detections.rs)"
    participant OCSF as "OCSF Model (ocsf.rs)"
    participant SINK as "Sinks (syslog/kafka/http)"

    MAIN->>DE: "process_event_with_cert(topic, payload, source_client_id, cert)"
    DE->>DE: "Check topic is known broker event"
    alt "Topic not known"
        DE->>OCSF: "Build 'Spoofed Broker Event' finding"
    else "Topic known"
        DE->>DE: "Verify source is known broker"
        alt "Source not known"
            DE->>OCSF: "Build 'Spoofed Broker Event' finding"
        else "Source known"
            DE->>DE: "Check certificate thumbprint"
            alt "Thumbprint invalid"
                DE->>OCSF: "Build 'Unknown Certificate Thumbprint' finding"
            else "Thumbprint valid"
                DE->>DE: "Check cipher suite"
                alt "Cipher legacy"
                    DE->>OCSF: "Build 'Legacy Cipher Suite' finding"
                else "Cipher modern"
                    DE->>DE: "Update service state / check hijack"
                    DE->>OCSF: "Build 'Service Hijack Attempt' if applicable"
                end
            end
        end
    end
    DE-->>MAIN: "Vec<OcsfEvent>"
    MAIN->>SINK: "dispatch_record (OCSF/CEF)"
    Note over MAIN,DE: "Every 10s: MAIN calls DE.poll_timeouts()"
    DE-->>MAIN: "Vec<OcsfEvent> (TTL-expiry findings)"
```

### Upstream (Ingestion)
- `main.rs` parses each MQTT payload via `dxl::parse_dxl_message`, then calls `process_event_with_cert` (or `report_spoofed_broker_event` when a non-broker client is detected publishing on a broker topic). The decoded payload and the publisher's certificate thumbprint are the inputs.

### Downstream (Normalization & Distribution)
- The returned `Vec<OcsfEvent>` is dispatched through `dispatch_record`, which serializes each record as OCSF JSON or CEF (per the CLI `Format`) and fans it out to the active sinks (Syslog, Kafka, HTTP webhook).

### State Seeding
- On connect, `subscribe_and_sync` issues DXL registry queries; the responses are fed to `process_sync_response` and `process_broker_sync_response` to seed the `services` and `brokers` maps.

---

## 7. Detection Flow (Decision Model)

```mermaid
flowchart TD
    A["Incoming DXL Event"] --> B{"Topic under /mcafee/event/dxl/ ?"}
    B -->|"No"| T1["Check publisher thumbprint (if allow-list set)"]
    B -->|"Yes"| C{"Topic in KNOWN_BROKER_EVENT_TOPICS ?"}
    C -->|"No"| S1["Emit Spoofed Broker Event"]
    C -->|"Yes"| D{"source_client_id empty ?"}
    D -->|"Yes"| S2["Emit Spoofed Broker Event"]
    D -->|"No"| E{"Source is known broker ?"}
    E -->|"No"| S3["Emit Spoofed Broker Event"]
    E -->|"Yes"| F{"Topic is brokerstate ?"}
    F -->|"Yes"| G{"Hex thumbprint / GUID mismatch ?"}
    G -->|"Yes"| S4["Emit Spoofed Broker Event"]
    G -->|"No"| H["Continue"]
    F -->|"No"| H
    T1 --> H
    H --> I{"Connect event ?"}
    I -->|"Yes"| J{"Thumbprint in allow-list ?"}
    J -->|"No"| K["Emit Unknown Certificate Thumbprint"]
    J -->|"Yes"| L{"Cipher TLS_RSA_ without ECDHE ?"}
    L -->|"Yes"| M["Emit Legacy Cipher Suite"]
    L -->|"No"| N["Continue"]
    I -->|"No"| N
    K --> N
    M --> N
    N --> O{"Service register ?"}
    O -->|"Yes"| P{"Owner changed vs existing ?"}
    P -->|"Yes"| Q["Emit Service Hijack Attempt"]
    P -->|"No"| R["Insert/refresh ServiceState"]
    O -->|"No"| S["Continue"]
    Q --> S
    R --> S
    S --> T["Return Vec of OcsfEvent findings"]
```

---

## 8. Configuration Inputs

The engine is driven by the following `DxlConfig` fields (loaded from the INI DXL client config via `config::DxlConfig::load`):

| Config Field | Engine Field | Effect |
|--------------|--------------|--------|
| `service_ttl_grace_period_mins` | `grace_period_mins` | Extra minutes before a TTL-expiry alert fires. |
| `allowed_thumbprints` | `allowed_thumbprints` | Whitelist; empty disables thumbprint checks. |
| `sensitive_topics` | `sensitive_topics` | Extra topics to watch/subscribe. |

---

## 9. Design Notes & Characteristics

1. **Stateful, high-fidelity detection.** The engine keeps live registries (`services`, `brokers`) and rate windows (`client_rates`, `topic_rates`) so it can correlate across events rather than judging each message in isolation.
2. **Two-tier output.** `main.rs` produces both normalized *activity events* (via `handle_dxl_message`) and *detection findings* (via this domain). Findings are dispatched with a distinct `Kind::Detection` label, keeping threat signals separate from raw activity.
3. **Baseline-before-detect.** Spoofed-broker and hijack checks are gated on the `brokers`/`services` maps being non-empty, so the engine avoids false positives before the registry sync has seeded a baseline.
4. **De-duplication.** The `ServiceState.reported` flag and the unregister-time expiry check prevent duplicate "Service TTL Expired" alerts when the broker's own TTL Reaper and `poll_timeouts()` both observe the same expiry.
5. **Bounded memory.** `MAX_RATE_KEYS` (10,000) caps the rate-limiting maps, and the `services`/`brokers` maps are pruned on unregister, keeping the engine's footprint bounded for long-running operation.
6. **Testability.** `poll_timeouts_at` accepts an injected clock, and `process_event` provides a no-cert convenience path, both simplifying unit testing of the temporal and identity logic.

---

## 10. Summary

The Security Detection Domain, implemented in [`src/detections.rs`](../../../../src/detections.rs), is the analytical heart of the sensor. The `DetectionEngine` struct (L55) holds configuration-derived parameters and live state maps, and exposes a focused public API centered on `process_event_with_cert` (L129) for per-event analysis and `poll_timeouts` (L498) for temporal TTL detection. It detects five classes of threat — spoofed broker events, unknown certificate thumbprints, legacy cipher suites, service hijack attempts, and service TTL expiry — and emits each as a normalized OCSF finding for downstream SIEM distribution. Its stateful design, baseline-gated checks, and de-duplication logic together deliver the high-fidelity, low-noise detection that the sensor's target users (SOC analysts, endpoint security administrators, and security architects) require.