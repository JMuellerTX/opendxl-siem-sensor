# Event Distribution Domain

## 1. Overview

The **Event Distribution Domain** is the support domain of the `opendxl-siem-sensor` responsible for dispatching normalized security events to external SIEM systems and data pipelines. It sits at the tail end of the sensor's processing pipeline: after the Security Detection Domain has analyzed incoming DXL messages and the Event Normalization Domain has converted the findings into OCSF structures, the distribution layer fans those events out to one or more configured output sinks.

The domain is composed of three independent, asynchronously spawned sink implementations:

| Sub-Module | Source File | Transport | Payload Type |
|------------|-------------|-----------|--------------|
| Syslog Sender | [`src/syslog.rs`](../../../../src/syslog.rs) | UDP or TCP (RFC 5424) | `String` (pre-formatted CEF/syslog line) |
| Kafka Producer | [`src/kafka.rs`](../../../../src/kafka.rs) | Kafka (rdkafka) | `OcsfEvent` (serialized to JSON) |
| HTTP Webhook Sender | [`src/http.rs`](../../../../src/http.rs) | HTTPS/HTTP POST | `OcsfEvent` (serialized to JSON) |

All three sinks share a common architectural pattern: each exposes a `start_*_sender` function that reads its connection parameters from the shared `DxlConfig`, creates a bounded `tokio::sync::mpsc` channel, spawns a dedicated Tokio task that consumes from the channel and performs the network I/O, and returns the channel's `Sender` handle to the caller. This decouples event production (the detection/normalization loop) from network I/O, providing natural backpressure through the bounded channel buffer.

## 2. Architectural Position and Domain Relations

The Event Distribution Domain is a **Support Domain** with an importance rating of 0.8 and a complexity rating of 0.6. It has the following relationships with other domains:

- **Data Consumption** (strength 1.0): Consumes `OcsfEvent` structures produced by the **Event Normalization Domain** ([`src/ocsf.rs`](../../../../src/ocsf.rs), [`src/cef.rs`](../../../../src/cef.rs)).
- **Configuration Dependency** (strength 0.8): Reads sink-specific parameters (`syslog_host`, `syslog_port`, `syslog_protocol`, `kafka_brokers`, `kafka_topic`, `webhook_url`) from the **System Configuration Domain** ([`src/config.rs`](../../../../src/config.rs)).

```mermaid
graph TD
    A["Detection Engine (detections.rs)"] -->|"OcsfEvent"| B["Event Normalization (ocsf.rs / cef.rs)"]
    B -->|"OcsfEvent / CEF String"| C["Event Distribution Domain"]
    D["System Configuration (config.rs)"] -->|"DxlConfig"| C
    C --> E["Syslog Sender (syslog.rs)"]
    C --> F["Kafka Producer (kafka.rs)"]
    C --> G["HTTP Webhook Sender (http.rs)"]
    E --> H["SIEM / Log Aggregator"]
    F --> I["Kafka Cluster"]
    G --> J["Webhook Endpoint"]
```

## 3. Configuration Parameters

All distribution-related configuration is carried in the `DxlConfig` struct ([`src/config.rs`](../../../../src/config.rs), L4–L21). The fields consumed by the Event Distribution Domain are:

| Field | Type | Default | Consumed By |
|-------|------|---------|-------------|
| `syslog_host` | `Option<String>` | `None` | `start_syslog_sender` |
| `syslog_port` | `Option<u16>` | `None` (runtime default 514) | `start_syslog_sender` |
| `syslog_protocol` | `Option<String>` | `None` (runtime default `"udp"`) | `start_syslog_sender` |
| `kafka_brokers` | `Option<String>` | `None` | `start_kafka_sender` |
| `kafka_topic` | `Option<String>` | `None` (runtime default `"opendxl-events"`) | `start_kafka_sender` |
| `webhook_url` | `Option<String>` | `None` | `start_http_sender` |

A sink is only activated when its primary configuration field is present (`Some`). If the field is `None`, the corresponding `start_*_sender` function returns `None` and no background task is spawned.

## 4. Sub-Module Implementations

### 4.1 Syslog Sender (`src/syslog.rs`)

**Entry Point:**

```rust
// src/syslog.rs, L8
pub async fn start_syslog_sender(config: &DxlConfig) -> Option<mpsc::Sender<String>>
```

**Behavior:**

1. Reads `syslog_host` (required — returns `None` if absent), `syslog_port` (defaults to `514`), and `syslog_protocol` (defaults to `"udp"`, lowercased).
2. Creates an `mpsc::channel::<String>(1000)` with a buffer of 1000 messages.
3. Normalizes the host address: strips surrounding brackets, detects IPv6 by the presence of `:`, and formats the target address as `[host]:port` for IPv6 or `host:port` for IPv4.
4. Spawns a Tokio task that loops on `rx.recv().await`:
   - **UDP path**: Binds a `UdpSocket` to `[::]:0` (IPv6) or `0.0.0.0:0` (IPv4). For each message, formats an RFC 5424 line and sends it via `send_to`. No trailing newline is appended (per RFC 5426 §3.2 for UDP datagrams).
   - **TCP path**: Maintains an optional `TcpStream`. For each message, if no stream is open, attempts `TcpStream::connect` with a 5-second timeout. On successful connection, writes the formatted message (with a trailing `\n`) using `write_all` with a 5-second timeout. On write failure or timeout, the stream is dropped and reconnection is attempted on the next message.
   - **Unsupported protocol**: Logs an error and the task terminates.

**Message Format (RFC 5424):**

```
<134>1 {timestamp} {app_name} {proc_id} - - - {msg}
```

Where:
- `<134>` — PRI value (facility `local0` = 16, severity `info` = 6 → 16×8+6 = 134)
- `1` — Syslog protocol version
- `{timestamp}` — `chrono::Utc::now().to_rfc3339()`
- `{app_name}` — `"opendxl-siem-sensor"`
- `{proc_id}` — `"OpenDXL"`
- `- - -` — empty MSGID, TAG, and STRUCTURED-DATA fields
- `{msg}` — the CEF-formatted event string

**Error Handling:** All I/O errors (bind failure, send failure, connect timeout, write timeout) are logged via `log::error!`. The task does not panic; it continues processing subsequent messages where possible.

**Tests** (L120–L141):
- `test_syslog_sender_no_host`: Asserts `None` is returned when `syslog_host` is unset.
- `test_syslog_sender_with_host`: Asserts `Some` is returned when a host is configured.

---

### 4.2 Kafka Producer (`src/kafka.rs`)

**Entry Point (feature-gated):**

```rust
// src/kafka.rs, L17 (feature = "rdkafka")
pub async fn start_kafka_sender(config: &DxlConfig) -> Option<mpsc::Sender<OcsfEvent>>

// src/kafka.rs, L61 (feature NOT "rdkafka")
pub async fn start_kafka_sender(config: &DxlConfig) -> Option<mpsc::Sender<OcsfEvent>>
```

**Behavior (with `rdkafka` feature enabled):**

1. Reads `kafka_brokers` (required — returns `None` if absent) and `kafka_topic` (defaults to `"opendxl-events"`).
2. Creates an `mpsc::channel::<OcsfEvent>(1000)`.
3. Constructs an `rdkafka::producer::FutureProducer` via `ClientConfig::new()` with:
   - `bootstrap.servers` set to the configured broker string
   - `message.timeout.ms` set to `"5000"` (5000 ms)
4. Spawns a Tokio task that loops on `rx.recv().await`:
   - Serializes each `OcsfEvent` to a JSON string via `serde_json::to_string`.
   - Builds a `FutureRecord` targeting the configured topic, with the JSON string as payload and the fixed key `"opendxl-siem-sensor"`.
   - Sends the record via `producer.send(record, Duration::from_secs(0)).await`.
   - Logs an error if the send fails.

**Behavior (without `rdkafka` feature):**

- If `kafka_brokers` is configured (`Some`), logs an error indicating the feature was not enabled at compile time.
- Returns `None` unconditionally.

**Error Handling:** Producer creation failure and per-message send failures are logged. Serialization failures (non-serializable event) are silently skipped.

---

### 4.3 HTTP Webhook Sender (`src/http.rs`)

**Entry Point:**

```rust
// src/http.rs, L8
pub async fn start_http_sender(config: &DxlConfig) -> Option<mpsc::Sender<OcsfEvent>>
```

**Behavior:**

1. Reads `webhook_url` (required — returns `None` if absent).
2. Creates an `mpsc::channel::<OcsfEvent>(1000)`.
3. Builds a `reqwest::Client` with:
   - `connect_timeout` of 5 seconds
   - `timeout` (total request timeout) of 10 seconds
   - Falls back to `Client::new()` if builder construction fails.
4. Spawns a Tokio task that loops on `rx.recv().await`:
   - Sends an HTTP POST request to the configured URL with the `OcsfEvent` serialized as the JSON body (`.json(&event)`).
   - If the response status is not in the 2xx range, logs an error with the status code.
   - If the request fails at the network level, logs the error.

**Error Handling:** Non-success HTTP status codes and network-level errors are logged via `log::error!`. The task continues processing subsequent events.

**Tests** (L44–L57):
- `test_http_sender_no_url`: Asserts `None` is returned when `webhook_url` is unset.
- `test_http_sender_with_url`: Asserts `Some` is returned when a URL is configured.

## 5. Common Design Patterns

### 5.1 Bounded Channel Backpressure

All three sinks use `tokio::sync::mpsc::channel` with a capacity of **1000** messages. This provides:
- **Decoupling**: The detection/normalization loop can produce events without blocking on network I/O.
- **Backpressure**: If a sink's network I/O is slower than the event production rate, the channel fills up and the producer (the main event loop) will block on `send().await`, naturally throttling ingestion.
- **Bounded memory**: The fixed buffer prevents unbounded memory growth under sustained overload.

### 5.2 Optional Activation

Each sink is conditionally activated based on configuration presence:

```mermaid
graph TD
    A["start_*_sender(config)"] --> B{"Primary config field present?"}
    B -->|"No (None)"| C["Return None<br/>No task spawned"]
    B -->|"Yes (Some)"| D["Create mpsc channel (cap 1000)"]
    D --> E["Spawn Tokio task"]
    E --> F["Return Some(Sender)"]
```

This allows the sensor to operate with any subset of sinks (e.g., Syslog only, or Kafka + HTTP) without code changes.

### 5.3 Async Task Isolation

Each sink runs in its own `tokio::spawn` task. This ensures:
- A slow or failing sink does not block the other sinks or the main event loop.
- Each sink can independently manage its connection lifecycle (e.g., TCP reconnection for Syslog).
- The Tokio runtime schedules I/O concurrently across all active sinks.

## 6. Data Flow

```mermaid
sequenceDiagram
    participant DE as Detection Engine
    participant Norm as Normalization Layer
    participant Ch as mpsc Channel (cap 1000)
    participant Sink as Sink Task (Syslog/Kafka/HTTP)
    participant Ext as External SIEM

    DE->>Norm: OcsfEvent
    Norm->>Ch: tx.send(event).await
    Ch-->>Sink: rx.recv().await
    alt Syslog
        Sink->>Sink: Format RFC 5424 line
        Sink->>Ext: UDP send_to / TCP write_all
    else Kafka
        Sink->>Sink: serde_json::to_string(event)
        Sink->>Ext: producer.send(FutureRecord)
    else HTTP
        Sink->>Ext: POST /json(event)
    end
    Ext-->>Sink: ACK / Response
    Sink->>Sink: Log errors if any
```

## 7. Error Handling Strategy

| Sink | Failure Mode | Response |
|------|-------------|----------|
| Syslog (UDP) | `send_to` error | Log error, continue to next message |
| Syslog (TCP) | Connect timeout / failure | Log error, sleep 5 s, drop current message |
| Syslog (TCP) | Write timeout / failure | Log error, drop stream, reconnect on next message |
| Syslog | Unsupported protocol | Log error, task terminates |
| Kafka | Producer creation failure | Log error, return `None` (sink not active) |
| Kafka | `send` failure | Log error, continue to next event |
| Kafka | Serialization failure | Silently skip event |
| HTTP | Non-2xx response | Log error with status code, continue |
| HTTP | Network error | Log error, continue |

No sink implementation retries a failed message (except the Syslog TCP reconnection loop, which retries the *connection* but drops the in-flight message). This "log-and-continue" strategy prioritizes throughput and prevents a single bad event from stalling the pipeline.

## 8. Feature Gating

The Kafka sink is conditionally compiled behind the Cargo feature `rdkafka`:

- **With `rdkafka`**: Full producer implementation using `rdkafka::producer::FutureProducer`.
- **Without `rdkafka`**: A stub that logs a warning if brokers are configured and returns `None`.

This allows the sensor to be built in lightweight deployments where Kafka integration is not required, reducing binary size and dependency footprint.

## 9. Integration with the Main Event Loop

The main event loop (in `main.rs`) initializes the sinks during startup:

1. Calls `start_syslog_sender(&config).await` → stores the `Option<mpsc::Sender<String>>`.
2. Calls `start_kafka_sender(&config).await` → stores the `Option<mpsc::Sender<OcsfEvent>>`.
3. Calls `start_http_sender(&config).await` → stores the `Option<mpsc::Sender<OcsfEvent>>`.

For each normalized event, the loop:
- Formats the event as a CEF string and sends it to the Syslog channel (if active).
- Sends the `OcsfEvent` to the Kafka channel (if active).
- Sends the `OcsfEvent` to the HTTP channel (if active).

All sends are non-blocking in the sense that they only block if the channel buffer is full (backpressure), ensuring the main loop remains responsive under normal load.

## 10. Summary

The Event Distribution Domain provides a clean, extensible, and fault-tolerant mechanism for delivering security events from the `opendxl-siem-sensor` to external systems. Its design emphasizes:

- **Modularity**: Each sink is an independent module with a single entry point.
- **Asynchrony**: All I/O is non-blocking via Tokio, enabling concurrent delivery to multiple sinks.
- **Backpressure**: Bounded channels prevent unbounded memory usage.
- **Graceful degradation**: Sinks are optional; failures are logged without crashing the sensor.
- **Standardization**: Events are delivered in OCSF/CEF formats, ensuring compatibility with major SIEM platforms.