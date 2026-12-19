# Event Normalization Domain

## 1. Overview

The **Event Normalization Domain** is the fourth stage of the `opendxl-siem-sensor` pipeline. It sits between the Security Detection Domain (`detections.rs`) and the Event Distribution Domain (`syslog.rs`, `kafka.rs`, `http.rs`). Its responsibility is to convert the raw, domain-specific security observations produced by the detection engine into **standardized, SIEM-consumable records**.

The domain is implemented across two modules:

| Module | Role |
|--------|------|
| [`src/ocsf.rs`](../../../../src/ocsf.rs) | Defines the **OCSF (Open Cybersecurity Schema Framework)** data model — the canonical, structured representation of every normalized event. |
| [`src/cef.rs`](../../../../src/cef.rs) | Implements the **ArcSight CEF (Common Event Format)** serialization layer, converting an `OcsfEvent` into a single-line CEF string for SIEM ingestion. |

A key architectural point: **OCSF is the source of truth; CEF is a serialization target.** The CEF formatter consumes OCSF data rather than operating as an independent normalization path. The output format (OCSF JSON vs. CEF) is selected at dispatch time via the CLI `Format` option.

```mermaid
flowchart LR
    DET["DetectionEngine (detections.rs)"] -->|"OcsfEvent"| OCSF["ocsf.rs<br/>OcsfEvent data model"]
    OCSF -->|"serde JSON"| JSON["OCSF JSON output"]
    OCSF -->|"format_cef"| CEF["cef.rs<br/>ArcSight CEF string"]
    JSON --> SINKS["Distribution Sinks"]
    CEF --> SINKS
```

## 2. OCSF Data Model (`ocsf.rs`)

The OCSF model is built from a set of `serde`-derived structs and a single untagged enum that unifies all event types. Every struct derives `Debug, Serialize, Deserialize, Clone`, enabling both JSON serialization and round-trip deserialization.

### 2.1 Common Metadata

All events carry a shared `OcsfMetadata` block identifying the producing product.

```rust
// ocsf.rs L6-L15
pub struct OcsfMetadata {
    pub product: OcsfProduct,
}

pub struct OcsfProduct {
    pub name: String,
    pub vendor_name: String,
    pub version: String,
}
```

A `Default` implementation is provided for `OcsfMetadata`, populating the product identity with:
- `name`: `"OpenDXL SIEM Sensor"`
- `vendor_name`: `"OpenDXL"`
- `version`: `"1.0.0"`

This default is used throughout the codebase (and in the CEF unit tests) so that event constructors do not need to repeat the product block.

### 2.2 Event Variants

The `OcsfEvent` enum is declared as `#[serde(untagged)]`, meaning serialization emits the inner struct directly (no wrapper tag), and deserialization infers the variant from the field shape.

```rust
// ocsf.rs L196-L201
#[serde(untagged)]
pub enum OcsfEvent {
    NetworkActivity(NetworkActivity),
    ApiActivity(ApiActivity),
    DetectionFinding(DetectionFinding),
}
```

The three variants map to three OCSF classes:

| Variant | OCSF Class UID | Category | Purpose |
|---------|---------------|----------|---------|
| `NetworkActivity` | `4001` | `4` (Network Activity) | Client connect/disconnect on the fabric |
| `ApiActivity` | `6003` | `6` (Application Activity) | Service register/unregister API calls |
| `DetectionFinding` | `2004` | `2` (Findings) | Security anomalies raised by the engine |

### 2.3 `NetworkActivity` (Class 4001)

Represents a network connection event (e.g., a client connecting to the broker).

```rust
// ocsf.rs L31-L48
pub struct NetworkActivity {
    pub activity_id: i32, // 1: Connect, 2: Disconnect, etc.
    pub activity_name: String,
    pub category_uid: i32, // 4: Network Activity
    pub category_name: String,
    pub class_uid: i32, // 4001
    pub class_name: String,
    pub severity_id: i32, // 1: Informational
    pub severity: String,
    pub time: i64,     // Epoch milliseconds
    pub type_uid: i32, // 400101 for connect
    pub type_name: String,
    pub metadata: OcsfMetadata,

    // Custom context
    pub src_endpoint: Option<OcsfEndpoint>,
    pub tls: Option<OcsfTls>,
    pub connection_info: Option<OcsfConnectionInfo>,
    pub client_guid: String,                  // Split out (thumbprint)
    pub client_instance_guid: Option<String>, // Full value
}
```

The "custom context" fields are the security-relevant payload:

- **`OcsfEndpoint`** (`L54-L59`) — source identity, with optional `uid` and `ip`. Both use `#[serde(skip_serializing_if = "Option::is_none")]` so absent values are omitted from JSON.
- **`OcsfTls`** (`L62-L67`) — TLS negotiation details: `version`, `cipher_suites: Vec<String>`, and an optional `certificate`.
- **`OcsfCertificate`** (`L70-L72`) — holds a single `fingerprint` (the certificate thumbprint).
- **`OcsfConnectionInfo`** (`L75-L77`) — holds `protocol_name` (e.g., `"mqtt"`).

The `client_guid` field stores the certificate thumbprint (the split-out identity), while `client_instance_guid` optionally stores the full client GUID value.

### 2.4 `ApiActivity` (Class 6003)

Represents an application-level API operation, used for service registration and deregistration.

```rust
// ocsf.rs L81-L97
pub struct ApiActivity {
    pub activity_id: i32, // 1: Create, 2: Read, 3: Update, 4: Delete
    pub activity_name: String,
    pub category_uid: i32, // 6: Application Activity
    pub category_name: String,
    pub class_uid: i32, // 6003
    pub class_name: String,
    pub severity_id: i32, // 1: Informational
    pub severity: String,
    pub time: i64,     // Epoch milliseconds
    pub type_uid: i32, // 600301 for create (register), 600304 for delete (unregister)
    pub type_name: String,
    pub metadata: OcsfMetadata,

    pub api: OcsfApi,
    pub actor: Option<OcsfActor>,
}
```

Supporting types:

```rust
// ocsf.rs L100-L112
pub struct OcsfApi {
    pub operation: String,
    pub service: OcsfService,
}

pub struct OcsfService {
    pub name: String,
    pub uid: String, // Service GUID
}

pub struct OcsfActor {
    pub user: OcsfUser,
}
```

`OcsfUser` holds a `uid` (the client GUID). The `type_uid` distinguishes registration (`600301`, create) from deregistration (`600304`, delete).

### 2.5 `DetectionFinding` (Class 2004)

Represents a security finding emitted by the detection engine (spoofed broker, unknown certificate, legacy cipher, TTL expiry, etc.).

```rust
// ocsf.rs L120-L135
pub struct DetectionFinding {
    pub activity_id: i32, // 1: Create
    pub activity_name: String,
    pub category_uid: i32, // 2: Findings
    pub category_name: String,
    pub class_uid: i32, // 2004
    pub class_name: String,
    pub severity_id: i32, // 3: Medium, 4: High, 5: Critical, 6: Fatal
    pub severity: String,
    pub time: i64,     // Epoch milliseconds
    pub type_uid: i32, // 200401
    pub type_name: String,
    pub metadata: OcsfMetadata,

    pub finding_info: OcsfFindingInfo,
    pub suser: Option<String>,
}
```

`OcsfFindingInfo` (`L138-L141`) holds `title` and `desc`. The `suser` field optionally names the subject (client) the finding is about. Note that, unlike the activity events, the finding severity scale starts at `3: Medium` (findings are never purely informational).

### 2.6 Unified Accessor Methods

Because `OcsfEvent` is an untagged enum, downstream code (dispatch, human-readable output, CEF formatting) needs a uniform way to read common properties without pattern-matching at every call site. The `impl OcsfEvent` block provides these accessors:

| Method | Return | Behavior |
|--------|--------|----------|
| `class_id()` | `i32` | Returns the variant's `class_uid` (4001 / 6003 / 2004). |
| `event_name()` | `&str` | Returns `activity_name` for activity events, or `finding_info.title` for findings. |
| `severity_id()` | `i32` | Returns the variant's `severity_id`. |
| `time()` | `i64` | Returns the event time in epoch milliseconds. |
| `severity()` | `&str` | Returns the human-readable severity label. |
| `principal()` | `Option<&str>` | Returns the subject the record is about: the client for a connection, the calling client for an API activity, or the subject for a detection. Returns `None` when the payload named no one. Used by the human-readable output path. |

These accessors are the primary interface consumed by `cef.rs` (which calls `class_id()`, `event_name()`, and `severity_id()` to build the CEF header) and by the dispatch/human-readable output in `main.rs`.

## 3. CEF Serialization Layer (`cef.rs`)

The CEF layer converts an `OcsfEvent` into a single-line ArcSight CEF string. It exposes three public functions:

```rust
// cef.rs L4
pub fn escape_cef_header(value: &str) -> String
// cef.rs L15
pub fn escape_cef_extension(value: &str) -> String
// cef.rs L26
pub fn format_cef(event: &OcsfEvent) -> String
```

### 3.1 CEF Escaping Rules

CEF has two distinct escaping contexts, each with its own reserved characters. Both functions first escape the backslash, then the context-specific delimiter, then newline/carriage-return, and finally strip all remaining control characters.

**Header escaping** (`escape_cef_header`, `L4-L13`) — the header is pipe-delimited, so `|` is the reserved delimiter:

| Input | Output |
|-------|--------|
| `\` | `\\` |
| `\|` | `\|` |
| `\n` | `\n` (literal backslash-n) |
| `\r` | `\r` (literal backslash-r) |
| other control chars | removed |

**Extension escaping** (`escape_cef_extension`, `L15-L24`) — the extension is `key=value` pairs, so `=` is the reserved delimiter:

| Input | Output |
|-------|--------|
| `\` | `\\` |
| `=` | `\=` |
| `\n` | `\n` (literal backslash-n) |
| `\r` | `\r` (literal backslash-r) |
| other control chars | removed |

The ordering matters: the backslash is escaped **first** so that subsequently inserted escape sequences are not double-escaped. The unit test `test_escape_cef` confirms the behavior:

```rust
assert_eq!(escape_cef_header("foo|bar\\baz"), "foo\\|bar\\\\baz");
assert_eq!(escape_cef_extension("key=value\\line\n"), "key\\=value\\\\line\\n");
```

### 3.2 CEF Header Construction

`format_cef` (`L26`) builds the CEF header with a fixed set of identifying values:

| CEF Header Field | Value |
|------------------|-------|
| Version | `0` |
| Device Vendor | `OpenDXL` |
| Device Product | `opendxl-siem-sensor` |
| Device Version | `1.0` |
| Device Class ID | `event.class_id()` (4001 / 6003 / 2004) |
| Device Event Class ID / Name | `event.event_name()` |
| Device Severity | `event.severity_id()` |

The header is assembled as:

```rust
let mut header = format!(
    "CEF:{}|{}|{}|{}|{}|{}|{}|",
    version,
    escape_cef_header(vendor),
    escape_cef_header(product),
    escape_cef_header(dev_version),
    escape_cef_header(&class_id),
    escape_cef_header(name),
    escape_cef_header(&severity)
);
```

Every header value is passed through `escape_cef_header` to guarantee a valid, single-line CEF record.

### 3.3 Extension Field Mapping

Extension fields are collected into a `BTreeMap<String, String>`. Using a `BTreeMap` (rather than a `HashMap`) guarantees **deterministic, lexicographically sorted key ordering** in the output, which is important for reproducible records and stable SIEM parsing.

The mapping is variant-specific:

**`NetworkActivity`** — maps the connection and TLS context:

| CEF Key | Source Field |
|---------|-------------|
| `deviceCustomNumber1` | `type_uid` |
| `deviceCustomNumber1Label` | `"type_uid"` |
| `deviceCustomString1` | `client_guid` |
| `deviceCustomString1Label` | `"client_guid"` |
| `src` | `src_endpoint.ip` (if present) |
| `app` | `connection_info.protocol_name` (if present) |
| `deviceCustomString2` | `tls.version` (if non-empty) |
| `deviceCustomString2Label` | `"tls_version"` |
| `deviceCustomString3` | first `tls.cipher_suites` entry (if present) |
| `deviceCustomString3Label` | `"cipher"` |
| `deviceCustomString4` | `tls.certificate.fingerprint` (if present) |
| `deviceCustomString4Label` | `"cert_thumbprint"` |

**`ApiActivity`** — maps the service and actor:

| CEF Key | Source Field |
|---------|-------------|
| `deviceCustomNumber1` | `type_uid` |
| `deviceCustomNumber1Label` | `"type_uid"` |
| `deviceCustomString1` | `api.service.uid` |
| `deviceCustomString1Label` | `"service_uid"` |
| `deviceCustomString2` | `api.service.name` |
| `deviceCustomString2Label` | `"service_name"` |
| `deviceCustomString3` | `actor.user.uid` (if present) |
| `deviceCustomString3Label` | `"client_guid"` |

**`DetectionFinding`** — maps the finding description and subject:

| CEF Key | Source Field |
|---------|-------------|
| `deviceCustomNumber1` | `type_uid` |
| `deviceCustomNumber1Label` | `"type_uid"` |
| `msg` | `finding_info.desc` |
| `suser` | `suser` (if present) |

### 3.4 Extension String Assembly

After populating the map, the extension string is built by iterating over the (sorted) entries and appending `key=value` pairs, with each value passed through `escape_cef_extension`:

```rust
let mut ext_str = String::new();
for (k, v) in ext {
    ext_str.push_str(&format!("{}={} ", k, escape_cef_extension(&v)));
}

header.push_str(ext_str.trim_end());
```

The trailing space is trimmed so the final CEF record has no trailing whitespace.

### 3.5 Worked Examples

The unit tests in `cef.rs` document the exact output for representative inputs.

**Minimal network event** (no TLS, no source IP):

```
CEF:0|OpenDXL|opendxl-siem-sensor|1.0|4001|Connect|1|deviceCustomNumber1=400101 deviceCustomNumber1Label=type_uid deviceCustomString1=client-123 deviceCustomString1Label=client_guid
```

**Full network event** (with TLS, source IP, and protocol):

```
CEF:0|OpenDXL|opendxl-siem-sensor|1.0|4001|Connect|1|app=mqtt deviceCustomNumber1=400101 deviceCustomNumber1Label=type_uid deviceCustomString1=5a752ed6a24f6d2dd77634b0c68dd729b48d4613 deviceCustomString1Label=client_guid deviceCustomString2=TLSv1.3 deviceCustomString2Label=tls_version deviceCustomString3=TLS_AES_256_GCM_SHA384 deviceCustomString3Label=cipher deviceCustomString4=5a752ed6a24f6d2dd77634b0c68dd729b48d4613 deviceCustomString4Label=cert_thumbprint src=172.17.0.1
```

Note the lexicographic ordering of the extension keys (`app`, `deviceCustomNumber1`, `deviceCustomNumber1Label`, `deviceCustomString1`, …, `src`), which is a direct consequence of the `BTreeMap` container.

## 4. Domain Flow

The following diagram captures the internal flow of the Event Normalization Domain, from a raw detection/event input to a formatted output string:

```mermaid
flowchart TD
    A["OcsfEvent input"] --> B{"Event variant?"}
    B -->|"NetworkActivity"| C["Extract network fields<br/>(type_uid, client_guid, src IP, protocol, TLS)"]
    B -->|"ApiActivity"| D["Extract API fields<br/>(type_uid, service uid/name, actor)"]
    B -->|"DetectionFinding"| E["Extract finding fields<br/>(type_uid, description, subject)"]
    C --> F["Populate BTreeMap extension fields"]
    D --> F
    E --> F
    F --> G["Build CEF header<br/>(version, vendor, product, class, name, severity)"]
    G --> H["Escape header values<br/>(escape_cef_header)"]
    H --> I["Escape extension values<br/>(escape_cef_extension)"]
    I --> J["Assemble single-line CEF string"]
    J --> K["Return CEF string to dispatch"]
```

## 5. Integration with the Pipeline

The normalization domain is invoked from the orchestration layer in `main.rs`. The two-tier output model means the pipeline produces **two kinds** of normalized records per processed message:

1. **Activity events** (`Kind::Event`) — `NetworkActivity` and `ApiActivity` records produced by `handle_dxl_message`, representing observed fabric activity (connections, registrations).
2. **Detection findings** (`Kind::Detection`) — `DetectionFinding` records produced by `DetectionEngine::process_event_with_cert` or `report_spoofed_broker_event`, representing security anomalies.

Both kinds are funneled through `dispatch_record`, which applies the CLI-selected output format:
- **OCSF JSON** — the `OcsfEvent` is serialized directly via `serde_json` (leveraging the `Serialize` derives and the `#[serde(untagged)]` enum).
- **CEF** — the `OcsfEvent` is passed to `format_cef` to produce the single-line CEF string.

The normalized records are then fanned out to the active sinks (Syslog, Kafka, HTTP webhook) through their respective channels.

## 6. Design Considerations

- **OCSF as the canonical model.** All structured data lives in `ocsf.rs`. CEF is a pure serialization target, which keeps a single source of truth and avoids divergent field definitions between the two output formats.
- **Deterministic CEF output.** The `BTreeMap` guarantees stable key ordering, making CEF records reproducible and easier to diff, log, and parse downstream.
- **Selective serialization.** Optional OCSF fields use `#[serde(skip_serializing_if = "Option::is_none")]`, keeping JSON output compact by omitting absent values (e.g., a missing certificate or source IP).
- **Robust escaping.** The two-context escaping (header vs. extension) with backslash-first ordering and control-character stripping ensures that arbitrary field values (including certificate thumbprints, cipher names, and free-text finding descriptions) cannot break the single-line CEF structure.
- **Uniform accessors.** The `OcsfEvent` accessor methods (`class_id`, `event_name`, `severity_id`, `time`, `severity`, `principal`) let the dispatch and formatting layers treat all three event variants uniformly, reducing pattern-matching boilerplate.
- **Severity semantics.** Activity events use the informational baseline (`severity_id: 1`), while detection findings use the elevated scale (`3: Medium` through `6: Fatal`), reflecting that findings are inherently security-relevant.

## 7. Summary

The Event Normalization Domain provides the bridge between the sensor's internal security observations and the standardized formats expected by downstream SIEM platforms. `ocsf.rs` defines a clean, serde-driven OCSF data model with three event variants (Network Activity 4001, API Activity 6003, Detection Finding 2004) and a set of unified accessor methods. `cef.rs` implements the ArcSight CEF serialization, with context-specific escaping, a deterministic `BTreeMap`-based extension layout, and variant-specific field mapping. Together, they ensure that every normalized record is both structurally standard (OCSF) and directly ingestible by major SIEM products (CEF), with the output format selected at dispatch time.