# Event Ingestion Domain

## 1. Overview

The Event Ingestion Domain is the front door of the `opendxl-siem-sensor`. It is responsible for receiving raw, binary DXL protocol messages from the OpenDXL fabric over a secure MQTT channel, decoding them into a structured, in-memory representation, and handing that representation to the downstream security detection pipeline.

The domain is deliberately passive: the sensor subscribes to fabric topics but never publishes, mutates state, or acts as a broker. Its only job is to faithfully ingest what the fabric emits and to surface the cryptographic and protocol-level facts (source client, source broker, tenant GUIDs, error codes) that the detection engine later uses to identify spoofed brokers, unknown certificates, and legacy ciphers.

The domain is composed of three cooperating modules:

| Module | File | Responsibility |
|--------|------|----------------|
| DXL Protocol Parser | [`src/dxl.rs`](../../../../src/dxl.rs) | Decode/encode binary MessagePack DXL messages into `DxlMessage` |
| MQTT Client Builder | [`src/mqtt.rs`](../../../../src/mqtt.rs) | Build a TLS-secured `MqttOptions` for the broker connection |
| TLS Verifier | [`src/tls.rs`](../../../../src/tls.rs) | Provide a hostname-ignoring certificate verifier for flexible broker deployment |

Together these modules implement the "receive → parse → hand off" contract that the rest of the sensor (detection, normalization, sink dispatch) depends on.

## 2. Domain Boundaries

### 2.1 Included Components
- **MQTT Client with TLS support** — establishes and maintains the subscriber connection to the OpenDXL broker.
- **DXL Protocol Parser (MessagePack)** — converts the binary wire format into a typed `DxlMessage`.
- **Flexible TLS verification** — optional hostname verification bypass for brokers whose certificate does not match the DNS name.

### 2.2 Excluded Components
- The OpenDXL Broker implementation itself.
- Endpoint security agents (e.g., Trellix EPO) that generate the events.
- The SIEM correlation engine and downstream sinks (Syslog, Kafka, HTTP), which belong to the distribution domain.
- Certificate Authority (CA) management.

The ingestion domain consumes the broker's published packets and produces a stream of `DxlMessage` values. It does not interpret the semantic content of the payload; that is the responsibility of the detection domain.

## 3. Core Data Model: `DxlMessage`

The central artifact of the ingestion domain is the `DxlMessage` struct, defined in [`src/dxl.rs`](../../../../src/dxl.rs). It is a faithful, version-aware mirror of the DXL wire format.

```rust
// src/dxl.rs
L7:  pub struct DxlMessage {
L8:      pub version: u8,
L9:      pub message_type: u8,
L10:     pub message_id: String,
L11:     pub source_client_id: String,
L12:     pub source_broker_id: String,
L13:     pub broker_ids: Vec<String>,
L14:     pub client_ids: Vec<String>,
L15:     pub payload: Vec<u8>,
L16:
L17:     // Request (0)
L18:     pub reply_to_topic: Option<String>,
L19:     pub service_id: Option<String>,
L20:
L21:     // Response (1) / Error (3)
L22:     pub request_message_id: Option<String>,
L23:     pub error_code: Option<i32>,
L24:     pub error_message: Option<String>,
...
```

The struct is annotated with `#[derive(Debug, PartialEq, Clone)]`, which makes it safe to log, compare in tests, and pass by value across the asynchronous pipeline.

### 3.1 Field Semantics

The fields are grouped by the protocol element they represent:

- **Envelope / routing fields** (always present):
  - `version` (`u8`) — the DXL protocol version; drives which optional sections are present.
  - `message_type` (`u8`) — one of the four message types (see §3.2).
  - `message_id` — unique identifier for the message.
  - `source_client_id` — the client that originated the message; a key input for spoofed-broker detection.
  - `source_broker_id` — the broker that forwarded the message.
  - `broker_ids` — the list of brokers in the routing path.
  - `client_ids` — the list of clients in the routing path.
  - `payload` (`Vec<u8>`) — the raw, opaque message body. The ingestion domain does not decode it.

- **Request-specific fields** (`message_type == 0`):
  - `reply_to_topic` — the topic the responder should publish to.
  - `service_id` — the service being invoked.

- **Response / Error-specific fields** (`message_type == 1` or `3`):
  - `request_message_id` — the id of the request this message answers.
  - `error_code` (`Option<i32>`) — present only for Error messages.
  - `error_message` — human-readable error text.

- **Version-gated fields**:
  - `other_fields` (`HashMap<String, String>`) — present for `version >= 1`; an arbitrary key-value extension block.
  - `source_tenant_guid` (`Option<String>`) and `destination_tenant_guids` (`Vec<String>`) — present for `version >= 2`; multi-tenant routing metadata.
  - `source_client_instance_id` (`Option<String>`) — present for `version >= 3`; distinguishes multiple instances of the same client.

### 3.2 Message Type Constants

The four message types are exposed as module-level constants in [`src/dxl.rs`](../../../../src/dxl.rs):

```rust
// src/dxl.rs
L38: pub const MESSAGE_TYPE_REQUEST: u8 = 0;
L39: #[allow(dead_code)]
L40: pub const MESSAGE_TYPE_RESPONSE: u8 = 1;
L41: #[allow(dead_code)]
L42: pub const MESSAGE_TYPE_EVENT: u8 = 2;
L43: #[allow(dead_code)]
L44: pub const MESSAGE_TYPE_ERROR: u8 = 3;
```

| Constant | Value | Meaning |
|----------|-------|---------|
| `MESSAGE_TYPE_REQUEST` | `0` | A client-to-service request. |
| `MESSAGE_TYPE_RESPONSE` | `1` | A service response to a request. |
| `MESSAGE_TYPE_EVENT` | `2` | An asynchronous, fire-and-forget event. This is the dominant type in a security fabric and the primary input to the detection engine. |
| `MESSAGE_TYPE_ERROR` | `3` | An error reply carrying a code and message. |

## 4. DXL Protocol Parsing

### 4.1 Entry Point

Parsing is performed by `parse_dxl_message`, which takes a raw byte slice and returns a `DxlMessage`:

```rust
// src/dxl.rs
L100: pub fn parse_dxl_message(raw: &[u8]) -> Result<DxlMessage, Box<dyn std::error::Error>>
```

The function operates over a `std::io::Cursor` wrapping the input, reading fields in the exact order the DXL wire format specifies. It is built on the `rmp` (Rust MessagePack) crate for marker and integer decoding, combined with small hand-rolled helpers for strings, binary blobs, and string arrays.

### 4.2 Parsing Sequence

The parser reads the message in a fixed, version-aware sequence:

1. **Header** — `version` and `message_type` are read as MessagePack integers.
2. **Common envelope** — `message_id`, `source_client_id`, `source_broker_id`, `broker_ids`, `client_ids`, and `payload` are read unconditionally.
3. **Type-specific branch** — the parser branches on `message_type`:
   - `MESSAGE_TYPE_REQUEST` (0): reads `reply_to_topic` and `service_id`.
   - `MESSAGE_TYPE_RESPONSE` (1): reads `request_message_id` and `service_id`.
   - `MESSAGE_TYPE_ERROR` (3): reads `request_message_id`, `service_id`, the error code, and `error_message`.
   - `MESSAGE_TYPE_EVENT` (2): reads no additional fields.
   - Any other value produces the error `"Unknown DXL message type: {message_type}"`.
4. **Version-gated sections**:
   - `version >= 1`: reads `other_fields` as a flat key-value array.
   - `version >= 2`: reads `source_tenant_guid` and `destination_tenant_guids`.
   - `version >= 3`: reads `source_client_instance_id`.

### 4.3 Error Code Handling (Signed/Unsigned Conversion)

A notable robustness detail is the handling of the Error message code. Different language clients pack the same fabric error code with different MessagePack integer encodings. The parser reads the code as a 64-bit integer and then normalizes it:

```rust
// src/dxl.rs (within parse_dxl_message, MESSAGE_TYPE_ERROR branch)
let raw_code: i64 = decode::read_int(&mut cursor)?;
if !(i32::MIN as i64..=u32::MAX as i64).contains(&raw_code) {
    return Err(format!("Error code out of 32-bit range: {}", raw_code).into());
}
error_code = Some(raw_code as u32 as i32);
```

The accompanying source comment explains the rationale: Python and JavaScript clients pack fabric error codes such as `0x80000001` (`FABRICSERVICEUNAVAILABLE`) as an unsigned `uint32` (`0xce 80 00 00 01 = 2147483649`), whereas the C++ broker and Java client pack them as a signed `int32` (`0xd2 80 00 00 01 = -2147483647`). By reading into `i64`, validating the range, and reinterpreting through `u32`, the parser yields a consistent `i32` regardless of which client produced the message.

### 4.4 `other_fields` Key-Value Array

For `version >= 1`, the `other_fields` extension block is encoded as a flat array of alternating keys and values. The parser walks the array, pairing each key with the following value:

```rust
// src/dxl.rs (within parse_dxl_message, version >= 1 branch)
let len = decode::read_array_len(&mut cursor)?;
let mut key = None;
for _ in 0..len {
    let val = read_string(&mut cursor)?;
    if let Some(k) = key.take() {
        other_fields.insert(k, val);
    } else {
        key = Some(val);
    }
}
if let Some(k) = key {
    log::warn!(
        "other_fields array had an odd length, ignoring trailing key: {}",
        k
    );
}
```

If the array has an odd length, the trailing unpaired key is logged as a warning and discarded rather than causing a hard failure — a defensive choice that keeps the ingestion loop resilient to malformed but otherwise recoverable messages.

### 4.5 Low-Level Read Helpers

The parser relies on a small set of private helpers that enforce strict, length-checked reads:

- `read_u8`, `read_u16`, `read_u32` — fixed-width big-endian integer reads.
- `read_str_or_bin` — reads either a MessagePack string or binary marker, dispatching on the marker type (`FixStr`, `Str8/16/32`, `Bin8/16/32`) and reading exactly the declared number of bytes. It returns an `UnexpectedEof` error if fewer bytes are available than declared.
- `read_string` — wraps `read_str_or_bin` and converts the bytes to a UTF-8 `String`.
- `read_string_array` — reads a MessagePack array of strings.

These helpers guarantee that a truncated or malformed packet fails fast with a descriptive error instead of silently producing a partially populated `DxlMessage`.

## 5. DXL Protocol Encoding

The inverse operation is provided by `encode_dxl_message`:

```rust
// src/dxl.rs
L229: pub fn encode_dxl_message(msg: &DxlMessage) -> Result<Vec<u8>, Box<dyn std::error::Error>>
```

This function serializes a `DxlMessage` back into the binary wire format. A key design property is **deterministic output for `other_fields`**: because `other_fields` is a `HashMap`, iteration order is nondeterministic. The encoder sorts the keys before writing them, so that encoding the same logical message always produces the same byte sequence. This determinism is important for byte-level tests and for any downstream consumer that relies on stable serialization.

The encoder mirrors the parser's version-gating: it writes the type-specific fields only for the relevant `message_type`, and writes the `other_fields`, tenant GUID, and client instance ID sections only when the corresponding `version` threshold is met.

## 6. MQTT Transport Layer

The ingestion domain receives its raw bytes over MQTT. The connection is built by `build_mqtt_options` in [`src/mqtt.rs`](../../../../src/mqtt.rs), which assembles a fully TLS-secured `MqttOptions` for the `rumqttc` client:

```rust
// src/mqtt.rs
L98: pub fn build_mqtt_options(
L99:     client_id: &str,
L100:    host: &str,
L101:    port: u16,
...
```

The full signature is:

```rust
pub fn build_mqtt_options(
    client_id: &str,
    host: &str,
    port: u16,
    ca_cert_path: &str,
    client_cert_path: &str,
    client_key_path: &str,
    verify_hostname: bool,
    tls_min_version: &str,
) -> Result<MqttOptions, TlsSetupError>
```

### 6.1 Construction Steps

`build_mqtt_options` performs the following steps in order:

1. **Resolve protocol versions** — calls `protocol_versions(tls_min_version)` to obtain the allowed TLS versions.
2. **Build the trust store** — creates an empty `RootCertStore` and populates it with the CA certificates loaded from `ca_cert_path`.
3. **Load client credentials** — loads the client certificate chain from `client_cert_path` and the private key from `client_key_path`.
4. **Configure the client** — builds a `rustls::ClientConfig` with the resolved protocol versions, the root store, and the client authentication certificate and key.
5. **Optional hostname bypass** — if `verify_hostname` is `false`, it installs a `NoHostnameVerifier` (see §7) via the `dangerous()` API.
6. **Normalize the host** — trims whitespace and strips surrounding IPv6 brackets (`[...]`) from `host`.
7. **Assemble `MqttOptions`** — creates `MqttOptions::new(client_id, host, port)` and sets the transport to `Transport::tls_with_config(client_config.into())`.

### 6.2 TLS Protocol Version Selection

The allowed protocol versions are selected by `protocol_versions`, which maps a configuration string to a static array of `rustls::SupportedProtocolVersion`:

```rust
// src/mqtt.rs
L51: static TLS12_AND_13: &[&rustls::SupportedProtocolVersion] =
L52:     &[&rustls::version::TLS13, &rustls::version::TLS12];
L53: static TLS13_ONLY: &[&rustls::SupportedProtocolVersion] = &[&rustls::version::TLS13];
L54:
L55: pub fn protocol_versions(
L56:     tls_min_version: &str,
L57: ) -> Result<&'static [&'static rustls::SupportedProtocolVersion], TlsSetupError>
```

The accepted inputs (after trimming) are:

| Input | Resulting versions |
|-------|--------------------|
| `"1.2"`, `"TLSv1.2"`, `"tlsv1.2"` | `TLS12_AND_13` (TLS 1.3 and 1.2) |
| `"1.3"`, `"TLSv1.3"`, `"tlsv1.3"` | `TLS13_ONLY` (TLS 1.3 only) |
| anything else | `TlsSetupError::ProtocolVersion` |

This lets operators enforce a minimum TLS version per deployment while still preferring the strongest available protocol.

### 6.3 Certificate and Key Loading

Certificate and key material is loaded through `rustls::pki_types` PEM parsers:

```rust
// src/mqtt.rs
L71: pub fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, TlsSetupError>
L89: pub fn load_keys(path: &str) -> Result<PrivateKeyDer<'static>, TlsSetupError>
```

`load_certs` uses `CertificateDer::pem_file_iter` to read all PEM blocks in a file and explicitly rejects an empty result with the reason `"no certificate found in the file"`. This guard is intentional: an empty certificate file would otherwise parse cleanly and then fail much later, during the handshake, with an unrelated-looking error. `load_keys` uses `PrivateKeyDer::from_pem_file`.

The source notes that PEM parsing comes from `rustls-pki-types` (brought in by `rustls`) rather than the unmaintained `rustls-pemfile` crate (RUSTSEC-2025-0134).

### 6.4 Error Model: `TlsSetupError`

All TLS setup failures are funneled into a single, operator-friendly error enum:

```rust
// src/mqtt.rs
L16: pub enum TlsSetupError {
L17:     Certificates { path: String, reason: String },
L18:     PrivateKey { path: String, reason: String },
L19:     ClientAuth { reason: String },
L20:     Verifier { reason: String },
L21:     ProtocolVersion { version: String },
L22: }
```

| Variant | Trigger | Display message |
|---------|---------|-----------------|
| `Certificates` | CA or client certificate file cannot be read/parsed | `cannot read certificates from {path}: {reason}` |
| `PrivateKey` | Private key file cannot be read/parsed | `cannot read the private key from {path}: {reason}` |
| `ClientAuth` | The certificate/key pair is rejected by rustls | `the client certificate and key were rejected: {reason}` |
| `Verifier` | The certificate verifier cannot be built | `cannot build the certificate verifier: {reason}` |
| `ProtocolVersion` | Unrecognized `TlsMinVersion` value | `unsupported TlsMinVersion '{version}' (expected '1.2' or '1.3')` |

The design intent, stated in the module documentation, is that a sensor which stops because of a wrong path should name that path rather than print a backtrace — the operator reading the message is typically looking at a provisioning directory, not at the source code. The unit tests in `mqtt.rs` explicitly assert that each failure mode names the offending file path.

## 7. Flexible TLS Verification: `NoHostnameVerifier`

OpenDXL brokers are frequently deployed with certificates whose subject does not match the DNS name used to reach them (for example, a self-signed certificate or a certificate issued for an internal alias). To support such deployments without disabling chain validation entirely, the ingestion domain provides `NoHostnameVerifier` in [`src/tls.rs`](../../../../src/tls.rs):

```rust
// src/tls.rs
L10: pub struct NoHostnameVerifier {
L11:     pub inner: Arc<dyn ServerCertVerifier>,
L12:     pub roots: Arc<RootCertStore>,
L13: }
L16:     pub fn new(roots: Arc<RootCertStore>) -> Result<Self, Error>
```

### 7.1 Construction

`NoHostnameVerifier::new` wraps a standard `rustls::client::WebPkiServerVerifier` (built from the supplied root store) as its `inner`, and retains a clone of the `RootCertStore` as `roots`:

```rust
// src/tls.rs
pub fn new(roots: Arc<RootCertStore>) -> Result<Self, Error> {
    let inner = rustls::client::WebPkiServerVerifier::builder(roots.clone())
        .build()
        .map_err(|e| Error::General(e.to_string()))?;
    Ok(Self { inner, roots })
}
```

### 7.2 Verification Behavior

`NoHostnameVerifier` implements the `ServerCertVerifier` trait. Its `verify_server_cert` method:

1. Parses the end-entity certificate into a `webpki::EndEntityCert`.
2. Converts the trust anchors from the stored `RootCertStore` into `webpki::TrustAnchor` values.
3. Obtains the provider's signature verification algorithms from `rustls::crypto::aws_lc_rs::default_provider()`.
4. Calls `cert.verify_for_usage(...)` with `KeyUsage::server_auth()`, validating the full certificate chain against the trust anchors.
5. **Ignores the `_server_name` parameter**, which is the only difference from the standard verifier.

The `verify_tls12_signature`, `verify_tls13_signature`, and `supported_verify_schemes` methods delegate directly to the inner `WebPkiServerVerifier`.

The net effect is that the certificate chain is still fully validated (signature, expiry, key usage, trust anchor), but the DNS-name match is skipped. This is a targeted relaxation — it does not disable TLS security, it only removes the hostname constraint that is the common source of deployment friction.

### 7.3 Integration

`build_mqtt_options` installs this verifier only when `verify_hostname` is `false`:

```rust
// src/mqtt.rs (within build_mqtt_options)
if !verify_hostname {
    let verifier =
        NoHostnameVerifier::new(Arc::new(root_store)).map_err(|e| TlsSetupError::Verifier {
            reason: e.to_string(),
        })?;
    client_config
        .dangerous()
        .set_certificate_verifier(Arc::new(verifier));
}
```

When `verify_hostname` is `true`, the standard rustls verifier is used and the hostname must match the certificate.

## 8. Ingestion Data Flow

The following sequence diagram shows how the ingestion domain fits into the sensor's overall event loop. The ingestion domain is responsible for the steps from connection establishment through `DxlMessage` production; everything after the hand-off belongs to the detection and distribution domains.

```mermaid
sequenceDiagram
    participant Broker as "OpenDXL Broker"
    participant Mqtt as "MQTT Client (mqtt.rs)"
    participant Tls as "TLS Verifier (tls.rs)"
    participant Parser as "DXL Parser (dxl.rs)"
    participant Engine as "DetectionEngine"

    Broker->>Mqtt: "Publish (binary DXL packet)"
    Mqtt->>Tls: "Verify server certificate (chain only)"
    Tls-->>Mqtt: "ServerCertVerified"
    Mqtt->>Parser: "raw: &[u8]"
    Parser->>Parser: "parse_dxl_message(raw)"
    Parser-->>Mqtt: "DxlMessage"
    Mqtt->>Engine: "DxlMessage (hand-off)"
```

The ingestion domain's contract is therefore:

1. **Establish** a TLS-secured MQTT subscriber connection using `build_mqtt_options`.
2. **Receive** raw `Publish` packets from the broker.
3. **Parse** each packet with `parse_dxl_message` into a `DxlMessage`.
4. **Hand off** the `DxlMessage` to the detection engine, which performs spoofed-broker checks, certificate thumbprint validation, legacy-cipher detection, and service TTL tracking.

## 9. Design Characteristics

- **Passive and non-intrusive.** The sensor only subscribes; it never publishes or mutates fabric state. This makes it safe to deploy in production fabrics without disrupting existing endpoint security operations.
- **Version-aware and forward-compatible.** The parser reads optional sections only when the protocol `version` warrants them, so it can ingest messages from brokers and clients spanning DXL versions 0 through 3.
- **Defensive against malformed input.** Truncated packets, unknown message types, out-of-range error codes, and odd-length `other_fields` arrays all produce descriptive errors or warnings rather than panics or silent corruption.
- **Cross-language error-code normalization.** The signed/unsigned error-code handling ensures a consistent `i32` regardless of whether the message originated from a Python, JavaScript, C++, or Java client.
- **Deterministic serialization.** `encode_dxl_message` sorts `other_fields` keys, guaranteeing stable byte output for the same logical message.
- **Operator-friendly failure reporting.** `TlsSetupError` names the exact file path and reason for every TLS setup failure, so an operator can diagnose a provisioning problem without reading a stack trace.
- **Targeted TLS relaxation.** `NoHostnameVerifier` skips only the hostname check while preserving full chain validation, accommodating brokers with mismatched DNS names without weakening transport security.

## 10. Key Source References

| Concern | File | Symbol | Line |
|---------|------|--------|------|
| Message data model | [`src/dxl.rs`](../../../../src/dxl.rs) | `DxlMessage` | L7 |
| Message type constants | [`src/dxl.rs`](../../../../src/dxl.rs) | `MESSAGE_TYPE_REQUEST` … `MESSAGE_TYPE_ERROR` | L38–L44 |
| Parse entry point | [`src/dxl.rs`](../../../../src/dxl.rs) | `parse_dxl_message` | L100 |
| Encode entry point | [`src/dxl.rs`](../../../../src/dxl.rs) | `encode_dxl_message` | L229 |
| TLS setup error model | [`src/mqtt.rs`](../../../../src/mqtt.rs) | `TlsSetupError` | L16 |
| Protocol version selection | [`src/mqtt.rs`](../../../../src/mqtt.rs) | `protocol_versions` | L55 |
| Certificate loading | [`src/mqtt.rs`](../../../../src/mqtt.rs) | `load_certs` | L71 |
| Key loading | [`src/mqtt.rs`](../../../../src/mqtt.rs) | `load_keys` | L89 |
| MQTT options builder | [`src/mqtt.rs`](../../../../src/mqtt.rs) | `build_mqtt_options` | L98 |
| Hostname-ignoring verifier | [`src/tls.rs`](../../../../src/tls.rs) | `NoHostnameVerifier` | L10 |
| Verifier construction | [`src/tls.rs`](../../../../src/tls.rs) | `NoHostnameVerifier::new` | L16 |

These references constitute the complete, verbatim surface of the Event Ingestion Domain. The detection, normalization (OCSF/CEF), and sink-dispatch concerns that consume the `DxlMessage` produced here are documented in their respective domains.