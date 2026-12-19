# System Configuration Domain

## 1. Overview

The **System Configuration Domain** is the entry point and control plane of the `opendxl-siem-sensor`. It is responsible for two distinct but complementary tasks:

1. **Command-line interpretation** (`cli.rs`) — resolving how the operator wants the sensor to behave: which configuration file to use, which output format to emit, which record kinds to write, and whether to suppress progress output.
2. **Configuration loading and validation** (`config.rs`) — reading the `dxlclient.config` INI file, resolving certificate paths, parsing broker definitions, and extracting detection-tuning and sink parameters into a single, immutable `DxlConfig` value that every downstream domain consumes.

The domain is deliberately dependency-light. The CLI is parsed **by hand** (no `clap`/`structopt`), and the configuration is parsed with the `ini` crate. This keeps the sensor a single, auditable binary — an explicit design choice for a tool that sits on a security fabric.

The two modules form a strict precedence chain:

```
-c/--config flag  >  positional CONFIG argument  >  DXL_CONFIG environment variable
```

The resolved path is then handed to `DxlConfig::load`, which produces the `DxlConfig` struct consumed by the Ingestion, Detection, and Distribution domains.

## 2. Domain Structure

```mermaid
flowchart TB
    subgraph CFG["System Configuration Domain"]
        CLI["cli.rs<br/>Cli::from_env / parse<br/>Format, Only, Kind, ParseOutcome"]
        CONF["config.rs<br/>DxlConfig::load<br/>Broker, section_ci, get_ci"]
        CLI -->|"resolved config path"| CONF
    end

    subgraph DOWN["Downstream Consumers"]
        MQTT["mqtt.rs<br/>build_mqtt_options"]
        ENG["detections.rs<br/>DetectionEngine"]
        SINKS["syslog.rs / kafka.rs / http.rs"]
    end

    CONF -->|"brokers, TLS, client_id"| MQTT
    CONF -->|"thumbprints, topics, TTL"| ENG
    CONF -->|"sink endpoints"| SINKS
```

## 3. Command-Line Interface (`cli.rs`)

### 3.1 Design Intent

The module header states the operating model explicitly: the sensor "follows a DXL fabric the way `tail -f` follows a file: one record per line on stdout, forever, until interrupted." Records go to **stdout**; all diagnostics (progress, warnings, connection trouble) go to **stderr**, so the record stream survives a pipe. The usage constant captures this contract:

```rust
// cli.rs L18-L19
pub const USAGE: &str = "\
opendxl-siem-sensor - follow a DXL fabric and write normalised records
```

The full `USAGE` text documents the supported options and the stdout/stderr split, and notes that log verbosity follows `RUST_LOG` (via `env_logger`) while `--quiet` raises the floor to warnings.

### 3.2 Core Types

The CLI surface is expressed through four small, `Copy`-able enums and one struct:

```rust
// cli.rs L48-L52
pub enum Format {
    Cef,
    Json,
    Plain,
}

// cli.rs L55-L59
pub enum Only {
    All,
    Events,
    Detections,
}

// cli.rs L63-L66
pub enum Kind {
    Event,
    Detection,
}

// cli.rs L69-L74
pub struct Cli {
    pub config: Option<String>,
    pub format: Format,
    pub only: Only,
    pub quiet: bool,
}
```

- **`Format`** selects the serialization of each record: `Cef` (ArcSight CEF, one line per record), `Json` (OCSF as single-line JSON, suitable for `jq`), or `Plain` (human-readable: time, severity, event, who).
- **`Only`** filters which record kinds are written: `All`, `Events`, or `Detections`.
- **`Kind`** labels what produced a record (`Event` vs. `Detection`); `Only` filters on this.
- **`Cli`** is the resolved result: an optional config path, the chosen format, the chosen record filter, and a quiet flag.

`Cli` implements `Default` with `config: None`, `format: Format::Cef`, `only: Only::All`, and `quiet: false` — i.e. CEF output of all records is the baseline behavior.

### 3.3 Parse Outcome

Parsing can terminate for three reasons, modeled as a single enum rather than a `Result` error type, because help and version are *not* failures:

```rust
// cli.rs L90-L94
pub enum ParseOutcome {
    Help,
    Version,
    Error(String),
}
```

`ParseOutcome` implements `Display`: `Help` renders the full `USAGE` text, `Version` renders `opendxl-siem-sensor {version}` (version read from `CARGO_PKG_VERSION`), and `Error(message)` renders the message. The caller prints the outcome and exits `0` for `Help`/`Version`, non-zero for `Error`.

### 3.4 Parsing Entry Points

```rust
// cli.rs L111
pub fn from_env() -> Result<Self, ParseOutcome>

// cli.rs L115-L118
pub fn parse<I, S>(args: I) -> Result<Self, ParseOutcome>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
```

- `from_env` is the production entry point; it delegates to `parse(std::env::args().skip(1))`.
- `parse` is generic over any iterator of string-like items, which makes it directly unit-testable without touching the process environment.

### 3.5 Flag Handling and Precedence

`parse` walks the argument iterator and handles:

- `-h` / `--help` → `ParseOutcome::Help`
- `-V` / `--version` → `ParseOutcome::Version`
- `-q` / `--quiet` → sets `quiet = true`
- `-c` / `--config <FILE>` → sets `config`
- `-f` / `--format <FMT>` → sets `format` (validated by `parse_format`)
- `-o` / `--only <WHAT>` → sets `only` (validated by `parse_only`)
- `--flag=value` long-form syntax (e.g. `--config=file`, `--format=json`, `--only=events`)
- A single positional argument, captured as the config path
- Any other `-x` token → `ParseOutcome::Error("unknown option: ...")`
- A second positional argument → `ParseOutcome::Error("unexpected extra argument: ...")`

The value-taking flags use a helper that errors if the flag is not followed by a value (`"{flag} needs a value"`).

**Config precedence** is resolved in one place, at the end of `parse`:

```rust
// cli.rs (end of parse)
if cli.config.is_none() {
    cli.config = positional.or_else(|| std::env::var("DXL_CONFIG").ok());
}
```

This encodes the documented order: the `-c`/`--config` flag wins over the positional argument, which wins over the `DXL_CONFIG` environment variable. Reading the environment variable here (rather than in `main`) keeps the precedence logic in a single, testable location.

### 3.6 Record Filtering

The `wants` method is the single gate the dispatch layer uses to decide whether a record of a given kind should be written:

```rust
// cli.rs L162
pub fn wants(&self, kind: Kind) -> bool
```

It returns `true` when the `(Only, Kind)` pair matches `(Only::All, _)`, `(Only::Events, Kind::Event)`, or `(Only::Detections, Kind::Detection)`. This is how the two-tier output (fabric events vs. detection findings) is selectively suppressed at the CLI level.

## 4. Configuration Loader (`config.rs`)

### 4.1 The `DxlConfig` Struct

`DxlConfig` is the single, immutable value that carries all operational parameters from the INI file into the rest of the system. Its fields group into four logical clusters:

```rust
// config.rs L5-L22
pub struct DxlConfig {
    pub broker_cert_chain: String,
    pub cert_file: String,
    pub private_key: String,
    pub client_id: String,
    pub tls_min_version: String,
    pub verify_hostname: bool,
    pub tls_ciphers: Option<String>,
    pub brokers: Vec<Broker>,
    pub syslog_host: Option<String>,
    pub syslog_port: Option<u16>,
    pub syslog_protocol: Option<String>,
    pub service_ttl_grace_period_mins: u32,
    pub allowed_thumbprints: Vec<String>,
    pub sensitive_topics: Vec<String>,
    pub webhook_url: Option<String>,
    pub kafka_brokers: Option<String>,
    pub kafka_topic: Option<String>,
}
```

| Cluster | Fields | Purpose |
|---------|--------|---------|
| **TLS / Identity** | `broker_cert_chain`, `cert_file`, `private_key`, `client_id`, `tls_min_version`, `verify_hostname`, `tls_ciphers` | Certificate paths, client identity, and TLS policy for the MQTT connection |
| **Brokers** | `brokers: Vec<Broker>` | Ordered list of candidate broker endpoints for failover |
| **Detection tuning** | `service_ttl_grace_period_mins`, `allowed_thumbprints`, `sensitive_topics` | Parameters consumed by the `DetectionEngine` |
| **Sinks** | `syslog_host`, `syslog_port`, `syslog_protocol`, `webhook_url`, `kafka_brokers`, `kafka_topic` | Endpoints for the Syslog, HTTP webhook, and Kafka distribution sinks |

`DxlConfig` implements `Default` with safe baseline values: `tls_min_version: "1.2"`, `verify_hostname: false`, `service_ttl_grace_period_mins: 5`, and empty/`None` for all optional fields. The `verify_hostname: false` default is intentional — broker certificates on real fabrics frequently carry no matching Subject Alternative Name, so hostname verification is off unless the operator explicitly enables it.

### 4.2 The `Broker` Struct

Each broker endpoint is a four-field value:

```rust
// config.rs L50-L55
pub struct Broker {
    pub id: String,
    pub port: u16,
    pub host: String,
    pub ip: String,
}
```

`host` and `ip` are kept separate so that the Ingestion domain can choose which to connect to (and which to verify) based on `verify_hostname`. `id` is the logical broker identifier, which may be empty for anonymous entries.

### 4.3 Case-Insensitive INI Access

The loader tolerates the mixed-case conventions found in real `dxlclient.config` files (e.g. `BrokerCertChain` vs. `brokercertchain`) through two helpers:

```rust
// config.rs
fn section_ci<'a>(conf: &'a Ini, name: &str) -> Option<&'a ini::Properties>
fn get_ci<'a>(props: &'a ini::Properties, key: &str) -> Option<&'a str>
```

`section_ci` first tries an exact section match, then falls back to a case-insensitive scan of all sections. `get_ci` does the same for keys within a section. A `parse_bool` helper normalizes boolean values, accepting `true`, `1`, `yes`, and `on` (case-insensitive, trimmed).

### 4.4 The `load` Function

```rust
// config.rs L151
pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>>
```

`load` is the sole public entry point. It performs the following steps in order:

1. **Parse the INI file** with `Ini::load_from_file(&path)`.
2. **Resolve relative paths.** A closure `resolve_path` is built from the config file's parent directory: absolute paths are returned as-is; relative paths are joined against the config file's directory. This means certificate paths in the INI are interpreted relative to the config file's location, not the process working directory.
3. **Read the required `[Certs]` section.** `BrokerCertChain`, `CertFile`, and `PrivateKey` are all mandatory; a missing section or key returns an error (`"Missing [Certs] section"`, `"Missing BrokerCertChain"`, etc.). All three paths are resolved via `resolve_path`.
4. **Read the optional `[General]` section:**
   - `ClientId` — trimmed; if absent or empty, a random UUID is generated and wrapped in braces: `format!("{{{}}}", uuid::Uuid::new_v4().to_string().to_lowercase())`. This guarantees a unique client identity within the fabric even when the operator omits it.
   - `TlsMinVersion` — defaults to `"1.2"`.
   - `VerifyHostname` — parsed as a boolean, defaults to `false`.
   - `TlsCiphers` — optional; if present, a debug log notes that rustls uses its built-in PFS cipher suites (the value is recorded but rustls does not consume an arbitrary cipher list).
5. **Read the required `[Brokers]` section.** Each property value is parsed by `parse_broker_line`; entries that fail to parse are silently skipped.
6. **Read the optional `[Syslog]` section** — `Host`, `Port` (parsed to `u16`), `Protocol`.
7. **Read the optional `[Detections]` section:**
   - `ServiceTtlGracePeriodMins` — parsed to `u32`, defaults to `5`.
   - `AllowedThumbprints` — a comma-separated list; each entry is trimmed, has all colons removed, and is lowercased, then empty entries are filtered out.
   - `SensitiveTopics` — a comma-separated list of topic strings, trimmed and filtered for emptiness.
8. **Read the optional `[Webhook]` section** — `Url`.
9. **Read the optional `[Kafka]` section** — `Brokers` and `Topic`.
10. **Assemble and return** the `DxlConfig` value.

### 4.5 Broker Line Parsing

`parse_broker_line` accepts semicolon-separated strings of 2, 3, or 4+ parts, accommodating the several formats found in the wild:

```rust
// config.rs
fn parse_broker_line(value: &str) -> Option<Broker>
```

| Part count | Interpretation | Resulting `Broker` |
|------------|----------------|--------------------|
| **2** | `port;host` | `id = ""`, `port`, `host`, `ip = host` |
| **3** | `port;host;ip` **or** `id;port;host` | Disambiguated by whether the first part parses as `u16`. If it does: `id = ""`, `port`, `host`, `ip` (falls back to `host` if empty). Otherwise: `id`, `port`, `host`, `ip = host`. |
| **≥ 4** | `id;port;host;ip` | `id`, `port` (defaults to `8883` if unparseable), `host`, `ip` (falls back to `host` if empty). Returns `None` only if both `host` and `ip` are empty. |

This lenient parsing is what allows the loader to ingest broker definitions copied from heterogeneous sources (including the Python-style lowercase, space-padded entries covered by the test suite).

### 4.6 Data Normalization

Two normalization rules are applied at load time so that downstream comparison is exact:

- **Certificate thumbprints** (`allowed_thumbprints`): colons are stripped and the string is lowercased. This makes `5A:75:2E:...` and `5a752e...` compare equal in the detection engine.
- **Client ID**: when absent, a fresh random UUID is generated, ensuring the sensor never connects with an empty or colliding identity.

## 5. Configuration Flow

```mermaid
flowchart TD
    A["Start"] --> B{"Config path provided?"}
    B -->|"Yes"| C["Read INI file"]
    B -->|"No"| D["Error: Missing path"]
    C --> E["Parse INI (case-insensitive)"]
    E --> F{"Required sections present?"}
    F -->|"No"| G["Error: Missing [Certs] or [Brokers]"]
    F -->|"Yes"| H["Extract TLS settings<br/>(resolve cert paths)"]
    H --> I["Parse brokers<br/>(2/3/4-part lines)"]
    I --> J["Parse optional sections<br/>(General, Syslog, Detections, Webhook, Kafka)"]
    J --> K["Normalize thumbprints<br/>(strip colons, lowercase)"]
    K --> L{"Client ID present?"}
    L -->|"No"| M["Generate random UUID"]
    L -->|"Yes"| N["Use provided ID"]
    M --> O["Return DxlConfig"]
    N --> O
```

## 6. Interaction with Other Domains

The System Configuration Domain is the **sole producer** of the `DxlConfig` value and the **sole consumer** of operator intent. It has no runtime dependencies on the other domains; it is consumed by them:

| Consumer | Config fields used | Effect |
|----------|--------------------|--------|
| `mqtt.rs` (`build_mqtt_options`) | `broker_cert_chain`, `cert_file`, `private_key`, `client_id`, `tls_min_version`, `verify_hostname`, `brokers` | Builds the TLS transport, protocol version, and client authentication for the `rumqttc` `AsyncClient`; drives broker failover |
| `tls.rs` (`NoHostnameVerifier`) | `verify_hostname` | Selects between standard and custom hostname verification |
| `detections.rs` (`DetectionEngine`) | `allowed_thumbprints`, `sensitive_topics`, `service_ttl_grace_period_mins` | Seeds the certificate allowlist, the sensitive-topic watchlist, and the TTL grace period for service-hijack detection |
| `syslog.rs` (`start_syslog_sender`) | `syslog_host`, `syslog_port`, `syslog_protocol` | Enables the Syslog sink only when `syslog_host` is present |
| `http.rs` (`start_http_sender`) | `webhook_url` | Enables the HTTP webhook sink only when `webhook_url` is present |
| `kafka.rs` (`start_kafka_sender`) | `kafka_brokers`, `kafka_topic` | Enables the Kafka sink only when both are present (and the `rdkafka` cargo feature is compiled in) |
| `main.rs` (dispatch) | `Cli.format`, `Cli.only`, `Cli.quiet` | Selects the output serialization (CEF vs. OCSF JSON vs. plain), filters record kinds via `Cli::wants`, and controls stderr verbosity |

The configuration-driven sink pattern is important: each sink's `start_*_sender` returns a sender handle **only when its config fields are present**, so any subset of sinks can be active without code changes.

## 7. Key Design Properties

- **Single source of truth.** All operational parameters flow through one `DxlConfig` value, produced once at startup. No module re-reads the INI file or the environment at runtime.
- **Fail-fast validation.** The two required sections (`[Certs]`, `[Brokers]`) and their mandatory keys are validated at load time; a misconfigured file fails before any network activity begins.
- **Path resolution relative to the config file.** Certificate paths are resolved against the config file's directory, so the sensor behaves identically regardless of the working directory it is launched from.
- **Tolerant parsing, strict semantics.** INI keys and sections are matched case-insensitively, and broker lines accept multiple formats, but the resulting `DxlConfig` is fully normalized (thumbprints lowercased and de-colonized, client ID guaranteed non-empty).
- **Minimal dependencies.** The CLI is hand-parsed and the config is parsed with `ini`, keeping the sensor a single auditable binary — a deliberate choice for a tool deployed on a security fabric.
- **Testable without the environment.** `Cli::parse` is generic over any string iterator, and `DxlConfig::load` accepts any `AsRef<Path>`, so both are exercised by the unit tests using temporary files and in-memory argument lists.

## 8. Reference: Supported CLI Flags

| Flag | Long form | Value | Default | Description |
|------|-----------|-------|---------|-------------|
| `-c` | `--config` | `<FILE>` | — (positional or `DXL_CONFIG`) | Client configuration file |
| `-f` | `--format` | `<FMT>` | `cef` | Output format: `cef`, `json`, `plain` |
| `-o` | `--only` | `<WHAT>` | `all` | Record filter: `all`, `events`, `detections` |
| `-q` | `--quiet` | — | off | Suppress progress on stderr (errors still appear) |
| `-h` | `--help` | — | — | Print usage and exit 0 |
| `-V` | `--version` | — | — | Print version and exit 0 |

## 9. Reference: INI Configuration Sections

| Section | Required | Keys | Notes |
|---------|----------|------|-------|
| `[Certs]` | **Yes** | `BrokerCertChain`, `CertFile`, `PrivateKey` | All three mandatory; paths resolved relative to the config file |
| `[Brokers]` | **Yes** | one key per broker, value = `id;port;host;ip` (2/3/4-part forms) | Unparseable lines are skipped |
| `[General]` | No | `ClientId`, `TlsMinVersion`, `VerifyHostname`, `TlsCiphers` | `ClientId` defaults to a random UUID; `TlsMinVersion` defaults to `1.2`; `VerifyHostname` defaults to `false` |
| `[Syslog]` | No | `Host`, `Port`, `Protocol` | Sink enabled only when `Host` is present |
| `[Detections]` | No | `ServiceTtlGracePeriodMins`, `AllowedThumbprints`, `SensitiveTopics` | `ServiceTtlGracePeriodMins` defaults to `5`; thumbprints normalized |
| `[Webhook]` | No | `Url` | Sink enabled only when `Url` is present |
| `[Kafka]` | No | `Brokers`, `Topic` | Sink enabled only when both are present (and `rdkafka` feature compiled) |

This completes the System Configuration Domain: a small, dependency-light, fail-fast control plane that resolves operator intent and fabric configuration into a single immutable value consumed by every downstream domain.