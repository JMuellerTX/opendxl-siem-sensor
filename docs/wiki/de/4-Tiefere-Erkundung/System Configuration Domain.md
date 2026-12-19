# Systemkonfigurationsdomäne

## 1. Übersicht

Die **Systemkonfigurationsdomäne** ist der Einstiegspunkt und die Steuerungsfläche des `opendxl-siem-sensor`. Sie ist für zwei unterschiedliche, aber komplementäre Aufgaben zuständig:

1. **Interpretation der Befehlszeile** (`cli.rs`) — Bestimmung des gewünschten Verhaltens des Sensors durch den Operator: welche Konfigurationsdatei verwendet wird, welches Ausgabeformat ausgegeben wird, welche Arten von Datensätzen geschrieben werden und ob die Fortschrittsausgabe unterdrückt wird.
2. **Laden und Validieren der Konfiguration** (`config.rs`) — Einlesen der INI-Datei `dxlclient.config`, Auflösen von Zertifikatspfaden, Parsen von Broker-Definitionen und Extrahieren von Parametern für die Erkennungseinstellung und Sinks in einen einzelnen, unveränderlichen `DxlConfig`-Wert, den jede nachgelagerte Domäne verwendet.

Die Domäne ist bewusst mit geringen Abhängigkeiten ausgestattet. Die CLI wird **manuell** geparst (ohne `clap`/`structopt`), und die Konfiguration wird mit dem `ini`-Crate geparst. Dadurch bleibt der Sensor ein einzelnes, überprüfbares Binary — eine bewusste Designentscheidung für ein Tool, das auf einer Sicherheitsinfrastruktur läuft.

Die beiden Module bilden eine strenge Präzedenzkette:

```
-c/--config flag  >  positional CONFIG argument  >  DXL_CONFIG environment variable
```

Der aufgelöste Pfad wird anschließend an `DxlConfig::load` übergeben, das die `DxlConfig`-Struktur erzeugt, die von den Domänen Ingestion, Detection und Distribution verwendet wird.

## 2. Domain Structure

```mermaid
flowchart TB
    subgraph CFG["Systemkonfigurationsbereich"]
        CLI["cli.rs<br/>Cli::from_env / parse<br/>Format, Only, Kind, ParseOutcome"]
        CONF["config.rs<br/>DxlConfig::load<br/>Broker, section_ci, get_ci"]
        CLI -->|"aufgelöster Konfigurationspfad"| CONF
    end

    subgraph DOWN["Nachgelagerte Konsumenten"]
        MQTT["mqtt.rs<br/>build_mqtt_options"]
        ENG["detections.rs<br/>DetectionEngine"]
        SINKS["syslog.rs / kafka.rs / http.rs"]
    end

    CONF -->|"Broker, TLS, client_id"| MQTT
    CONF -->|"Fingerabdrücke, Themen, TTL"| ENG
    CONF -->|"Sink-Endpunkte"| SINKS
```

## 3. Kommandozeilenschnittstelle (`cli.rs`)

### 3.1 Designabsicht

Der Modulheader formuliert das Betriebsmodell ausdrücklich: Der Sensor „folgt einem DXL-Fabric auf dieselbe Weise, wie `tail -f` einer Datei folgt: ein Datensatz pro Zeile auf stdout, dauerhaft, bis unterbrochen.“ Datensätze werden auf **stdout** ausgegeben; alle Diagnosen (Fortschritt, Warnungen, Verbindungsprobleme) werden auf **stderr** ausgegeben, sodass der Datensatzstrom eine Pipe übersteht. Die Usage-Konstante erfasst diesen Vertrag:

```rust
// cli.rs L18-L19
pub const USAGE: &str = "\
opendxl-siem-sensor - follow a DXL fabric and write normalised records
```

Der vollständige `USAGE`-Text dokumentiert die unterstützten Optionen sowie die Trennung von stdout/stderr und weist darauf hin, dass die Protokollierungsstufe `RUST_LOG` (über `env_logger`) folgt, während `--quiet` die untere Grenze auf Warnungen anhebt.

### 3.2 Kern-Typen

Die CLI-Oberfläche wird durch vier kleine, `Copy`-fähige Enums und eine Struktur ausgedrückt:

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

- **`Format`** wählt die Serialisierung jedes Datensatzes: `Cef` (ArcSight CEF, eine Zeile pro Datensatz), `Json` (OCSF als einzeiliges JSON, geeignet für `jq`) oder `Plain` (menschenlesbar: Zeit, Schweregrad, Ereignis, Wer).
- **`Only`** filtert, welche Arten von Datensätzen geschrieben werden: `All`, `Events` oder `Detections`.
- **`Kind`** kennzeichnet, was einen Datensatz erzeugt hat (`Event` vs. `Detection`); `Only` filtert anhand dieses Feldes.
- **`Cli`** ist das aufgelöste Ergebnis: ein optionaler Konfigurationspfad, das gewählte Format, der gewählte Datensatzfilter und eine stille Option.

`Cli` implementiert `Default` mit `config: None`, `format: Format::Cef`, `only: Only::All` und `quiet: false` — d. h. die CEF-Ausgabe aller Datensätze ist das Standardverhalten.

### 3.3 Ergebnis der Analyse

Die Analyse kann aus drei Gründen beendet werden, die als ein einzelnes Enum modelliert sind, anstatt als `Result`-Fehlertyp, da Hilfe und Version keine Fehler darstellen:

```rust
// cli.rs L90-L94
pub enum ParseOutcome {
    Help,
    Version,
    Error(String),
}
```

`ParseOutcome` implementiert `Display`: `Help` rendert den vollständigen `USAGE`-Text, `Version` rendert `opendxl-siem-sensor {version}` (Version wird aus `CARGO_PKG_VERSION` gelesen) und `Error(message)` rendert die Meldung. Der Aufrufer gibt das Ergebnis aus und beendet sich mit `0` für `Help`/`Version` bzw. mit einem nicht-null-Wert für `Error`.

### 3.4 Parsing-Einstiegspunkte

```rust
// cli.rs L111
pub fn from_env() -> Result<Self, ParseOutcome>

// cli.rs L115-L118
pub fn parse<I, S>(args: I) -> Result<Self, ParseOutcome>
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
```

- `from_env` ist der Einstiegspunkt für die Produktion; es delegiert an `parse(std::env::args().skip(1))`.
- `parse` ist generisch über jeden Iterator von string-ähnlichen Elementen, was es direkt unit-testbar macht, ohne die Prozessumgebung zu berühren.

### 3.5 Flag-Verarbeitung und Priorität

`parse` durchläuft den Argument-Iterator und verarbeitet:

- `-h` / `--help` → `ParseOutcome::Help`
- `-V` / `--version` → `ParseOutcome::Version`
- `-q` / `--quiet` → setzt `quiet = true`
- `-c` / `--config <FILE>` → setzt `config`
- `-f` / `--format <FMT>` → setzt `format` (validiert durch `parse_format`)
- `-o` / `--only <WHAT>` → setzt `only` (validiert durch `parse_only`)
- `--flag=value` Langformat-Syntax (z. B. `--config=file`, `--format=json`, `--only=events`)
- Ein einzelnes positionales Argument, erfasst als Config-Pfad
- Jedes andere `-x`-Token → `ParseOutcome::Error("unknown option: ...")`
- Ein zweites positionales Argument → `ParseOutcome::Error("unexpected extra argument: ...")`

Die Flags, die einen Wert erwarten, verwenden eine Hilfsfunktion, die einen Fehler meldet, wenn dem Flag kein Wert folgt (`"{flag} needs a value"`).

**Config-Priorität** wird an einer Stelle aufgelöst, am Ende von `parse`:

```rust
// cli.rs (end of parse)
if cli.config.is_none() {
    cli.config = positional.or_else(|| std::env::var("DXL_CONFIG").ok());
}
```

Dies kodiert die dokumentierte Priorität: Der Flag `-c`/`--config` hat Vorrang vor dem Positional Argument, das wiederum Vorrang vor der Umgebungsvariable `DXL_CONFIG` hat. Das Lesen der Umgebungsvariable an dieser Stelle (anstatt in `main`) hält die Prioritätslogik an einem einzigen, testbaren Ort.

### 3.6 Record Filtering

Die Methode `wants` ist das einzige Gate, das die Dispatch-Schicht verwendet, um zu entscheiden, ob ein Record einer bestimmten Art geschrieben werden soll:

```rust
// cli.rs L162
pub fn wants(&self, kind: Kind) -> bool
```

Es gibt `true` zurück, wenn das `(Only, Kind)`-Paar mit `(Only::All, _)`, `(Only::Events, Kind::Event)` oder `(Only::Detections, Kind::Detection)` übereinstimmt. Auf diese Weise wird die zweistufige Ausgabe (Fabric-Events vs. Detection-Ergebnisse) auf CLI-Ebene selektiv unterdrückt.

## 4. Konfigurations-Loader (`config.rs`)

### 4.1 Die `DxlConfig`-Struktur

`DxlConfig` ist der einzige, unveränderliche Wert, der alle Betriebsparameter aus der INI-Datei in den restlichen Teil des Systems überträgt. Ihre Felder sind in vier logische Cluster gruppiert:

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

| Cluster | Felder | Zweck |
|---------|--------|---------|
| **TLS / Identität** | `broker_cert_chain`, `cert_file`, `private_key`, `client_id`, `tls_min_version`, `verify_hostname`, `tls_ciphers` | Zertifikatspfade, Client-Identität und TLS-Richtlinie für die MQTT-Verbindung |
| **Brokers** | `brokers: Vec<Broker>` | Geordnete Liste von Broker-Endpoints als Kandidaten für Failover |
| **Erkennungsanpassung** | `service_ttl_grace_period_mins`, `allowed_thumbprints`, `sensitive_topics` | Parameter, die vom `DetectionEngine` verarbeitet werden |
| **Sinks** | `syslog_host`, `syslog_port`, `syslog_protocol`, `webhook_url`, `kafka_brokers`, `kafka_topic` | Endpoints für die Syslog-, HTTP-Webhook- und Kafka-Verteilungs-Sinks |

`DxlConfig` implementiert `Default` mit sicheren Basisswerten: `tls_min_version: "1.2"`, `verify_hostname: false`, `service_ttl_grace_period_mins: 5` sowie leer/`None` für alle optionalen Felder. Der Standardwert `verify_hostname: false` ist absichtlich gewählt – Broker-Zertifikate in realen Fabrics tragen häufig keinen passenden Subject Alternative Name, daher ist die Hostname-Verifizierung deaktiviert, es sei denn, der Operator aktiviert sie explizit.

### 4.2 Die `Broker`-Struktur

Jeder Broker-Endpoint ist ein Wert mit vier Feldern:

```rust
// config.rs L50-L55
pub struct Broker {
    pub id: String,
    pub port: u16,
    pub host: String,
    pub ip: String,
}
```

`host` und `ip` werden getrennt gehalten, damit der Ingestion-Bereich anhand von `verify_hostname` auswählen kann, mit welchem Wert verbunden (und welcher verifiziert) werden soll. `id` ist die logische Broker-Kennung, die bei anonymen Einträgen leer sein kann.

### 4.3 Groß-/Kleinschreibung-unabhängiger INI-Zugriff

Der Loader toleriert die gemischten Groß-/Kleinschreibkonventionen, die in echten `dxlclient.config`-Dateien vorkommen (z. B. `BrokerCertChain` vs. `brokercertchain`), über zwei Hilfsfunktionen:

```rust
// config.rs
fn section_ci<'a>(conf: &'a Ini, name: &str) -> Option<&'a ini::Properties>
fn get_ci<'a>(props: &'a ini::Properties, key: &str) -> Option<&'a str>
```

`section_ci` versucht zunächst eine exakte Abschnittsübereinstimmung und fällt dann auf eine unterscheidungslose Suche über alle Abschnitte zurück. `get_ci` verhält sich innerhalb eines Abschnitts für Schlüssel auf dieselbe Weise. Der Hilfsbefehl `parse_bool` normalisiert boolesche Werte und akzeptiert `true`, `1`, `yes` und `on` (unterscheidungslos, mit entferntem Leerzeichen am Anfang und Ende).

### 4.4 Die Funktion `load`

```rust
// config.rs L151
pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, Box<dyn std::error::Error>>
```

`load` ist der einzige öffentliche Einstiegspunkt. Er führt die folgenden Schritte in der angegebenen Reihenfolge aus:

1. **INI-Datei parsen** mit `Ini::load_from_file(&path)`.
2. **Relative Pfade auflösen.** Eine Closure `resolve_path` wird aus dem übergeordneten Verzeichnis der Konfigurationsdatei erstellt: Absolute Pfade werden unverändert zurückgegeben; relative Pfade werden mit dem Verzeichnis der Konfigurationsdatei verbunden. Das bedeutet, dass Zertifikatspfade in der INI-Datei relativ zum Speicherort der Konfigurationsdatei interpretiert werden und nicht relativ zum Arbeitsverzeichnis des Prozesses.
3. **Erforderliche `[Certs]`-Sektion lesen.** `BrokerCertChain`, `CertFile` und `PrivateKey` sind alle obligatorisch; eine fehlende Sektion oder ein fehlender Schlüssel führt zu einem Fehler (`"Missing [Certs] section"`, `"Missing BrokerCertChain"` usw.). Alle drei Pfade werden über `resolve_path` aufgelöst.
4. **Optionale `[General]`-Sektion lesen:**
   - `ClientId` — wird getrimmt; wenn sie fehlt oder leer ist, wird eine zufällige UUID generiert und in geschweifte Klammern gesetzt: `format!("{{{}}}", uuid::Uuid::new_v4().to_string().to_lowercase())`. Dies gewährleistet eine eindeutige Client-Identität innerhalb des Fabric, selbst wenn der Operator sie weglässt.
   - `TlsMinVersion` — Standardwert ist `"1.2"`.
   - `VerifyHostname` — wird als boolescher Wert geparst, Standardwert ist `false`.
   - `TlsCiphers` — optional; wenn vorhanden, vermerkt ein Debug-Log, dass rustls seine eingebauten PFS-Ziffern-Suites verwendet (der Wert wird protokolliert, aber rustls konsumiert keine beliebige Ziffernliste).
5. **Erforderliche `[Brokers]`-Sektion lesen.** Jeder Eigenschaftswert wird durch `parse_broker_line` geparst; Einträge, die nicht geparst werden können, werden stillschweigend übersprungen.
6. **Optionale `[Syslog]`-Sektion lesen** — `Host`, `Port` (wird zu `u16` geparst), `Protocol`.
7. **Optionale `[Detections]`-Sektion lesen:**
   - `ServiceTtlGracePeriodMins` — wird zu `u32` geparst, Standardwert ist `5`.
   - `AllowedThumbprints` — eine durch Kommas getrennte Liste; jeder Eintrag wird getrimmt, alle Doppelpunkte werden entfernt und der Eintrag wird in Kleinbuchstaben umgewandelt, anschließend werden leere Einträge herausgefiltert.
   - `SensitiveTopics` — eine durch Kommas getrennte Liste von Topic-Strings, die getrimmt und auf Leerheit gefiltert werden.
8. **Optionale `[Webhook]`-Sektion lesen** — `Url`.
9. **Optionale `[Kafka]`-Sektion lesen** — `Brokers` und `Topic`.
10. **`DxlConfig`-Wert zusammenstellen und zurückgeben.**

### 4.5 Broker-Zeilenanalyse

`parse_broker_line` akzeptiert durch Semikolon getrennte Zeichenketten mit 2, 3 oder 4+ Teilen und berücksichtigt die verschiedenen Formate, die in der Praxis vorkommen:

```rust
// config.rs
fn parse_broker_line(value: &str) -> Option<Broker>
```

| Anzahl Teile | Interpretation | Resultierender `Broker` |
|------------|----------------|--------------------|
| **2** | `port;host` | `id = ""`, `port`, `host`, `ip = host` |
| **3** | `port;host;ip` **oder** `id;port;host` | Unterscheidung anhand dessen, ob der erste Teil als `u16` geparst werden kann. Falls ja: `id = ""`, `port`, `host`, `ip` (fällt auf `host` zurück, wenn leer). Andernfalls: `id`, `port`, `host`, `ip = host`. |
| **≥ 4** | `id;port;host;ip` | `id`, `port` (Standardwert `8883`, wenn nicht parsbar), `host`, `ip` (fällt auf `host` zurück, wenn leer). Gibt nur dann `None` zurück, wenn sowohl `host` als auch `ip` leer sind. |

Dieses tolerante Parsing ermöglicht es dem Loader, Broker-Definitionen aus heterogenen Quellen zu verarbeiten (einschließlich der in der Testabdeckung enthaltenen Einträge im Python-Stil mit Kleinschreibung und Leerzeichen).

### 4.6 Datennormalisierung

Beim Laden werden zwei Normalisierungsregeln angewendet, damit der nachgelagerte Vergleich exakt ist:

- **Zertifikat-Fingerabdrücke** (`allowed_thumbprints`): Doppelpunkte werden entfernt und die Zeichenfolge wird in Kleinschreibung umgewandelt. Dadurch werden `5A:75:2E:...` und `5a752e...` in der Erkennungseinheit als gleich verglichen.
- **Client-ID**: Wenn diese fehlt, wird eine neue zufällige UUID generiert, um sicherzustellen, dass der Sensor niemals mit einer leeren oder kollidierenden Identität verbindet.

## 5. Konfigurationsfluss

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

## 6. Interaktion mit anderen Domänen

Die Domäne Systemkonfiguration ist der **einzige Produzent** des Werts `DxlConfig` und der **einzige Konsument** der Operator-Intention. Sie hat keine Laufzeitabhängigkeiten von den anderen Domänen; sie wird von diesen konsumiert:

| Konsument | Verwendete Konfigurationsfelder | Wirkung |
|----------|--------------------|--------|
| `mqtt.rs` (`build_mqtt_options`) | `broker_cert_chain`, `cert_file`, `private_key`, `client_id`, `tls_min_version`, `verify_hostname`, `brokers` | Baut die TLS-Transportverbindung, die Protokollversion und die Client-Authentifizierung für den `rumqttc` `AsyncClient`; steuert das Broker-Failover |
| `tls.rs` (`NoHostnameVerifier`) | `verify_hostname` | Wählt zwischen standardmäßiger und benutzerdefinierter Hostname-Verifizierung |
| `detections.rs` (`DetectionEngine`) | `allowed_thumbprints`, `sensitive_topics`, `service_ttl_grace_period_mins` | Initialisiert die Zertifikats-Allowlist, die Watchlist für sensible Topics und die TTL-Gnadenfrist für die Erkennung von Service-Hijacks |
| `syslog.rs` (`start_syslog_sender`) | `syslog_host`, `syslog_port`, `syslog_protocol` | Aktiviert den Syslog-Sink nur, wenn `syslog_host` vorhanden ist |
| `http.rs` (`start_http_sender`) | `webhook_url` | Aktiviert den HTTP-Webhook-Sink nur, wenn `webhook_url` vorhanden ist |
| `kafka.rs` (`start_kafka_sender`) | `kafka_brokers`, `kafka_topic` | Aktiviert den Kafka-Sink nur, wenn beide vorhanden sind (und das `rdkafka`-Cargo-Feature kompiliert wurde) |
| `main.rs` (Dispatch) | `Cli.format`, `Cli.only`, `Cli.quiet` | Wählt die Ausgabe-Serialisierung (CEF vs. OCSF JSON vs. plain), filtert Record-Arten über `Cli::wants` und steuert die Ausführlichkeit auf stderr |

Das konfigurationsgesteuerte Sink-Muster ist wichtig: Die `start_*_sender`-Funktion jedes Sinks gibt einen Sender-Handle **nur dann zurück, wenn die zugehörigen Konfigurationsfelder vorhanden sind**, sodass jeder Teilmenge der Sinks aktiviert werden kann, ohne dass Codeänderungen erforderlich sind.

## 7. Wichtige Designeigenschaften

- **Einheitliche Datenquelle.** Alle Betriebsparameter fließen über einen einzigen `DxlConfig`-Wert, der einmalig beim Start erzeugt wird. Kein Modul liest die INI-Datei oder die Umgebung zur Laufzeit erneut ein.
- **Fail-fast-Validierung.** Die beiden erforderlichen Abschnitte (`[Certs]`, `[Brokers]`) und ihre obligatorischen Schlüssel werden beim Laden validiert; eine fehlerhaft konfigurierte Datei schlägt fehl, bevor jegliche Netzwerkaktivität beginnt.
- **Pfadauflösung relativ zur Konfigurationsdatei.** Zertifikatspfade werden relativ zum Verzeichnis der Konfigurationsdatei aufgelöst, sodass der Sensor unabhängig vom Arbeitsverzeichnis, aus dem er gestartet wird, identisch funktioniert.
- **Tolerantes Parsing, strenge Semantik.** INI-Schlüssel und Abschnitte werden unabhängig von der Groß-/Kleinschreibung abgeglichen, und Broker-Zeilen akzeptieren mehrere Formate, aber das resultierende `DxlConfig` ist vollständig normalisiert (Thumbprints werden in Kleinbuchstaben umgewandelt und die Doppelpunkte entfernt, die Client-ID ist garantiert nicht leer).
- **Minimale Abhängigkeiten.** Die CLI wird manuell geparst und die Konfiguration mit `ini` geparst, wodurch der Sensor ein einzelnes, überprüfbares Binärprogramm bleibt – eine bewusste Entscheidung für ein Tool, das auf einer Sicherheitsinfrastruktur deployed wird.
- **Testbar ohne Umgebung.** `Cli::parse` ist generisch über jeden String-Iterator, und `DxlConfig::load` akzeptiert jedes `AsRef<Path>`, sodass beide durch die Unit-Tests mit temporären Dateien und in-memory-Argumentlisten ausgeführt werden.

## 8. Referenz: Unterstützte CLI-Flags

| Flag | Lange Form | Wert | Standard | Beschreibung |
|------|-----------|-------|---------|-------------|
| `-c` | `--config` | `<FILE>` | — (positional oder `DXL_CONFIG`) | Client-Konfigurationsdatei |
| `-f` | `--format` | `<FMT>` | `cef` | Ausgabeformat: `cef`, `json`, `plain` |
| `-o` | `--only` | `<WHAT>` | `all` | Aufzeichnungsfilter: `all`, `events`, `detections` |
| `-q` | `--quiet` | — | aus | Unterdrückt Fortschrittsmeldungen auf stderr (Fehler werden weiterhin angezeigt) |
| `-h` | `--help` | — | — | Zeigt die Verwendung an und beendet mit Exit-Code 0 |
| `-V` | `--version` | — | — | Zeigt die Version an und beendet mit Exit-Code 0 |

## 9. Referenz: INI-Konfigurationsabschnitte

| Abschnitt | Erforderlich | Schlüssel | Hinweise |
|---------|----------|------|-------|
| `[Certs]` | **Ja** | `BrokerCertChain`, `CertFile`, `PrivateKey` | Alle drei sind obligatorisch; Pfade werden relativ zur Konfigurationsdatei aufgelöst |
| `[Brokers]` | **Ja** | ein Schlüssel pro Broker, Wert = `id;port;host;ip` (Formate mit 2/3/4 Teilen) | Nicht parsebare Zeilen werden übersprungen |
| `[General]` | Nein | `ClientId`, `TlsMinVersion`, `VerifyHostname`, `TlsCiphers` | `ClientId` standardmäßig ein zufälliger UUID; `TlsMinVersion` standardmäßig `1.2`; `VerifyHostname` standardmäßig `false` |
| `[Syslog]` | Nein | `Host`, `Port`, `Protocol` | Sink wird nur aktiviert, wenn `Host` vorhanden ist |
| `[Detections]` | Nein | `ServiceTtlGracePeriodMins`, `AllowedThumbprints`, `SensitiveTopics` | `ServiceTtlGracePeriodMins` standardmäßig `5`; Thumbprints werden normalisiert |
| `[Webhook]` | Nein | `Url` | Sink wird nur aktiviert, wenn `Url` vorhanden ist |
| `[Kafka]` | Nein | `Brokers`, `Topic` | Sink wird nur aktiviert, wenn beide vorhanden sind (und das `rdkafka`-Feature kompiliert wurde) |

Damit ist der Systemkonfigurationsbereich abgeschlossen: eine kleine, von Abhängigkeiten befreite, fail-fast-Steuerungsebene, die die Absicht des Betreibers und die Fabric-Konfiguration in einen einzigen unveränderlichen Wert auflöst, der von jedem nachgelagerten Bereich konsumiert wird.