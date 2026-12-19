# Event-Verteilungsdomäne

## 1. Übersicht

Die **Event-Verteilungsdomäne** ist die Support-Domäne des `opendxl-siem-sensor`, die für die Weiterleitung normalisierter Sicherheitsereignisse an externe SIEM-Systeme und Datenpipelines zuständig ist. Sie befindet sich am Ende der Verarbeitungs-Pipeline des Sensors: Nachdem die Sicherheits-Erkennungsdomäne die eingehenden DXL-Nachrichten analysiert und die Event-Normalisierungsdomäne die Ergebnisse in OCSF-Strukturen umgewandelt hat, verteilt die Verteilungsschicht diese Ereignisse an einen oder mehrere konfigurierte Ausgabekanäle (Sinks).

Die Domäne besteht aus drei unabhängigen, asynchron gestarteten Sink-Implementierungen:

| Submodul | Quelldatei | Transport | Payload-Typ |
|------------|-------------|-----------|--------------|
| Syslog-Sender | [`src/syslog.rs`](../../../../src/syslog.rs) | UDP oder TCP (RFC 5424) | `String` (vorformatierte CEF/Syslog-Zeile) |
| Kafka-Producer | [`src/kafka.rs`](../../../../src/kafka.rs) | Kafka (rdkafka) | `OcsfEvent` (als JSON serialisiert) |
| HTTP-Webhook-Sender | [`src/http.rs`](../../../../src/http.rs) | HTTPS/HTTP POST | `OcsfEvent` (als JSON serialisiert) |

Alle drei Sinks folgen einem gemeinsamen architektonischen Muster: Jeder stellt eine `start_*_sender`-Funktion bereit, die die Verbindungsparameter aus der gemeinsamen `DxlConfig` liest, einen begrenzten `tokio::sync::mpsc`-Kanal erstellt, eine dedizierte Tokio-Task startet, die aus dem Kanal konsumiert und die Netzwerk-I/O-Operationen durchführt, und dem Aufrufer den `Sender`-Handle des Kanals zurückgibt. Dies entkoppelt die Ereignisproduktion (die Erkennungs-/Normalisierungs-Schleife) vom Netzwerk-I/O und bietet natürlichen Backpressure durch den begrenzten Kanal-Puffer.

## 2. Architektonische Position und Domänenbeziehungen

Die Event-Verteilungsdomäne ist eine **Support-Domäne** mit einer Wichtigkeitsbewertung von 0,8 und einer Komplexitätsbewertung von 0,6. Sie hat die folgenden Beziehungen zu anderen Domänen:

- **Datenverbrauch** (Stärke 1,0): Verbraucht `OcsfEvent`-Strukturen, die von der **Event-Normalisierungsdomäne** erzeugt werden ([`src/ocsf.rs`](../../../../src/ocsf.rs), [`src/cef.rs`](../../../../src/cef.rs)).
- **Konfigurationsabhängigkeit** (Stärke 0,8): Liest sink-spezifische Parameter (`syslog_host`, `syslog_port`, `syslog_protocol`, `kafka_brokers`, `kafka_topic`, `webhook_url`) aus der **System-Konfigurationsdomäne** ([`src/config.rs`](../../../../src/config.rs)).

```mermaid
graph TD
    A["Erkennungsmaschine (detections.rs)"] -->|"OcsfEvent"| B["Ereignisnormalisierung (ocsf.rs / cef.rs)"]
    B -->|"OcsfEvent / CEF String"| C["Ereignisverteilungsdomäne"]
    D["Systemkonfiguration (config.rs)"] -->|"DxlConfig"| C
    C --> E["Syslog-Sender (syslog.rs)"]
    C --> F["Kafka-Produzent (kafka.rs)"]
    C --> G["HTTP-Webhook-Sender (http.rs)"]
    E --> H["SIEM / Log-Aggregator"]
    F --> I["Kafka-Cluster"]
    G --> J["Webhook-Endpunkt"]
```

## 3. Konfigurationsparameter

Die gesamte verteilungsbezogene Konfiguration wird in der `DxlConfig`-Struktur gespeichert ([`src/config.rs`](../../../../src/config.rs), L4–L21). Die Felder, die vom Event Distribution Domain konsumiert werden, sind:

| Feld | Typ | Standardwert | Verwendet von |
|-------|------|---------|-------------|
| `syslog_host` | `Option<String>` | `None` | `start_syslog_sender` |
| `syslog_port` | `Option<u16>` | `None` (Laufzeitstandard 514) | `start_syslog_sender` |
| `syslog_protocol` | `Option<String>` | `None` (Laufzeitstandard `"udp"`) | `start_syslog_sender` |
| `kafka_brokers` | `Option<String>` | `None` | `start_kafka_sender` |
| `kafka_topic` | `Option<String>` | `None` (Laufzeitstandard `"opendxl-events"`) | `start_kafka_sender` |
| `webhook_url` | `Option<String>` | `None` | `start_http_sender` |

Ein Sink wird nur aktiviert, wenn sein primäres Konfigurationsfeld vorhanden ist (`Some`). Ist das Feld `None`, gibt die entsprechende `start_*_sender`-Funktion `None` zurück und es wird keine Hintergrundtask gestartet.

## 4. Implementierungen der Submodule

### 4.1 Syslog Sender (`src/syslog.rs`)

**Einstiegspunkt:**

```rust
// src/syslog.rs, L8
pub async fn start_syslog_sender(config: &DxlConfig) -> Option<mpsc::Sender<String>>
```

**Verhalten:**

1. Liest `syslog_host` (Pflichtfeld – gibt `None` zurück, wenn nicht vorhanden), `syslog_port` (Standardwert: `514`) und `syslog_protocol` (Standardwert: `"udp"`, in Kleinbuchstaben umgewandelt).
2. Erstellt einen `mpsc::channel::<String>(1000)` mit einem Puffer für 1000 Nachrichten.
3. Normalisiert die Host-Adresse: entfernt umgebende Klammern, erkennt IPv6 anhand des Vorhandenseins von `:` und formatiert die Zieladresse als `[host]:port` für IPv6 oder `host:port` für IPv4.
4. Startet eine Tokio-Task, die in einer Schleife auf `rx.recv().await` wartet:
   - **UDP-Pfad**: Bindet einen `UdpSocket` an `[::]:0` (IPv6) oder `0.0.0.0:0` (IPv4). Für jede Nachricht wird eine RFC-5424-Zeile formatiert und über `send_to` gesendet. Es wird kein abschließender Zeilenumbruch angehängt (gemäß RFC 5426 §3.2 für UDP-Datagramme).
   - **TCP-Pfad**: Verwaltet einen optionalen `TcpStream`. Für jede Nachricht wird, falls kein Stream geöffnet ist, versucht, `TcpStream::connect` mit einem 5-Sekunden-Timeout aufzurufen. Bei erfolgreicher Verbindung wird die formatierte Nachricht (mit einem abschließenden `\n`) unter Verwendung von `write_all` mit einem 5-Sekunden-Timeout geschrieben. Bei einem Schreibfehler oder Timeout wird der Stream verworfen und bei der nächsten Nachricht ein erneuter Verbindungsversuch unternommen.
   - **Nicht unterstütztes Protokoll**: Es wird ein Fehler protokolliert und die Task wird beendet.

**Nachrichtenformat (RFC 5424):**

```
<134>1 {timestamp} {app_name} {proc_id} - - - {msg}
```

Wobei:
- `<134>` — PRI-Wert (Facility `local0` = 16, Severity `info` = 6 → 16×8+6 = 134)
- `1` — Syslog-Protokollversion
- `{timestamp}` — `chrono::Utc::now().to_rfc3339()`
- `{app_name}` — `"opendxl-siem-sensor"`
- `{proc_id}` — `"OpenDXL"`
- `- - -` — leere MSGID-, TAG- und STRUCTURED-DATA-Felder
- `{msg}` — die CEF-formatierte Ereigniszeichenkette

**Fehlerbehandlung:** Alle I/O-Fehler (Bind-Fehler, Send-Fehler, Connect-Timeout, Write-Timeout) werden über `log::error!` protokolliert. Die Aufgabe bricht nicht ab (kein Panic); sie verarbeitet nach Möglichkeit die nachfolgenden Nachrichten weiter.

**Tests** (L120–L141):
- `test_syslog_sender_no_host`: Behauptet, dass `None` zurückgegeben wird, wenn `syslog_host` nicht gesetzt ist.
- `test_syslog_sender_with_host`: Behauptet, dass `Some` zurückgegeben wird, wenn ein Host konfiguriert ist.

---

### 4.2 Kafka Producer (`src/kafka.rs`)

**Einstiegspunkt (feature-gated):**

```rust
// src/kafka.rs, L17 (feature = "rdkafka")
pub async fn start_kafka_sender(config: &DxlConfig) -> Option<mpsc::Sender<OcsfEvent>>

// src/kafka.rs, L61 (feature NOT "rdkafka")
pub async fn start_kafka_sender(config: &DxlConfig) -> Option<mpsc::Sender<OcsfEvent>>
```

**Verhalten (mit aktiviertem `rdkafka`-Feature):**

1. Liest `kafka_brokers` (Pflichtfeld – gibt `None` zurück, wenn nicht vorhanden) und `kafka_topic` (Standardwert: `"opendxl-events"`).
2. Erstellt einen `mpsc::channel::<OcsfEvent>(1000)`.
3. Konstruiert einen `rdkafka::producer::FutureProducer` über `ClientConfig::new()` mit:
   - `bootstrap.servers` gesetzt auf die konfigurierte Broker-Zeichenkette
   - `message.timeout.ms` gesetzt auf `"5000"` (5000 ms)
4. Startet eine Tokio-Task, die in einer Schleife auf `rx.recv().await` wartet:
   - Serialisiert jedes `OcsfEvent` in eine JSON-Zeichenkette über `serde_json::to_string`.
   - Erstellt ein `FutureRecord` für das konfigurierte Topic, wobei die JSON-Zeichenkette als Payload und der feste Schlüssel `"opendxl-siem-sensor"` verwendet wird.
   - Sendet das Record über `producer.send(record, Duration::from_secs(0)).await`.
   - Protokolliert einen Fehler, wenn das Senden fehlschlägt.

**Verhalten (ohne `rdkafka`-Feature):**

- Wenn `kafka_brokers` konfiguriert ist (`Some`), wird ein Fehler protokolliert, der darauf hinweist, dass das Feature zur Kompilierzeit nicht aktiviert wurde.
- Gibt bedingungslos `None` zurück.

**Fehlerbehandlung:** Fehlschläge bei der Erstellung des Producers und bei der Sendung einzelner Nachrichten werden protokolliert. Serialisierungsfehler (nicht serialisierbare Events) werden stillschweigend übersprungen.

---

### 4.3 HTTP-Webhook-Sender (`src/http.rs`)

**Einstiegspunkt:**

```rust
// src/http.rs, L8
pub async fn start_http_sender(config: &DxlConfig) -> Option<mpsc::Sender<OcsfEvent>>
```

**Verhalten:**

1. Liest `webhook_url` (Pflichtfeld – gibt `None` zurück, wenn nicht vorhanden).
2. Erstellt einen `mpsc::channel::<OcsfEvent>(1000)`.
3. Erstellt einen `reqwest::Client` mit:
   - `connect_timeout` von 5 Sekunden
   - `timeout` (Gesamt-Request-Timeout) von 10 Sekunden
   - Fällt auf `Client::new()` zurück, wenn die Builder-Konstruktion fehlschlägt.
4. Startet eine Tokio-Task, die in einer Schleife auf `rx.recv().await` wartet:
   - Sendet eine HTTP-POST-Anfrage an die konfigurierte URL, wobei das `OcsfEvent` als JSON-Body serialisiert wird (`.json(&event)`).
   - Wenn der Antwortstatus nicht im 2xx-Bereich liegt, wird ein Fehler mit dem Statuscode protokolliert.
   - Wenn die Anfrage auf Netzwerkebene fehlschlägt, wird der Fehler protokolliert.

**Fehlerbehandlung:** Nicht-erfolgreiche HTTP-Statuscodes und Fehler auf Netzwerkebene werden über `log::error!` protokolliert. Die Task setzt die Verarbeitung nachfolgender Events fort.

**Tests** (L44–L57):
- `test_http_sender_no_url`: Behauptet, dass `None` zurückgegeben wird, wenn `webhook_url` nicht gesetzt ist.
- `test_http_sender_with_url`: Behauptet, dass `Some` zurückgegeben wird, wenn eine URL konfiguriert ist.

## 5. Gemeinsame Designmuster

### 5.1 Backpressure über beschränkte Kanäle

Alle drei Sinks verwenden `tokio::sync::mpsc::channel` mit einer Kapazität von **1000** Nachrichten. Dies bietet:
- **Entkopplung**: Die Erkennungs-/Normalisierungsschleife kann Events erzeugen, ohne auf Netzwerk-I/O zu blockieren.
- **Backpressure**: Wenn das Netzwerk-I/O eines Sinks langsamer ist als die Event-Erzeugungsrate, füllt sich der Kanal und der Produzent (die Haupt-Event-Schleife) blockiert auf `send().await`, was die Aufnahme natürlich drosselt.
- **Beschränkter Speicher**: Der feste Puffer verhindert unbeschränktes Speicherwachstum unter anhaltender Überlastung.

### 5.2 Optionale Aktivierung

Jeder Sink wird bedingt basierend auf der Anwesenheit der Konfiguration aktiviert:

```mermaid
graph TD
    A["start_*_sender(config)"] --> B{"Primäres Konfigurationsfeld vorhanden?"}
    B -->|"Nein (None)"| C["None zurückgeben<br/>Keine Aufgabe gestartet"]
    B -->|"Ja (Some)"| D["mpsc-Kanal erstellen (Kapazität 1000)"]
    D --> E["Tokio-Aufgabe starten"]
    E --> F["Some(Sender) zurückgeben"]
```

Damit kann der Sensor mit jeder Teilmenge der Sinks betrieben werden (z. B. nur Syslog oder Kafka + HTTP), ohne dass Codeänderungen erforderlich sind.

### 5.3 Isolation asynchroner Tasks

Jeder Sink läuft in seiner eigenen `tokio::spawn`-Task. Dies stellt sicher:
- Ein langsamer oder fehlerhafter Sink blockiert die anderen Sinks oder die Haupt-Event-Loop nicht.
- Jeder Sink kann seinen Verbindungslebenszyklus unabhängig verwalten (z. B. TCP-Neuverbindung für Syslog).
- Die Tokio-Runtime plant die I/O-Operationen parallel über alle aktiven Sinks.

## 6. Datenfluss

```mermaid
sequenceDiagram
    participant DE as Erkennungsmaschine
    participant Norm as Normalisierungsschicht
    participant Ch as mpsc-Kanal (Kapazität 1000)
    participant Sink as Senke-Aufgabe (Syslog/Kafka/HTTP)
    participant Ext as Externes SIEM

    DE->>Norm: OcsfEvent
    Norm->>Ch: tx.send(event).await
    Ch-->>Sink: rx.recv().await
    alt Syslog
        Sink->>Sink: RFC 5424-Zeile formatieren
        Sink->>Ext: UDP send_to / TCP write_all
    else Kafka
        Sink->>Sink: serde_json::to_string(event)
        Sink->>Ext: producer.send(FutureRecord)
    else HTTP
        Sink->>Ext: POST /json(event)
    end
    Ext-->>Sink: ACK / Antwort
    Sink->>Sink: Fehler protokollieren, falls vorhanden
```

## 7. Fehlerbehandlungstrategie

| Sink | Fehlermodus | Reaktion |
|------|-------------|----------|
| Syslog (UDP) | `send_to`-Fehler | Fehler protokollieren, mit der nächsten Nachricht fortfahren |
| Syslog (TCP) | Verbindungs-Timeout / -Fehler | Fehler protokollieren, 5 s warten, aktuelle Nachricht verwerfen |
| Syslog (TCP) | Schreib-Timeout / -Fehler | Fehler protokollieren, Stream trennen, bei der nächsten Nachricht neu verbinden |
| Syslog | Nicht unterstütztes Protokoll | Fehler protokollieren, Task wird beendet |
| Kafka | Fehler bei der Erzeugung des Producers | Fehler protokollieren, `None` zurückgeben (Sink nicht aktiv) |
| Kafka | `send`-Fehler | Fehler protokollieren, mit dem nächsten Event fortfahren |
| Kafka | Serialisierungsfehler | Event stillschweigend überspringen |
| HTTP | Nicht-2xx-Antwort | Fehler mit Statuscode protokollieren, fortfahren |
| HTTP | Netzwerkfehler | Fehler protokollieren, fortfahren |

Keine Sink-Implementierung wiederholt eine fehlgeschlagene Nachricht (mit Ausnahme der Syslog-TCP-Verbindungsschleife, die die *Verbindung* erneut aufbaut, aber die in Bearbeitung befindliche Nachricht verwirft). Diese „Protokollieren und fortfahren“-Strategie priorisiert den Durchsatz und verhindert, dass ein einzelnes fehlerhaftes Event die Pipeline blockiert.

## 8. Feature-Gating

Der Kafka-Sink wird bedingt hinter dem Cargo-Feature `rdkafka` kompiliert:

- **Mit `rdkafka`**: Vollständige Producer-Implementierung unter Verwendung von `rdkafka::producer::FutureProducer`.
- **Ohne `rdkafka`**: Ein Stub, der eine Warnung protokolliert, falls Broker konfiguriert sind, und `None` zurückgibt.

Dies ermöglicht den Build des Sensors in schlanken Deployment-Szenarien, in denen keine Kafka-Integration erforderlich ist, und reduziert die Binärdateigröße sowie den Abhängigkeitsumfang.

## 9. Integration in die Haupt-Event-Loop

Die Haupt-Event-Loop (in `main.rs`) initialisiert die Sinks während des Startvorgangs:

1. Ruft `start_syslog_sender(&config).await` auf → speichert den `Option<mpsc::Sender<String>>`.
2. Ruft `start_kafka_sender(&config).await` auf → speichert den `Option<mpsc::Sender<OcsfEvent>>`.
3. Ruft `start_http_sender(&config).await` auf → speichert den `Option<mpsc::Sender<OcsfEvent>>`.

Für jedes normalisierte Event:
- Formatiert das Event als CEF-String und sendet es an den Syslog-Kanal (falls aktiv).
- Sendet das `OcsfEvent` an den Kafka-Kanal (falls aktiv).
- Sendet das `OcsfEvent` an den HTTP-Kanal (falls aktiv).

Alle Sendeoperationen sind im Sinne von nicht blockierend, da sie nur blockieren, wenn der Kanalpuffer voll ist (Backpressure), was sicherstellt, dass die Haupt-Loop unter normaler Last reaktionsfähig bleibt.

## 10. Zusammenfassung

Der Event Distribution Domain bietet einen sauberen, erweiterbaren und fehlertoleranten Mechanismus zur Übermittlung von Sicherheitsevents vom `opendxl-siem-sensor` an externe Systeme. Das Design legt den Schwerpunkt auf:

- **Modularität**: Jeder Sink ist ein unabhängiges Modul mit einem einzigen Einstiegspunkt.
- **Asynchronität**: Alle I/O-Vorgänge sind nicht blockierend über Tokio, was die gleichzeitige Übermittlung an mehrere Sinks ermöglicht.
- **Backpressure**: Begrenzte Kanäle verhindern einen unbegrenzten Speicherverbrauch.
- **Graceful degradation**: Sinks sind optional; Fehler werden protokolliert, ohne dass der Sensor abstürzt.
- **Standardisierung**: Events werden in OCSF/CEF-Formaten übermittelt, was die Kompatibilität mit führenden SIEM-Plattformen sicherstellt.