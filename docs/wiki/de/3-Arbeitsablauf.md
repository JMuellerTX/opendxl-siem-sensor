# Core Workflows

## 1. Workflow-Übersicht

**opendxl-siem-sensor** ist ein schlanker, auf Rust basierender CLI-Sensor, der ein OpenDXL-Endpoint-Security-Fabric passiv über MQTT überwacht. Er verändert das Fabric nicht und fungiert auch nicht als Broker; stattdessen abonniert er Registry- und Event-Topics, dekodiert binäre DXL-Protokollnachrichten, leitet sie durch eine zustandsbehaftete Sicherheits-Erkennungseinheit, normalisiert die Ergebnisse in OCSF- (Open Cybersecurity Schema Framework) und CEF- (Common Event Format) Datensätze und verteilt sie an ein oder mehrere SIEM-Sinks (Syslog, HTTP-Webhook und Kafka).

### Haupt-Workflows des Systems

Das System ist um eine einzelne dominante Pipeline mit einer kleinen Anzahl unterstützender Flows herum organisiert:

1. **Startup- und Konfigurations-Flow** — CLI-Argumente parsen, die INI-Konfiguration laden, den Broker-Endpoint auflösen und den TLS-gesicherten MQTT-Client erstellen.
2. **Verbindungs- und Registry-Sync-Flow** — Die MQTT-Verbindung herstellen, die erforderlichen Topics abonnieren und Service-Registry- sowie Broker-Registry-Sync-Anfragen senden, um den Zustand der Erkennungseinheit zu initialisieren.
3. **Sicherheits-Event-Verarbeitungs-Flow** (die Kernschleife) — Den MQTT-Event-Loop kontinuierlich abfragen, jede DXL-Nachricht dekodieren, sie klassifizieren (Broker-Sync-Antwort vs. Client-Event), die Erkennung ausführen und die normalisierten Datensätze verteilen.
4. **Periodischer Timeout-Polling-Flow** — Alle 10 Sekunden die TTLs der Service-Registrierungen auswerten, um veraltete oder gehackte Services aufzudecken.
5. **Multi-Sink-Verteilungs-Flow** — Jeden normalisierten Datensatz über kanalbasierte Sender parallel an alle aktiven Sinks liefern.

### Kernausführungspfade

Der primäre Ausführungspfad ist eine einzelne asynchrone `tokio`-Runtime, die von der `main`-Funktion in `main.rs` gesteuert wird. Der Pfad lautet:

```
CLI parse → Config load → Broker selection → MQTT options build
  → AsyncClient + EventLoop creation → Sink senders start
  → DetectionEngine init → Main event loop (poll / timeout)
      → ConnAck → subscribe_and_sync
      → Publish → parse_dxl_message → handle_dxl_message → dispatch_record
      → periodic poll_timeouts
```

### Wichtige Prozessknoten

| Knoten | Ort | Verantwortung |
|------|----------|----------------|
| `Cli::from_env` | `cli.rs` | CLI-Argumente / Umgebungsvariablen parsen; `--help`/`--version` behandeln |
| `DxlConfig::load` | `config.rs` | INI-Konfiguration parsen; Zertifikate, Broker und Erkennungsparameter auflösen |
| `select_broker_endpoint` | `main.rs` | Broker-Host/Port auswählen, unter Beachtung der Hostname-Verifizierung |
| `build_mqtt_options` | `mqtt.rs` | TLS-MQTT-Optionen aus der Konfiguration erstellen |
| `subscribe_and_sync` | `main.rs` | Themen abonnieren und Registry-Sync-Anfragen senden |
| `parse_dxl_message` | `dxl.rs` | MessagePack-DXL-Binärdaten in `DxlMessage` dekodieren |
| `handle_dxl_message` | `main.rs` | Nachricht klassifizieren und ein `OcsfEvent` erzeugen |
| `DetectionEngine::process_event_with_cert` | `detections.rs` | Alle Erkennungsregeln ausführen; `Vec<OcsfEvent>` ausgeben |
| `DetectionEngine::poll_timeouts` | `detections.rs` | Warnungen für Dienste ausgeben, deren TTL überschritten wurde |
| `dispatch_record` | `main.rs` | Ein Datensatz an Syslog/HTTP/Kafka-Sender verteilen |

### Prozesskoordinierungsmechanismen

- **Einfädige asynchrone Orchestrierung**: Eine `tokio`-Runtime steuert die MQTT-Event-Loop, die Erkennungseinheit und die Sink-Verteilung. Die Erkennungseinheit ist eine einzige mutable `DetectionEngine`-Instanz, die in der Loop geteilt wird, sodass der Zustand (Dienste, Broker, Raten) ohne Locks konsistent bleibt.
- **Kanalbasierte Sink-Verteilung**: `syslog_tx`, `http_tx` und `kafka_tx` sind Kanal-Sender, die beim Start erstellt werden. Jeder Sink führt seine eigene Hintergrundaufgabe aus, wodurch der kritische Erkennungspfad von der Netzwerk-I/O-Latenz entkoppelt wird.
- **Timeout-gesteuertes Polling**: `tokio::time::timeout(10s, eventloop.poll())` verwebt die MQTT-Nachrichtenverarbeitung mit der periodischen TTL-Bewertung und stellt sicher, dass die Erkennung veralteter Dienste auch ausgeführt wird, wenn das Fabric ruhig ist.

```mermaid
flowchart TD
    StartNode["main() Einstiegspunkt"] --> ParseCli["CLI-Argumente parsen"]
    ParseCli --> LoadCfg["DxlConfig aus INI laden"]
    LoadCfg --> SelBroker["Broker-Endpunkt auswählen"]
    SelBroker --> BuildMqtt["TLS-MQTT-Optionen erstellen"]
    BuildMqtt --> CreateClient["AsyncClient und EventLoop erstellen"]
    CreateClient --> StartSinks["Syslog-, HTTP- und Kafka-Sender starten"]
    StartSinks --> InitEngine["DetectionEngine initialisieren"]
    InitEngine --> MainLoop["In die Haupt-Event-Loop einsteigen"]
    MainLoop --> PollTimeout["Event-Loop mit 10s-Timeout abfragen"]
    PollTimeout --> ConnAck{"ConnAck erhalten?"}
    ConnAck --> |Ja| SubSync["Abonnieren und Registry synchronisieren"]
    SubSync --> MainLoop
    ConnAck --> |Nein| PublishCheck{"Publish-Paket?"}
    PublishCheck --> |Ja| ParseDxl["DXL-Nachricht parsen"]
    ParseDxl --> HandleMsg["Nachricht klassifizieren und verarbeiten"]
    HandleMsg --> Dispatch["OCSF-Aufzeichnung an Sinks weiterleiten"]
    Dispatch --> MainLoop
    PublishCheck --> |Nein| TimeoutCheck{"Timeout abgelaufen?"}
    TimeoutCheck --> |Ja| PollTimeout2["Service-TTL-Timeouts abfragen"]
    PollTimeout2 --> Dispatch
    TimeoutCheck --> |Nein| MainLoop
```

---

## 2. Hauptworkflows

### 2.1 Start- und Konfigurationsablauf

Dieser Ablauf richtet die Laufzeitumgebung ein und validiert alle Voraussetzungen, bevor Netzwerkaktivitäten beginnen. Er arbeitet nach dem Fail-Fast-Prinzip: Jeder Konfigurationsfehler beendet den Prozess mit dem Exit-Code `2` und einer klaren, den Dateinamen nennenden Fehlermeldung (bewusst ohne Panic-Backtrace, da diese für einen Operator, der ein Provisioning-Verzeichnis prüft, nicht hilfreich wäre).

**Schritt für Schritt:**

1. **CLI-Auswertung** (`Cli::from_env`): Liest Befehlszeilenargumente und Umgebungsvariablen. `--help` und `--version` werden als erfolgreiche Antworten behandelt (Ausgabe auf stdout, Exit `0`), damit das Pipe-Weiterleiten an `less` funktioniert. Andere Auswertungsfehler geben die Nutzungshinweise auf stderr aus und beenden den Prozess mit Exit `2`.
2. **Logger-Initialisierung**: Ein `env_logger` wird aus `RUST_LOG` aufgebaut; wenn diese Variable nicht gesetzt ist, wird das Level standardmäßig auf `Warn` gesetzt, wenn `--quiet` angegeben ist, andernfalls auf `Info`.
3. **Auflösung des Konfigurationspfads**: Der Konfigurationspfad muss über ein Argument, `-c/--config` oder die Umgebungsvariable `DXL_CONFIG` bereitgestellt werden. Fehlt er, ist dies ein fataler Fehler (Exit `2`).
4. **Laden der Konfiguration** (`DxlConfig::load`): Parst die INI-Datei. Erforderliche Abschnitte sind `[Certs]` und `[Brokers]`; optionale Abschnitte umfassen `[General]`, `[Syslog]`, `[Detections]`, `[Webhook]` und `[Kafka]`. Relative Zertifikatspfade werden relativ zum Verzeichnis der Konfigurationsdatei aufgelöst. `client_id` wird standardmäßig auf eine zufällige UUID gesetzt, wenn nicht angegeben. `allowed_thumbprints` werden normalisiert (Doppelpunkte entfernt, in Kleinbuchstaben umgewandelt).
5. **Broker-Validierung**: Wenn der Abschnitt `[Brokers]` zu einer leeren Broker-Liste führt, wird der Prozess mit Exit `2` beendet.
6. **Auswahl des Broker-Endpoints** (`select_broker_endpoint`): Wählt ein `(host, port)`-Paar aus der Broker-Liste aus, wobei `verify_hostname` berücksichtigt wird.
7. **Aufbau der MQTT-Optionen** (`build_mqtt_options`): Erstellt TLS-Optionen aus der Broker-Zertifikatskette, dem Client-Zertifikat, dem privaten Schlüssel, dem Hostname-Verifizierungs-Flag und der minimalen TLS-Version. Ein Fehler hier ist ein Konfigurationsproblem (Exit `2`).
8. **Keep-Alive**: `mqttoptions.set_keep_alive(60s)` wird gesetzt, um die Verbindung aufrechtzuerhalten.

**Eingaben:** CLI-Argumente, Umgebungsvariablen, INI-Konfigurationsdatei, Zertifikatsdateien auf der Festplatte.
**Ausgaben:** Eine vollständig befüllte `DxlConfig`, ein ausgewählter Broker-Endpoint und konfigurierte `MqttOptions`.

### 2.2 Verbindungs- und Registry-Synchronisationsablauf

Sobald der MQTT-Client erstellt wurde, muss der Sensor seinen Erkennungszustand initialisieren, indem er lernt, welche Broker und Dienste legitim vorhanden sind. Dies ist wesentlich, da mehrere Erkennungsregeln (gefälschte Broker-Ereignisse, unbekannte Dienste) von einer Baseline „bekannter“ Identitäten abhängen.

**Schritt für Schritt:**

1. **Client-Erstellung**: `AsyncClient::new(mqttoptions, 100)` erstellt den Client mit einer Request-Warteschlange für 100 Nachrichten.
2. **Sink-Start**: `start_syslog_sender`, `start_http_sender` und `start_kafka_sender` werden jeweils abgewartet. Jeder gibt einen Channel-Sender zurück (oder einen no-op-/deaktivierten Sender, falls dieser Sink nicht konfiguriert ist).
3. **Engine-Initialisierung**: `DetectionEngine::new(&config)` initialisiert die Engine mit der Gnadenfrist, den normalisierten erlaubten Thumbprints und den sensiblen Topics.
4. **Reply-to-Topic**: `reply_to_topic = /mcafee/client/{client_id}` wird berechnet; hier erwartet der Sensor die Antworten auf die Registry-Synchronisation.
5. **Bei `ConnAck`**: Die Hauptschleife erkennt die Verbindungsbestätigung und ruft `subscribe_and_sync(&client, &config, &reply_to_topic)` auf.
   - Abonniert die erforderlichen Event-Topics.
   - Sendet eine **Service-Registry-Synchronisationsanfrage** und eine **Broker-Registry-Synchronisationsanfrage** und erfasst deren Nachrichten-IDs (`svc_query_msg_id`, `broker_query_msg_id`), damit die entsprechenden Antworten später erkannt werden können.
6. **Synchronisationsantworten**: Wenn ein `Publish` auf dem `reply_to_topic` mit `message_type == RESPONSE` eintrifft, das einer der erfassten Nachrichten-IDs entspricht, wird es als Registry-Synchronisationsantwort (nicht als Client-Ereignis) behandelt und verwendet, um die `services`- und `brokers`-Maps der Engine zu befüllen.

**Eingaben:** MQTT-Verbindung, Konfiguration, Reply-to-Topic.
**Ausgaben:** Abonnierte Topics, erfasste Synchronisations-Nachrichten-IDs und (nach dem Eintreffen der Antworten) befüllter `services`- und `brokers`-Zustand in der Engine.

```mermaid
sequenceDiagram
    participant Main as Hauptschleife
    participant Client as AsyncClient
    participant Broker as OpenDXL Broker
    participant Engine as DetectionEngine
    Main->>Client: ConnAck erhalten
    Main->>Client: subscribe_and_sync
    Client->>Broker: SUBSCRIBE event topics
    Client->>Broker: REQUEST service registry sync
    Broker-->>Client: RESPONSE (svc_query_msg_id)
    Client->>Broker: REQUEST broker registry sync
    Broker-->>Client: RESPONSE (broker_query_msg_id)
    Main->>Engine: populate services map
    Main->>Engine: populate brokers map
```

### 2.3 Ablauf der Sicherheitsereignisverarbeitung (Kernschleife)

Dies ist der Kern des Systems. Es läuft kontinuierlich, decodiert jede eingehende DXL-Nachricht, klassifiziert sie, führt die Erkennung aus und leitet die Ergebnisse weiter.

**Schritt für Schritt:**

1. **Abfrage mit Timeout**: `tokio::time::timeout(10s, eventloop.poll())` wartet auf das nächste MQTT-Ereignis oder ein 10-Sekunden-Timeout.
2. **Weiterleitung basierend auf dem Ereignistyp**:
   - `ConnAck` → löst `subscribe_and_sync` aus (siehe 2.2).
   - `Publish` → verarbeitet die Nachricht (unten).
   - Timeout → führt `poll_timeouts` aus (siehe 2.4).
3. **Dekodierung**: `parse_dxl_message(&publish.payload)` decodiert die MessagePack-Binärdaten in eine `DxlMessage`. Der Parser behandelt versionsabhängige Felder (v1 `other_fields`, v2 Tenant-GUIDs, v3 Client-Instanz-ID) und Nachrichtentypen (0=Request, 1=Response, 2=Event, 3=Error).
4. **Klassifizierung und Verarbeitung** (`handle_dxl_message`): Die Nachricht wird in eine der folgenden Kategorien eingeordnet:
   - **Antwort zur Synchronisation des Service-Registers** (topic == reply_to_topic, type == Response, entspricht `svc_query_msg_id`).
   - **Antwort zur Synchronisation des Broker-Registers** (entspricht `broker_query_msg_id`).
   - **Gefälschte Broker-Umhüllung** (ein Broker-Event-Topic, das von einer nicht-Broker-Quelle veröffentlicht wird).
   - **Reguläres Client-Ereignis** (alles andere).
   Wenn ein normalisiertes `OcsfEvent` erzeugt wird, wird es sofort über `dispatch_record` weitergeleitet.
5. **Speisung der Erkennungsmaschine**: Die Nutzlast wird in einen JSON-Wert decodiert (`decode_payload_value`), wobei Klartext-UTF-8-Nutzlasten wie `revocation/list` erhalten bleiben. Das Vorhandensein von Client-Zertifikaten wird über das Feld `dxl.certs` in `other_fields` erkannt. Authentische Broker-Antworten (topic == reply_to_topic und type == Response) werden von Client-Ereignissen unterschieden.
6. **Erkennung**: `DetectionEngine::process_event_with_cert(topic, payload, source_client_id, cert_thumbprint)` führt alle Erkennungsregeln aus und gibt einen `Vec<OcsfEvent>` mit allen Befunden zurück.
7. **Weiterleitung**: Jeder Befund wird an alle aktiven Sinks gesendet.

**Eingaben:** Rohe MQTT-`Publish`-Pakete (Topic + binäre Nutzlast).
**Ausgaben:** Null oder mehrere `OcsfEvent`-Datensätze, die an Sinks weitergeleitet werden; aktualisierter Maschinenstatus.

```mermaid
flowchart TD
    Publish["Paketempfang veröffentlicht"] --> Parse["parse_dxl_message"]
    Parse --> ParseOk{"Erfolgrechtes Parsen?"}
    ParseOk --> |Nein| LogErr["Dekodierfehler protokollieren"]
    LogErr --> End1["Schleife fortsetzen"]
    ParseOk --> |Ja| Classify["Nachrichtentyp klassifizieren"]
    Classify --> IsSvcSync{"Antwort auf Service-Register-Synchronisation?"}
    IsSvcSync --> |Ja| UpdateSvc["Service-Zustand aktualisieren"]
    UpdateSvc --> End1
    IsSvcSync --> |Nein| IsBrkSync{"Antwort auf Broker-Register-Synchronisation?"}
    IsBrkSync --> |Ja| UpdateBrk["Broker-Zustand aktualisieren"]
    UpdateBrk --> End1
    IsBrkSync --> |Nein| IsSpoof{"Gefälschte Broker-Umhüllung?"}
    IsSpoof --> |Ja| SpoofAlert["Warnung für gefälschten Broker ausgeben"]
    SpoofAlert --> Dispatch1["dispatch_record"]
    IsSpoof --> |Nein| DecodePayload["decode_payload_value"]
    DecodePayload --> Detect["process_event_with_cert"]
    Detect --> HasAlerts{"Warnungen erzeugt?"}
    HasAlerts --> |Ja| Dispatch1
    HasAlerts --> |Nein| End1
    Dispatch1 --> End1
```

### 2.4 Periodischer Timeout-Polling-Flow

Service-Registrierungen im OpenDXL-Fabric tragen ein TTL. Ein Service, der nicht innerhalb seines TTL (plus einer konfigurierbaren Gnadenfrist) neu registriert wird, kann auf einen veralteten oder entwendeten Service hinweisen. Da diese Prüfung zeitbasiert und nicht ereignisbasiert ist, wird sie durch den 10-Sekunden-Timeout in der Hauptschleife gesteuert.

**Schritt-für-Schritt:**

1. Bei jedem 10-Sekunden-Timeout wird `DetectionEngine::poll_timeouts()` aufgerufen.
2. Für jeden Eintrag in der `services`-Map vergleicht die Engine die aktuelle Zeit mit `registration_time_secs + ttl_mins + grace_period_mins`.
3. Services, die ihr effektives TTL überschreiten, erzeugen eine `OcsfEvent`-Warnung (mögliche Entwendung oder veralteter Service).
4. Die `reported`-Flag auf `ServiceState` verhindert doppelte Warnungen für denselben veralteten Service.
5. Erzeugte Warnungen werden an alle Sinks weitergeleitet.

**Eingaben:** Aktuelle UTC-Zeit, `services`-Map, Gnadenfrist.
**Ausgaben:** Null oder mehrere `OcsfEvent`-Datensätze für veraltete Services.

### 2.5 Multi-Sink-Verteilungs-Flow

Jeder normalisierte Datensatz wird an jeden aktiven Sink geliefert. Die Sinks sind über Kanäle vom Erkennungspfad entkoppelt, sodass ein langsamer oder nicht erreichbarer Sink die Ereignisverarbeitung nicht blockiert.

**Schritt-für-Schritt:**

1. `dispatch_record` wird mit dem `OcsfEvent`, einer `Kind` (Event vs. andere) und den drei Sendern aufgerufen.
2. Der Datensatz wird serialisiert (OCSF JSON und/oder CEF-Format über `format_cef`).
3. Der serialisierte Datensatz wird an jeden aktiven Sender gesendet:
   - **Syslog** (`syslog_tx`): UDP/TCP an den konfigurierten Host/Port.
   - **HTTP** (`http_tx`): POST an die konfigurierte Webhook-URL.
   - **Kafka** (`kafka_tx`): Produce in das konfigurierte Topic.
4. Inaktive Sinks (nicht konfiguriert) sind No-Ops.

**Eingaben:** Ein `OcsfEvent`, die CLI-Formatpräferenz und die drei Kanal-Sender.
**Ausgaben:** An externe SIEM-Systeme gelieferte Datensätze.

```mermaid
flowchart LR
    Record["OcsfEvent-Aufzeichnung"] --> Serialize["Serialisierung zu OCSF JSON / CEF"]
    Serialize --> SyslogTx["syslog_tx-Kanal"]
    Serialize --> HttpTx["http_tx-Kanal"]
    Serialize --> KafkaTx["kafka_tx-Kanal"]
    SyslogTx --> SyslogTask["Syslog-Sendetask"]
    HttpTx --> HttpTask["HTTP-Sendetask"]
    KafkaTx --> KafkaTask["Kafka-Produzententask"]
    SyslogTask --> SIEM["SIEM-Endpunkt"]
    HttpTask --> SIEM
    KafkaTask --> SIEM
```

## 3. Fluss-Koordination und -Steuerung

### 3.1 Koordinierungsmechanismen für mehrere Module

Das System verwendet eine **Pipeline-Architektur** mit einer klaren Trennung der Zuständigkeiten in fünf Domänen:

1. **Domäne für Systemkonfiguration** (`cli.rs`, `config.rs`): Erzeugt die unveränderliche `DxlConfig`, die von allen anderen Domänen konsumiert wird.
2. **Domäne für Ereignisaufnahme** (`mqtt.rs`, `dxl.rs`, `tls.rs`): Verwaltet die MQTT-Verbindung und die Grenze des binären Protokolls.
3. **Domäne für Sicherheitsdetektion** (`detections.rs`): Der zustandsbehaftete Kern, der geparste Nachrichten konsumiert und Befunde erzeugt.
4. **Domäne für Ereignisnormalisierung** (`ocsf.rs`, `cef.rs`): Definiert das Ausgabedatenmodell und die Formatierung.
5. **Domäne für Ereignisverteilung** (`syslog.rs`, `http.rs`, `kafka.rs`): Verwaltet die ausgehende Netzwerk-I/O.

Die Koordination wird erreicht durch:
- **Wertübergabe**: `DxlConfig` wird per Referenz an den Engine- und Sink-Startprozess übergeben; `DxlMessage` wird an den Handler übergeben; `OcsfEvent` wird an den Dispatcher übergeben.
- **Channel-Sender**: Die drei Sink-Sender sind die einzigen Kommunikationsprimitive zwischen Tasks und bieten eine entkoppelte Übertragung ohne Backpressure.
- **Gemeinsam genutzte, veränderbare Engine**: Die `DetectionEngine` ist eine einzelne `&mut`-Referenz, die vom Hauptloop gehalten wird, sodass alle Zustandsänderungen durch die asynchrone Laufzeitumgebung serialisiert werden (keine Datenrennen, keine Sperren).

### 3.2 Zustandsverwaltung und Synchronisation

Die `DetectionEngine` ist die einzige Quelle der Wahrheit für den Detektionszustand:

| Zustand | Typ | Zweck |
|-------|------|---------|
| `services` | `HashMap<String, ServiceState>` | Verfolgt registrierte Dienste (guid, type, client_guid, Registrierungszeit, TTL, gemeldeter Flag) |
| `brokers` | `HashMap<String, Value>` | Verfolgt bekannte Broker für die Spoofing-Detektion |
| `client_rates` | `HashMap<String, VecDeque<i64>>` | Ratenverfolgung pro Client (begrenzt durch `MAX_RATE_KEYS = 10_000`) |
| `topic_rates` | `HashMap<String, VecDeque<i64>>` | Ratenverfolgung pro Topic |
| `allowed_thumbprints` | `Vec<String>` | Normalisierte Zertifikat-Allowlist |
| `sensitive_topics` | `Vec<String>` | Topics, die eine erhöhte Prüfung erfordern |
| `grace_period_mins` | `u32` | TTL-Gnadenfrist für die Detektion veralteter Dienste |

Da die Engine nur vom einzelnen Hauptloop-Task zugriffen wird, ist die Synchronisation implizit: Die `tokio`-Laufzeitumgebung serialisiert den Zugriff. Die Raten-Maps sind durch `MAX_RATE_KEYS` begrenzt, um ein unbeschränktes Speicherwachstum bei adversarialem Input zu verhindern.

### 3.3 Datenübergabe und -freigabe

- **Binär → Strukturiert**: `parse_dxl_message` wandelt rohe MessagePack-Bytes in eine `DxlMessage`-Struktur um. Die Nutzlast wird als rohe Bytes beibehalten und verzögert über `decode_payload_value` in JSON dekodiert, wobei Klartext-Nutzlasten (z. B. Widerrufslisten), die kein JSON sind, erhalten bleiben.
- **Strukturiert → Normalisiert**: `handle_dxl_message` und `process_event_with_cert` wandeln `DxlMessage` + Topic + Zertifikat in `OcsfEvent`-Werte um.
- **Normalisiert → Drahtformat**: `dispatch_record` serialisiert `OcsfEvent` in OCSF-JSON und/oder CEF über `format_cef`, bevor es gesendet wird.

### 3.4 Ausführungssteuerung und Planung

- **Async-Runtime**: `#[tokio::main]` stellt eine multithreaded Runtime bereit. Die Hauptschleife ist eine einzelne `async`-Aufgabe; die Sender der Senken starten ihre eigenen Hintergrundaufgaben.
- **Timeout-Interleaving**: `tokio::time::timeout(10s, eventloop.poll())` ist das Planungselement, das eine periodische TTL-Auswertung auch während inaktiver Phasen gewährleistet.
- **Keep-alive**: Ein 60-Sekunden-MQTT-Keep-alive hält die Verbindung aufrecht und löst die Reconnect-Logik bei Verbindungsverlust aus.
- **Request-Warteschlange**: Der `AsyncClient` wird mit einer Request-Warteschlange für 100 Nachrichten erstellt, die die Anzahl der ausstehenden ausgehenden Requests begrenzt.

```mermaid
flowchart TD
    subgraph MainTask["Haupt-Async-Aufgabe (einzelner Kontrollfaden)"]
        Loop["Haupt-Event-Loop"]
        Parse["parse_dxl_message"]
        Handle["handle_dxl_message"]
        Detect["DetectionEngine-Methoden"]
        Dispatch["dispatch_record"]
    end
    subgraph SinkTasks["Hintergrund-Sink-Aufgaben"]
        SyslogT["Syslog-Sender"]
        HttpT["HTTP-Sender"]
        KafkaT["Kafka-Producer"]
    end
    Loop --> Parse --> Handle --> Detect --> Dispatch
    Dispatch --> |channel| SyslogT
    Dispatch --> |channel| HttpT
    Dispatch --> |channel| KafkaT
```

## 4. Ausnahmebehandlung und Wiederherstellung

### 4.1 Fehlererkennung und -behandlung

Das System unterscheidet zwischen **fatalen Konfigurationsfehlern** (Prozessbeendigung) und **Laufzeitverarbeitungsfehlern** (protokolliert und übersprungen):

**Fatal (Exit-Code 2):**
- Fehlender Konfigurationspfad.
- Konfigurationsdatei nicht lesbar oder fehlerhaft (`DxlConfig::load`-Fehler).
- Leere Broker-Liste.
- Fehler beim Erstellen der MQTT-Optionen (z. B. nicht lesbares Zertifikat, falscher Pfad).

Diese werden bewusst mit `eprintln!` + `std::process::exit(2)` behandelt, anstatt Panics auszulösen, damit der Operator eine klare, den Dateinamen enthaltende Meldung anstelle eines Backtraces sieht.

**Laufzeit (protokolliert, Verarbeitung läuft weiter):**
- **DXL-Parse-Fehler**: `parse_dxl_message` gibt einen Fehler zurück; die Nachricht wird protokolliert und übersprungen. Die Schleife fährt mit dem nächsten Event fort.
- **Subscribe-/Sync-Fehler**: Wenn `subscribe_and_sync` nach dem `ConnAck` fehlschlägt, wird der Fehler protokolliert. Der Sensor verarbeitet weiterhin Events, verfügt jedoch möglicherweise nicht über eine vollständige Baseline.
- **Sink-Lieferungsfehler**: Fehler beim Senden über den Channel werden innerhalb jeder Sink-Task behandelt (protokolliert und je nach Implementierung wiederholt oder verworfen). Der Erkennungspfad wird niemals durch Sink-Fehler blockiert.

### 4.2 Mechanismen zur Ausnahmebehandlung

- **MQTT-Neuverbindung**: Der `rumqttc` `AsyncClient` behandelt die Neuverbindung intern. Bei einer Neuverbindung löst ein neuer `ConnAck` erneut `subscribe_and_sync` aus, wodurch Abonnements wiederhergestellt und der Registry-Zustand neu synchronisiert werden.
- **Neustart des Zustands**: Da die Registry-Synchronisierung bei jedem `ConnAck` erneut ausgegeben wird, werden die `services`- und `brokers`-Maps des Engines nach einem Verbindungsverlust aktualisiert, was die Erkennungsgenauigkeit wiederherstellt.
- **Gnadenfrist**: Die Einstellung `grace_period_mins` stellt einen Puffer bereit, bevor ein Service als veraltet markiert wird, was Fehlalarme bei vorübergehenden Netzwerkproblemen reduziert.

### 4.3 Design der Fehlertoleranzstrategie

- **Passive Überwachung**: Der Sensor abonniert und liest nur; er veröffentlicht niemals in das Fabric (außer Registry-Synchronisationsanfragen). Das bedeutet, dass ein Sensorausfall das Fabric oder seine Clients nicht stören kann.
- **Entkoppelte Sinks**: Jeder Sink ist eine unabhängige Hintergrund-Task. Ein Fehler in einem Sink (z. B. Kafka-Broker ausgefallen) beeinflusst die anderen oder den Erkennungspfad nicht.
- **Begrenzter Zustand**: `MAX_RATE_KEYS` begrenzt die Rate-Tracking-Maps und verhindert einen Speicherabgang durch eine Flut eindeutiger Client-/Topic-Identifikatoren.
- **Fail-open-Erkennung**: Wenn die `brokers`-Map des Engines leer ist (z. B. Synchronisierung noch nicht abgeschlossen), werden Spoofing-Prüfungen, die von bekannten Brokern abhängen, gelockert (die `!self.brokers.is_empty()`-Wächter), um Fehlalarme während des Starts zu vermeiden.

### 4.4 Fehlerwiederholung und Degradation

- **Retry auf Sink-Ebene**: Sink-Tasks können eine Wiederholungslogik für vorübergehende Netzwerkfehler implementieren (z. B. HTTP 5xx, Kafka-Broker nicht verfügbar). Das kanalbasierte Design ermöglicht es der Sink-Task, Daten zu puffern und Wiederholungen durchzuführen, ohne den Hauptlauf mit Backpressure zu belasten.
- **Erkennung von Degradation**: Wenn die Registry-Synchronisation unvollständig ist, degradiert die Engine kontrolliert:
  - Die Erkennung von gespooften Brokern wird gelockert, wenn keine Broker bekannt sind.
  - Die Erkennung veralteter Dienste ist nicht betroffen (sie hängt nur von der `services`-Map und der Zeit ab).
  - Die Erkennung von Zertifikaten und Chiffren ist nicht betroffen (sie hängt nur vom Nachrichteninhalt und der Konfiguration ab).
- **Kein Datenverlust bei Parse-Fehlern**: Eine einzelne fehlerhafte Nachricht wird übersprungen; alle nachfolgenden Nachrichten werden normal verarbeitet.

```mermaid
flowchart TD
    Start["Eingegangenes Ereignis"] --> Parse["parse_dxl_message"]
    Parse --> ParseOk{"Erfolg?"}
    ParseOk --> |Nein| LogSkip["Fehler protokollieren, Nachricht überspringen"]
    LogSkip --> Continue["Schleife fortsetzen"]
    ParseOk --> |Ja| Process["Klassifizieren und erkennen"]
    Process --> Dispatch["dispatch_record"]
    Dispatch --> SinkOk{"Sink-Zustellung OK?"}
    SinkOk --> |Ja| Continue
    SinkOk --> |Nein| SinkRetry["Sink-Aufgabe protokolliert / wiederholt"]
    SinkRetry --> Continue
    ConnLoss["MQTT-Verbindung verloren"] --> Reconnect["rumqttc verbindet neu"]
    Reconnect --> ConnAck2["Neues ConnAck"]
    ConnAck2 --> Resync["subscribe_and_sync stellt erneut aus"]
    Resync --> Continue
```

---

## 5. Implementierung der Kernprozesse

### 5.1 Kernalgorithmische Prozesse

#### 5.1.1 Erkennung von gefälschten Broker-Events

Dies ist die Erkennung mit der höchsten Priorität. Sie verhindert, dass ein Angreifer einen Broker imitiert, indem er auf Broker-Event-Themes publiziert.

**Algorithmus:**

1. Wenn das Topic mit `/mcafee/event/dxl/` beginnt:
   - **Legitimität des Topics prüfen**: Wenn das Topic nicht in `KNOWN_BROKER_EVENT_TOPICS` enthalten ist, wird eine „Spoofed Broker Event“-Warnung (nicht erkanntes Broker-Topic) ausgelöst. Sofort zurückkehren.
   - **Quellenidentität prüfen**: Wenn `source_client_id` leer ist, wird eine Warnung (nicht-Broker-Client mit leerer Quelle) ausgelöst. Sofort zurückkehren.
   - **Broker-Zustand-spezifische Prüfung** (Topic == `TOPIC_BROKER_STATE`):
     - Den behaupteten `guid` aus der Nutzlast extrahieren.
     - Als gefälscht kennzeichnen, wenn:
       - `source_client_id` ein hexadezimaler Thumbprint ist (Zertifikate sind keine Broker-IDs).
       - Der behauptete `guid` ein hexadezimaler Thumbprint ist.
       - Der behauptete `guid` nicht mit `source_client_id` übereinstimmt.
       - Die `brokers`-Map nicht leer ist und `source_client_id` kein bekannter Broker ist.
   - **Allgemeine Broker-Event-Prüfung** (andere Broker-Themes):
     - Wenn die `brokers`-Map nicht leer ist und `source_client_id` kein bekannter Broker ist, wird eine Warnung ausgelöst.

**Wesentliche Erkenntnis**: Die `!self.brokers.is_empty()`-Wächterfunktion stellt sicher, dass während des Startvorgangs (bevor die Synchronisation abgeschlossen ist) die Prüfung nicht angewendet wird, um Fehlalarme zu verhindern.

#### 5.1.2 Erkennung unbekannter Zertifikate

1. Bei Client-Connect-Events (`TOPIC_CLIENT_CONNECT`) den `certThumbprint` aus der Nutzlast extrahieren.
2. Den Thumbprint normalisieren (Doppelpunkte entfernen, in Kleinbuchstaben umwandeln).
3. Wenn der normalisierte Thumbprint nicht in `allowed_thumbprints` enthalten ist, wird eine „Unknown Certificate“-Warnung ausgelöst.

#### 5.1.3 Erkennung veralteter Chiffren

1. Die Nutzlast auf Informationen zum TLS-Chiffresatz untersuchen.
2. Chiffresätze, die mit `TLS_RSA_` beginnen und `ECDHE` (Forward Secrecy) nicht enthalten, als veraltet kennzeichnen.
3. Eine „Legacy Cipher“-Warnung auslösen.

#### 5.1.4 Erkennung veralteter Dienste (TTL-Polling)

1. Bei jedem 10-Sekunden-Polling wird über die `services`-Map iteriert.
2. Für jeden Dienst wird `effective_ttl = registration_time_secs + (ttl_mins + grace_period_mins) * 60` berechnet.
3. Wenn `now > effective_ttl` und `!reported` gilt, wird ein „Stale Service“-Alarm ausgelöst und `reported = true` gesetzt.

### 5.2 Datenverarbeitungs-Pipelines

Die Daten durchlaufen eine strikte Pipeline mit klar definierten Transformationen in jeder Stufe:

```
Raw MQTT bytes
  → [parse_dxl_message] → DxlMessage (structured)
  → [decode_payload_value] → serde_json::Value (payload)
  → [process_event_with_cert] → Vec<OcsfEvent> (findings)
  → [dispatch_record] → OCSF JSON / CEF string (wire format)
  → [sink tasks] → Syslog / HTTP / Kafka (external)
```

**DXL-Protokoll-Parsing** (`dxl.rs`):
- Verwendet das `rmp`-Crate für das MessagePack-Decoding.
- Liest zuerst Version und Nachrichtentyp, dann die gemeinsamen Felder (`message_id`, `source_client_id`, `source_broker_id`, `broker_ids`, `client_ids`, `payload`).
- Verzweigt basierend auf `message_type`:
  - `0` (Request): liest `reply_to_topic`, `service_id`.
  - `1` (Response) / `3` (Error): liest `request_message_id`, `error_code`, `error_message`.
  - `2` (Event): keine zusätzlichen Felder.
- Versionsabhängige Felder:
  - `version >= 1`: liest `other_fields` als Schlüssel-Wert-Array.
  - `version >= 2`: liest Tenant-GUIDs.
  - `version >= 3`: liest die Client-Instanz-ID.
- `encode_dxl_message` führt den umgekehrten Vorgang aus und sortiert die Schlüssel von `other_fields` für eine deterministische Ausgabe.

**OCSF-Normalisierung** (`ocsf.rs`):
- `OcsfEvent` ist ein Enum, das `NetworkActivity` (Klasse 4001), `ApiActivity` (Klasse 6003) und `DetectionFinding` (Klasse 2004) kapselt.
- Hilfsmethoden extrahieren gemeinsame Felder: `class_id`, `event_name`, `severity_id`, `principal`.
- `DetectionFinding` ist der primäre Ausgabetyp für Erkennungswarnungen und trägt den Befundnamen, die Beschreibung, die Schwere und den Principal (Angreifer-/Quellenidentität).

**CEF-Formatierung** (`cef.rs`):
- `format_cef` serialisiert ein `OcsfEvent` in das ArcSight-CEF-Format.
- Behandelt die CEF-spezifischen Escaping-Regeln für Header und Erweiterungen (z. B. Escaping von `|`, `\` und Zeilenumbrüchen).

### 5.3 Ausführung von Geschäftsregeln

Die Erkennungsregeln kodieren spezifische Geschäftslogik für die Sicherheit des OpenDXL-Fabrics:

| Regel | Auslöser | Geschäftliche Begründung |
|------|---------|-------------------|
| Gefälschte Broker-Veranstaltung | Nicht-Broker-Quelle auf Broker-Topic | Verhindert Fabric-Identitätsdiebstahl und unbefugte Registry-Manipulation |
| Unbekanntes Zertifikat | Connect-Veranstaltung mit nicht auf der Whitelist stehendem Thumbprint | Erkennt illegitime oder kompromittierte Clients |
| Veraltete Chiffre | `TLS_RSA_` ohne `ECDHE` | Identifiziert schwache Verschlüsselung ohne Vorwärtsgeheimhaltung |
| Veralteter Dienst | Dienst-TTL überschritten | Erkennt entwendete oder verwaiste Dienstregistrierungen |
| Zugriff auf sensibles Topic | Veranstaltung auf einem konfigurierten sensiblen Topic | Markiert Zugriffe auf hochrangige Ziele |

**Reihenfolge der Regelausführung** in `process_event_with_cert`:
1. Prüfung auf gefälschte Broker-Veranstaltung (höchste Priorität; gibt frühzeitig zurück, wenn ausgelöst).
2. Zertifikatsprüfung (bei Connect-Veranstaltungen).
3. Chiffreprüfung.
4. Verfolgung der Dienstregistrierung (aktualisiert die `services`-Map).
5. Ratenverfolgung (aktualisiert `client_rates` und `topic_rates`).

### 5.4 Technische Implementierungsdetails

#### 5.4.1 Async Event Loop

Die Haupt-Schleife verwendet `tokio::time::timeout`, um das MQTT-Polling mit der periodischen Erkennung zu verzahnen:

```rust
match tokio::time::timeout(Duration::from_secs(10), eventloop.poll()).await {
    Ok(Ok(notification)) => { /* process MQTT event */ }
    Ok(Err(e)) => { /* handle MQTT error */ }
    Err(_) => { /* timeout: run poll_timeouts */ }
}
```

Dieses Muster stellt sicher, dass:
- MQTT-Ereignisse verarbeitet werden, sobald sie eintreffen.
- TTL-Prüfungen unabhängig vom Ereignisverkehr alle 10 Sekunden ausgeführt werden.
- Die Schleife nie unendlich blockiert.

#### 5.4.2 Channel-basierte Sink-Architektur

Jeder Sink wird als Hintergrundtask gestartet, der einen Channel-Empfänger besitzt:

```rust
let syslog_tx = syslog::start_syslog_sender(&config).await;
let http_tx = http::start_http_sender(&config).await;
let kafka_tx = kafka::start_kafka_sender(&config).await;
```

Die Funktion `dispatch_record` sendet serialisierte Datensätze an jeden aktiven Sender. Wenn ein Sink nicht konfiguriert ist, ist sein Sender ein No-Op. Dieses Design:
- Entkoppelt die Erkennungsverzögerung von der Netzwerk-I/O.
- Ermöglicht unabhängige Fehlerbehandlung und Wiederholungen pro Sink.
- Skaliert auf zusätzliche Sinks, ohne den Erkennungspfad zu modifizieren.

#### 5.4.3 TLS-Konfiguration

Das Modul `tls.rs` implementiert eine benutzerdefinierte Zertifikatsprüfung:
- `verify_server_cert` ermöglicht eine flexible Hostname-Prüfung, während die Kettenvalidierung beibehalten wird.
- Der Flag `verify_hostname` aus der Konfiguration steuert, ob der Hostname des Brokers mit dem Zertifikat abgeglichen wird.
- `tls_min_version` erzwingt eine minimale TLS-Version (1.2 oder 1.3).

#### 5.4.4 Konfigurationsanalyse

Das Modul `config.rs` verarbeitet die INI-Analyse mit:
- Groß-/Kleinschreibung-unabhängigen Suchen für Sektionen und Schlüssel.
- Broker-Analyse aus semikolongetrennten Zeichenketten (2, 3 oder 4 Teile: `port;host`, `id;port;host`, `id;port;host;ip`).
- Auflösung relativer Pfade für Zertifikate (bezogen auf das Verzeichnis der Konfigurationsdatei).
- Normalisierung von Thumbprints (Doppelpunkte entfernt, in Kleinbuchstaben umgewandelt).
- Generierung einer Standard-`client_id` (zufällige UUID).

#### 5.4.5 Leistungsmerkmale

- **Einzelthread-Erkennung**: Der Erkennungsmotor wird von einer einzelnen asynchronen Aufgabe abgerufen, wodurch Lock-Kontention vermieden wird. Der auf HashMap basierende Zustand bietet eine durchschnittliche O(1)-Suche für Dienste und Broker.
- **Begrenzte Ratenverfolgung**: `MAX_RATE_KEYS = 10_000` begrenzt die Raten-Maps und verhindert ein unbegrenztes Speicherwachstum.
- **Lazy-Payload-Dekodierung**: Die DXL-Payload wird als rohe Bytes gehalten und nur bei Bedarf in JSON dekodiert, was unnötige Deserialisierung für Nachrichten vermeidet, die keine Payload-Inspektion erfordern.
- **Channel-Backpressure**: Das channelbasierte Sink-Design bietet natürlichen Backpressure; wenn ein Sink langsam ist, füllt sich der Channel-Puffer, aber die Hauptschleife wird nicht blockiert (der Sendevorgang ist nicht blockierend oder der Channel ist unbegrenzt).
- **Nachrichtenwarteschlange**: Der `AsyncClient` wird mit einer 100-Nachrichten-Request-Warteschlange erstellt, was die Anzahl der ausstehenden ausgehenden Requests begrenzt und Speichererschöpfung bei hohen Request-Raten verhindert.

```mermaid
sequenceDiagram
    participant Loop_T as Main Loop
    participant Parser as DXL Parser
    participant Engine as Detection Engine
    participant OCSF as OCSF Normalizer
    participant CEF as CEF Formatter
    participant Syslog as Syslog Sink
    participant HTTP as HTTP Sink
    participant Kafka as Kafka Sink
    Loop_T->>Parser: parse_dxl_message(raw bytes)
    Parser-->>Loop_T: DxlMessage
    Loop_T->>Engine: process_event_with_cert(topic, payload, source, cert)
    Engine-->>Loop_T: Vec of OcsfEvent
    Loop_T->>OCSF: serialize to OCSF JSON
    Loop_T->>CEF: format_cef(ocsf_event)
    Loop_T->>Syslog: send(cef_string)
    Loop_T->>HTTP: send(ocsf_json)
    Loop_T->>Kafka: send(ocsf_json)
    Note over Syslog, Kafka: Sinks run as background tasks
```

## Zusammenfassung

Der opendxl-siem-sensor implementiert einen sauberen, pipelinebasierten Workflow für die Sicherheitsüberwachung. Seine Kernstärke liegt in der Trennung der Aufgabenbereiche für Ingestion, Erkennung, Normalisierung und Verteilung, kombiniert mit einem zustandsbehafteten Erkennungsmotor, der hochpräzise Alerts mit geringem Rauschen bereitstellt. Die asynchrone Architektur mit timeoutgesteuertem Polling gewährleistet sowohl eine reaktive Ereignisverarbeitung als auch eine periodische Zustandsbewertung. Das kanalbasierte Sink-Design bietet Fehlerisolierung und Skalierbarkeit. Die fail-fast-Konfigurationsbehandlung und die elegante Degradation bei teilweisem Zustand machen das System robust für den Produktiveinsatz in Umgebungen der Sicherheitsoperation.