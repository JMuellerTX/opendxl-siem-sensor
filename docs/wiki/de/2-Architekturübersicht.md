# Dokumentation der Systemarchitektur

## 1. Architekturübersicht

### 1.1 Designphilosophie der Architektur
Der `opendxl-siem-sensor` ist als **passiver, schlanker und nicht-intrusiver** Sicherheitsüberwachungsagent für OpenDXL-Fabrics konzipiert. Die zentrale Designphilosophie basiert auf **Beobachtbarkeit ohne Störung**: Der Sensor verbindet sich mit dem Fabric als standardmäßiger MQTT-Subscriber und stellt sicher, dass seine Anwesenheit das Verhalten bestehender Endpoint-Sicherheitsagenten oder Broker nicht verändert.

Die wichtigsten Designprinzipien umfassen:
- **Passive Überwachung**: Der Sensor agiert nicht als Broker und verändert die Fabric-Topologie nicht. Er konsumiert ausschließlich Ereignisse und gewährleistet so eine null Auswirkung auf produktive Sicherheitsoperationen.
- **Zustandsbehaftete Erkennung**: Im Gegensatz zu einfachen Log-Forwardern verwaltet der Sensor internen Zustand (Diensteregister, Client-Raten, Zertifikats-Allowlists), um hochpräzise Anomalieerkennung durchzuführen, beispielsweise zur Identifizierung von Service-Hijacking oder gefälschten Broker-Ereignissen.
- **Standardisierte Ausgabe**: Alle Sicherheitsbefunde werden in branchenübliche Formate (OCSF und CEF) normalisiert, um eine nahtlose Integration mit führenden SIEM-Plattformen (ArcSight, Splunk usw.) zu ermöglichen, ohne dass benutzerdefinierte Parsing-Regeln erforderlich sind.
- **Modulare Pipeline**: Die Architektur folgt einer strengen linearen Pipeline: **Ingestion → Erkennung → Normalisierung → Distribution**. Diese Trennung der Verantwortlichkeiten ermöglicht das unabhängige Skalieren, Testen und Erweitern jeder Stufe.

### 1.2 Kernarchitekturmuster
Das System verwendet ein Muster der **linearen Ereignispipeline**, das von einer asynchronen Laufzeitumgebung gesteuert wird.

1.  **Single-Actor-Event-Loop**: Die Kernlaufzeitumgebung ist eine einzelne `tokio`-Async-Task, die den MQTT-Client besitzt. Dies vereinfacht das Concurrent-Management und stellt eine geordnete Verarbeitung der Ereignisse aus dem Fabric sicher.
2.  **Zweistufige Erkennung**:
    - **Stufe 1 (Aktivitätsprotokollierung)**: Normalisiert rohe DXL-Nachrichten in OCSF-`NetworkActivity`- oder `ApiActivity`-Ereignisse für Audit-Trails.
    - **Stufe 2 (Anomalieerkennung)**: Führt dieselben Daten in einen zustandsbehafteten `DetectionEngine` ein, um Bedrohungen zu identifizieren, und erzeugt OCSF-`DetectionFinding`-Ereignisse.
3.  **Konfigurationsgesteuerte Sinks**: Ausgabe-Kanäle (Syslog, Kafka, HTTP) werden dynamisch basierend auf der Konfiguration initialisiert. Dies ermöglicht die Bereitstellung des Sensors in minimalen Konfigurationen (z. B. nur stdout) oder in vollständig integrierten Umgebungen (Multi-Sink).
4.  **Fehlertolerante Zustandsynchronisation**: Bei der Verbindung fragt der Sensor aktiv die Diensteregister und Broker-Register ab, um einen Baseline-Zustand zu etablieren. Dies stellt sicher, dass die Erkennungslogik über den erforderlichen Kontext verfügt, um zwischen legitimen und anomalen Verhaltensweisen zu unterscheiden.

### 1.3 Übersicht des Technologie-Stacks
Der Sensor ist in **Rust** implementiert und nutzt dessen Merkmale in Bezug auf Speichersicherheit und Leistung für ein sicherheitskritisches Tool.

| Komponente | Technologie | Zweck |
| :--- | :--- | :--- |
| **Sprache** | Rust | Kernimplementierung, Speichersicherheit, Leistung |
| **Async-Runtime** | `tokio` | Konkurrierende Ereignisverarbeitung, nicht blockierende E/A |
| **MQTT-Client** | `rumqttc` | Asynchroner MQTT-3.1.1/5.0-Client für Fabric-Konnektivität |
| **TLS** | `rustls` / `rustls-webpki` | Sichere Transportebene (TLS 1.2/1.3), benutzerdefinierte Hostname-Verifizierung |
| **Protokoll-Codec** | `rmp` (MessagePack) | Parsing und Kodierung binärer DXL-Protokollnachrichten |
| **Konfiguration** | `rust-ini` | Parsing von `dxlclient.config`-Dateien im INI-Format |
| **HTTP-Client** | `reqwest` | Webhook-Sink für HTTP-basierte SIEM-Integration |
| **Kafka-Client** | `rdkafka` | Optionaler Kafka-Producer für Streaming mit hoher Durchsatzrate |
| **Serialisierung** | `serde` / `serde_json` | JSON-Serialisierung für OCSF-Ereignisse |
| **Logging** | `env_logger` / `log` | Strukturiertes Logging, gesteuert durch `RUST_LOG` |

---

## 2. Systemkontext

### 2.1 Systempositionierung und Mehrwert
Der `opendxl-siem-sensor` dient als **Security Information and Event Management (SIEM)-Brücke** für auf OpenDXL basierende Endpoint-Security-Fabrics. Er bietet Echtzeit-Einblicke in die Fabric-Gesundheit und die Sicherheitslage, indem er:
- unbefugten Zugriff erkennt (unbekannte Zertifikate, gefälschte Identitäten).
- schwache Verschlüsselung identifiziert (veraltete TLS-Ziffern).
- die Integrität von Diensten überwacht (TTL-Abläufe, Hijacking-Versuche).
- standardisierte Ereignisse für Korrelation und Alarmierung in Unternehmens-SIEMs exportiert.

### 2.2 Benutzerrollen und Szenarien
| Rolle | Beschreibung | Wichtige Anforderungen |
| :--- | :--- | :--- |
| **SOC-Analyst** | Überwacht Sicherheitsereignisse und untersucht Alarme. | Standardisierte CEF/OCSF-Formate, hochpräzise Erkennung, Alarmierung mit geringem Rauschen. |
| **Endpoint-Security-Administrator** | Verwaltet die OpenDXL-Fabric und die Broker-Integrität. | Passives Monitoring (ohne Störungen), Standard-Konfigurationsdateien, Einblicke in den Status von Diensten/Zertifikaten. |
| **Security-Architekt** | Entwirft die unternehmensweite Sicherheitslage und die SIEM-Integration. | Unterstützung mehrerer Sinks (Syslog, Kafka, HTTP), OCSF-Konformität, flexible TLS-Verifizierung. |

### 2.3 Interaktionen mit externen Systemen
Der Sensor interagiert mit drei primären externen Systemen:
1.  **OpenDXL Broker**: Der zentrale Message-Broker. Der Sensor verbindet sich über **MQTT über TLS** als passiver Subscriber. Er abonniert Registry-Themen (`/mcafee/event/dxl/#`) und sensible Themen.
2.  **SIEM-System**: Empfängt normalisierte Events über **Syslog (UDP/TCP)**, **Kafka** oder **HTTP Webhook**. Beispiele sind ArcSight, Splunk oder benutzerdefinierte SIEMs.
3.  **Kafka-Cluster**: Optionaler Message-Broker mit hoher Durchsatzrate für das Streaming von Events an nachgelagerte Consumer oder Data Lakes.

### 2.4 Definition der Systemgrenzen
**Enthaltene Komponenten:**
- MQTT-Client mit TLS-Unterstützung.
- DXL-Protokoll-Parser (MessagePack).
- Sicherheits-Erkennungs-Engine (zustandsbehaftet).
- OCSF-Event-Normalisierung und CEF-Formatierung.
- Ausgabe-Sinks: Syslog, Kafka, HTTP Webhook.
- CLI-Schnittstelle und Konfigurations-Loader.

**Nicht enthaltene Komponenten:**
- OpenDXL-Broker-Implementierung.
- Endpoint-Sicherheits-Agenten (z. B. Trellix EPO).
- SIEM-Korrelations-Engine.
- Zertifikatsstellen- (CA-)Verwaltung.
- Benutzeroberfläche (GUI).

### 2.5 Systemkontextdiagramm

```mermaid
C4Context
    title System Context Diagram for OpenDXL SIEM Sensor

    Person(soc_analyst, "SOC Analyst", "Überwacht Sicherheitsereignisse und untersucht Warnungen")
    Person(sec_admin, "Endpoint Security Admin", "Verwaltet OpenDXL-Fabric und Broker-Integrität")
    Person(sec_architect, "Security Architect", "Entwirft Sicherheitslage und SIEM-Integration")

    System_Boundary(sensor_boundary, "OpenDXL SIEM Sensor") {
        System(sensor, "OpenDXL SIEM Sensor", "Passiver Rust-basierter Sensor, der die OpenDXL-Fabric überwacht, Anomalien erkennt und OCSF/CEF-Ereignisse exportiert")
    }

    System_Ext(opendxl_broker, "OpenDXL Broker", "Zentraler MQTT-Broker für die OpenDXL-Fabric")
    System_Ext(siem, "SIEM System", "Empfängt normalisierte Ereignisse für Korrelation und Alarmierung (z. B. ArcSight, Splunk)")
    System_Ext(kafka_cluster, "Kafka Cluster", "Optionaler Nachrichtenbroker für Event-Streaming mit hoher Durchsatzrate")

    Rel(soc_analyst, siem, "Sieht Warnungen", "Web UI")
    Rel(sec_admin, sensor, "Konfiguriert", "INI-Datei / CLI")
    Rel(sec_architect, sensor, "Integriert", "Architekturdesign")

    Rel(sensor, opendxl_broker, "Abonniert Ereignisse", "MQTT über TLS")
    Rel(sensor, siem, "Sendet normalisierte Ereignisse", "Syslog / HTTP / Kafka")
    Rel(sensor, kafka_cluster, "Veröffentlicht Ereignisse", "Kafka-Protokoll")
    
    UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

---

## 3. Container-Ansicht

### 3.1 Aufteilung in Domänenmodule
Das System ist in fünf klar abgegrenzte Domänen unterteilt, die jeweils spezifische Verantwortlichkeiten übernehmen:

1.  **Domäne für Systemkonfiguration**: Verarbeitet die CLI-Auswertung und das Laden der INI-Konfiguration.
2.  **Domäne für Ereignisaufnahme**: Verwaltet die MQTT-Verbindung, die TLS-Einrichtung und die Auswertung des DXL-Protokolls.
3.  **Domäne für Sicherheitsanalyse**: Enthält die Kernlogik für die zustandsbehaftete Anomalieerkennung.
4.  **Domäne für Ereignisnormalisierung**: Wandelt interne Ereignisse in die Formate OCSF und CEF um.
5.  **Domäne für Ereignisverteilung**: Leitet normalisierte Ereignisse an externe Senken weiter.

### 3.2 Architekturdiagramm des Containers

```mermaid
C4Container
    title Containerdiagram für OpenDXL SIEM Sensor

    Person(user, "Operator", "Führt den Sensor über die CLI aus")

    System_Ext(broker, "OpenDXL Broker", "MQTT-Broker")
    System_Ext(siem, "SIEM", "Security Information and Event Management")

    Container_Boundary(sensor, "OpenDXL SIEM Sensor") {
        Container(cli, "CLI-Schnittstelle", "Rust", "Parst Argumente und Umgebungsvariablen")
        Container(config, "Konfigurationslader", "Rust", "Lädt und validiert INI-Konfigurationsdateien")
        
        Container(mqtt_client, "MQTT-Client", "Rust (rumqttc)", "Verwaltet MQTT-Verbindung und TLS")
        Container(dxl_parser, "DXL-Protokoll-Parser", "Rust (rmp)", "Parst binäre MessagePack-DXL-Nachrichten")
        
        Container(detection_engine, "Erkennungsmotor", "Rust", "Zustandsbehaftete Analyse für Sicherheitsanomalien")
        Container(ocsf_model, "OCSF-Normalisierer", "Rust (serde)", "Normalisiert Ereignisse in OCSF-Strukturen")
        Container(cef_formatter, "CEF-Formatter", "Rust", "Formatiert OCSF-Ereignisse in ArcSight CEF")
        
        Container(syslog_sink, "Syslog-Sender", "Rust", "Sendet Ereignisse über UDP/TCP Syslog")
        Container(kafka_sink, "Kafka-Producer", "Rust (rdkafka)", "Veröffentlicht Ereignisse in Kafka (Optional)")
        Container(http_sink, "HTTP-Webhook-Sender", "Rust (reqwest)", "Leitet Ereignisse über HTTP POST weiter")
    }

    Rel(user, cli, "Führt aus", "CLI-Argumente")
    Rel(cli, config, "Stellt Konfigurationspfad bereit", "")
    Rel(config, mqtt_client, "Stellt TLS/Broker-Konfiguration bereit", "")
    Rel(config, detection_engine, "Stellt Erkennungsparameter bereit", "")
    Rel(config, syslog_sink, "Stellt Syslog-Konfiguration bereit", "")
    Rel(config, kafka_sink, "Stellt Kafka-Konfiguration bereit", "")
    Rel(config, http_sink, "Stellt Webhook-Konfiguration bereit", "")

    Rel(mqtt_client, broker, "Verbindet über MQTT/TLS", "")
    Rel(broker, mqtt_client, "Veröffentlicht DXL-Ereignisse", "MQTT")
    Rel(mqtt_client, dxl_parser, "Reicht rohe Nutzlast weiter", "")
    Rel(dxl_parser, detection_engine, "Reicht geparste DxlMessage weiter", "")
    Rel(dxl_parser, ocsf_model, "Reicht geparste DxlMessage weiter", "")
    
    Rel(detection_engine, ocsf_model, "Erzeugt Erkennungsergebnisse", "")
    Rel(ocsf_model, cef_formatter, "Reicht OCSF-Ereignisse weiter", "")
    
    Rel(cef_formatter, syslog_sink, "Sendet CEF/OCSF", "")
    Rel(cef_formatter, kafka_sink, "Sendet CEF/OCSF", "")
    Rel(cef_formatter, http_sink, "Sendet CEF/OCSF", "")
    
    Rel(syslog_sink, siem, "Syslog-Protokoll", "")
    Rel(kafka_sink, siem, "Kafka-Protokoll", "")
    Rel(http_sink, siem, "HTTP-Protokoll", "")

    UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

### 3.3 Speicherdesign
Der Sensor ist **auf der Festplatte zustandslos**, aber **im Speicher zustandsbehaftet**.
- **Zustand im Speicher**: Die `DetectionEngine` verwaltet `HashMap`s für:
    - `services`: Service-GUIDs, Registrierungszeiten und TTLs.
    - `brokers`: Bekannte Broker-Identitäten.
    - `client_rates`: Gleitende Fensterzähler für die Nachrichtenraten der Clients.
    - `topic_rates`: Gleitende Fensterzähler für die Nachrichtenraten der Topics.
    - `allowed_thumbprints`: Menge der autorisierten Zertifikats-Thumbprints.
- **Kein persistenter Speicher**: Der Sensor schreibt nicht in eine lokale Datenbank. Der gesamte Zustand wird bei der erneuten Verbindung aus dem Registry der Fabric rekonstruiert.

### 3.4 Kommunikation zwischen Domänenmodulen
- **Configuration → Ingestion/Detection/Distribution**: Konfigurationsdaten werden bei der Initialisierung über Rust-Strukturen (`DxlConfig`) übergeben.
- **Ingestion → Detection/Normalization**: Geparste `DxlMessage`-Strukturen werden direkt an die `DetectionEngine` und das `OcsfModel` übergeben.
- **Detection/Normalization → Distribution**: Normalisierte `OcsfEvent`-Strukturen werden in Strings (JSON oder CEF) serialisiert und über asynchrone Kanäle (`tokio::sync::mpsc`) an die Sink-Tasks gesendet.

---

## 4. Komponentenansicht

### 4.1 Kernfunktionale Komponenten

#### 4.1.1 Detection Engine (`detections.rs`)
Die komplexeste Komponente (Komplexität 0.9). Es handelt sich um eine zustandsbehaftete Engine, die Ereignisse verarbeitet, um Anomalien zu identifizieren.
- **Hauptverantwortlichkeiten**:
    - Verfolgung von Service-Registrierungen und TTLs.
    - Validierung von Zertifikats-Thumbprints anhand einer Allowlist.
    - Erkennung von gefälschten Broker-Ereignissen (nicht-Broker-Clients, die auf Broker-Topics veröffentlichen).
    - Überwachung der Nachrichtenraten von Clients und Topics auf Anomalien.
    - Identifizierung von Legacy-TLS-Ziffernfolgen.
- **Wichtige Funktionen**:
    - `process_event_with_cert`: Haupteinstiegspunkt für die Ereignisanalyse.
    - `poll_timeouts`: Periodische Prüfung auf abgelaufene Service-TTLs.
    - `report_spoofed_broker_event`: Spezifischer Handler für die Spoofing-Erkennung.

#### 4.1.2 DXL Protocol Parser (`dxl.rs`)
Verarbeitet die binäre Protokollebene.
- **Hauptverantwortlichkeiten**:
    - Dekodieren von MessagePack-Payloads in `DxlMessage`-Strukturen.
    - Unterstützung des DXL v3-Protokolls.
    - Extrahieren von Metadaten (Client-ID, Topic, Payload).
- **Wichtige Funktionen**:
    - `parse_dxl_message`: Wandelt Rohbytes in strukturierte Daten um.
    - `encode_dxl_message`: Wird für Registry-Abfragen während der Synchronisation verwendet.

#### 4.1.3 OCSF Normalizer (`ocsf.rs`)
Definiert das Datenmodell für die standardisierte Ausgabe.
- **Hauptverantwortlichkeiten**:
    - Zuordnung von DXL-Ereignissen zu OCSF-Klassen (`NetworkActivity`, `ApiActivity`, `DetectionFinding`).
    - Zuweisen von Schweregraden und Ereignisnamen.
- **Wichtige Strukturen**:
    - `OcsfEvent`: Basisstruktur für alle Ausgabeereignisse.
    - `OcsfMetadata`: Gemeinsame Felder (Zeitstempel, Version, Klassen-ID).

### 4.2 Technische Unterstützungskomponenten

#### 4.2.1 MQTT Client Management (`mqtt.rs`)
- **Hauptverantwortlichkeiten**:
    - Erstellen von `MqttOptions` mit TLS-Konfiguration.
    - Handhabung des Broker-Failovers (Prüfen mehrerer Endpoints).
    - Verwaltung der Abonnementen zu Topics.
- **Wichtige Funktionen**:
    - `build_mqtt_options`: Konfiguriert den `rumqttc`-Client.
    - `select_broker_endpoint`: Implementiert TCP-Prüfungen für den Failover.

#### 4.2.2 TLS Verification (`tls.rs`)
- **Hauptverantwortlichkeiten**:
    - Implementierung eines benutzerdefinierten `NoHostnameVerifier`, um Verbindungen zu Brokern mit nicht übereinstimmenden DNS-Namen zu ermöglichen, während die Zertifikatskette weiterhin validiert wird.
    - Unterstützung von TLS 1.2 und 1.3.
- **Wichtige Funktionen**:
    - `verify_server_cert`: Benutzerdefinierte Validierungslogik.

#### 4.2.3 Configuration Loader (`config.rs`)
- **Hauptverantwortlichkeiten**:
    - Parsen von INI-Dateien mit `rust-ini`.
    - Normalisierung von Zertifikats-Thumbprints (Kleinbuchstaben, Entfernen von Doppelpunkten).
    - Extrahieren von Erkennungsparametern (sensible Topics, erlaubte Thumbprints).
- **Wichtige Funktionen**:
    - `DxlConfig::load`: Haupteinstiegspunkt für das Laden der Konfiguration.

### 4.3 Interaktionsbeziehungen zwischen Komponenten

```mermaid
C4Component
    title Komponentendiagramm für Kernmodule

    Container_Boundary(core, "Kernlaufzeitumgebung") {
        Component(main_loop, "Hauptereignisschleife", "Rust", "Orchestriert die Tokio-Laufzeitumgebung und die MQTT-Ereignisschleife")
        Component(mqtt_client, "MQTT-Client", "Rust", "Verarbeitet die MQTT-Verbindung und den Paketempfang")
        Component(dxl_parser, "DXL-Parser", "Rust", "Parst MessagePack-Payloads")
        Component(detection_engine, "Erkennungsengine", "Rust", "Zustandsbehaftete Anomalieerkennung")
        Component(ocsf_normalizer, "OCSF-Normalisierer", "Rust", "Normalisiert Ereignisse zu OCSF")
        Component(cef_formatter, "CEF-Formatter", "Rust", "Formatiert OCSF zu CEF")
    }

    Container_Boundary(sinks, "Ausgabekanäle") {
        Component(syslog_sender, "Syslog-Sender", "Rust", "Sendet Ereignisse über Syslog")
        Component(kafka_sender, "Kafka-Sender", "Rust", "Sendet Ereignisse über Kafka")
        Component(http_sender, "HTTP-Sender", "Rust", "Sendet Ereignisse über HTTP")
    }

    Rel(main_loop, mqtt_client, "Abfragt Ereignisse", "")
    Rel(mqtt_client, dxl_parser, "Übergibt Rohdaten", "")
    Rel(dxl_parser, detection_engine, "Übergibt DxlMessage", "")
    Rel(dxl_parser, ocsf_normalizer, "Übergibt DxlMessage", "")
    Rel(detection_engine, ocsf_normalizer, "Erzeugt Befunde", "")
    Rel(ocsf_normalizer, cef_formatter, "Übergibt OCSF-Ereignisse", "")
    
    Rel(cef_formatter, syslog_sender, "Sendet formatierte Ereignisse", "")
    Rel(cef_formatter, kafka_sender, "Sendet formatierte Ereignisse", "")
    Rel(cef_formatter, http_sender, "Sendet formatierte Ereignisse", "")

    UpdateLayoutConfig($c4ShapeInRow="3", $c4BoundaryInRow="1")
```

---

## 5. Wichtige Prozesse

### 5.1 Kernfunktionsprozess: Verarbeitung von Sicherheitsereignissen

Dies ist der primäre Workflow des Sensors.

1.  **Initialisierung**:
    - CLI-Argumente parsen (`cli.rs`).
    - INI-Konfiguration laden (`config.rs`).
    - Ausgabekanäle (Syslog, Kafka, HTTP) als Hintergrundtasks initialisieren.
2.  **Verbindung & Synchronisation**:
    - MQTT-Verbindung mit TLS herstellen (`mqtt.rs`, `tls.rs`).
    - Abonnieren der Topics: `/mcafee/event/dxl/#`, `/mcafee/client/{client_id}` und konfigurierte sensible Topics.
    - Abfragen der Service- und Broker-Register, um den Zustand der `DetectionEngine` zu initialisieren.
3.  **Ereignisschleife**:
    - MQTT-`Publish`-Paket empfangen.
    - Binäre DXL-Nachricht parsen (`dxl.rs`).
    - **Prüfung auf Spoofing**: Falls der Envelope anzeigt, dass ein Nicht-Broker-Client auf einem Broker-Topic publiziert, als `Spoofed Broker Event` markieren.
    - **Ereignisverarbeitung**:
        - OCSF-`NetworkActivity`- oder `ApiActivity`-Ereignis generieren.
        - In die `DetectionEngine` übergeben, um Anomalien zu prüfen (unbekanntes Zertifikat, Legacy-Cipher, Ratenanomalie usw.).
        - Falls eine Anomalie erkannt wird, OCSF-`DetectionFinding`-Ereignis generieren.
    - **Weiterleitung**:
        - Ereignisse als CEF oder OCSF JSON formatieren.
        - Über asynchrone Kanäle an alle aktiven Ausgabekanäle senden.
4.  **Timeout-Abfrage**:
    - Alle 10 Sekunden `detection_engine.poll_timeouts()` aufrufen, um abgelaufene Service-TTLs zu prüfen.
    - Falls ein Service ohne erneute Registrierung abgelaufen ist, eine `Service TTL Expired`-Erkennung generieren.

### 5.2 Technischer Verarbeitungsworkflow: Herstellen der TLS-Verbindung

1.  **Zertifikate laden**: CA-Kette, Client-Zertifikat und privaten Schlüssel aus PEM-Dateien lesen.
2.  **TLS konfigurieren**: Minimale TLS-Version festlegen (1.2 oder 1.3).
3.  **Hostname-Verifizierung**:
    - Falls `verify_hostname` auf `true` gesetzt ist, die Standard-Verifizierung von rustls verwenden.
    - Falls `verify_hostname` auf `false` gesetzt ist, `NoHostnameVerifier` verwenden, um Verbindungen zu Brokern mit nicht übereinstimmenden DNS-Namen zu erlauben (häufig in internen Fabrics).
4.  **MQTT-Optionen erstellen**: TLS-Konfiguration mit Broker-Host/Port kombinieren.
5.  **Verbinden**: MQTT-Verbindung herstellen.

### 5.3 Datenflusspfade

```mermaid
sequenceDiagram
    participant Broker as OpenDXL Broker
    participant MQTT as MQTT Client
    participant Parser as DXL Parser
    participant Engine as Detection Engine
    participant Normalizer as OCSF Normalizer
    participant Sinks as Output Sinks

    Broker->>MQTT: DXL-Nachricht veröffentlichen
    MQTT->>Parser: Rohdaten (MessagePack)
    Parser->>Parser: In DxlMessage parsen
    Parser->>Engine: DxlMessage
    Parser->>Normalizer: DxlMessage
    
    Engine->>Engine: Status prüfen (Zertifikate, Raten, TTLs)
    alt Anomalie erkannt
        Engine->>Normalizer: DetectionFinding
    end
    
    Normalizer->>Normalizer: OcsfEvent erstellen
    Normalizer->>Sinks: OcsfEvent (JSON/CEF)
    Sinks->>Sinks: An Syslog/Kafka/HTTP senden
```

### 5.4 Mechanismen zur Fehlerbehandlung
- **Verbindungsfehler**: Der Sensor versucht, sich mit mehreren Broker-Endpoints zu verbinden (Failover). Wenn alle Versuche fehlschlagen, wird der Prozess mit dem Exit-Code `2` beendet.
- **Parse-Fehler**: Ungültige DXL-Nachrichten werden protokolliert und verworfen. Sie führen nicht zu einem Absturz des Sensors.
- **Sink-Fehler**: Wenn ein Sink (z. B. Syslog) beim Senden fehlschlägt, wird der Fehler protokolliert. Der Sensor setzt die Verarbeitung von Ereignissen fort, um Datenverluste in der Hauptpipeline zu vermeiden.
- **Konfigurationsfehler**: Fehlende oder ungültige Konfigurationsdateien führen zum Exit-Code `2`.

---

## 6. Technische Implementierung

### 6.1 Implementierung des Kernmoduls

#### 6.1.1 Zustandsverwaltung der Erkennungseinheit
Die `DetectionEngine` verwendet `HashMap`s für eine effiziente Zustandsabfrage:
- `services: HashMap<String, ServiceState>`: Ordnet Service-GUIDs deren Registrierungszeitpunkt und TTL zu.
- `client_rates: HashMap<String, SlidingWindow>`: Verfolgt die Nachrichtenraten pro Client.
- `topic_rates: HashMap<String, SlidingWindow>`: Verfolgt die Nachrichtenraten pro Topic.

**Implementierung des Sliding Window**:
- Verwendet eine einfache Deque oder einen zeitstempelbasierten Zähler, um Nachrichten innerhalb eines 1-Minuten-Fensters zu verfolgen.
- Wenn die Anzahl > 100 ist, wird `Client Rate Anomaly` oder `Topic Rate Anomaly` ausgelöst.

#### 6.1.2 Erkennung von gefälschten Broker-Ereignissen
- **Logik**: Prüfen, ob die `source_client_id` im DXL-Envelope mit einer bekannten Broker-ID übereinstimmt.
- **Zusätzliche Prüfung**: Wenn das Topic `/mcafee/event/dxl/#` ist und das Envelope `dxl.certs` enthält (was auf einen Client und nicht auf einen Broker hinweist), wird das Ereignis als gefälscht markiert.
- **Aktion**: Das Ereignis wird für die Normalisierung abgelehnt, es wird jedoch eine `Spoofed Broker Event`-Erkennung erzeugt.

#### 6.1.3 Überwachung der Service-TTL
- **Logik**: Bei jedem `poll_timeouts`-Aufruf (alle 10 s) wird durch `services` iteriert.
- **Prüfung**: Wenn `current_time > registration_time + ttl + grace_period` gilt, wird `Service TTL Expired` markiert.
- **Grace Period**: Über `ServiceTtlGracePeriodMins` konfigurierbar, um Fehlalarme bei kurzen Netzwerkunterbrechungen zu vermeiden.

### 6.2 Design des zentralen Algorithmus

#### 6.2.1 Broker-Failover-Algorithmus
1.  Durchlaufen der konfigurierten Broker-Endpoints.
2.  Für jeden Endpoint wird eine TCP-Verbindung mit einer Timeout-Dauer von 1,5 s versucht.
3.  Bei Erfolg wird dieser Endpoint ausgewählt und die MQTT-Verbindung fortgesetzt.
4.  Falls alle Versuche fehlschlagen, wird mit einem Fehler beendet.

#### 6.2.2 Normalisierung des Zertifikat-Thumbprints
- **Eingabe**: Zertifikat-Thumbprint-String (z. B. `AA:BB:CC:DD`).
- **Verarbeitung**: Entfernen der Doppelpunkte, Konvertierung in Kleinschreibung.
- **Ausgabe**: Normalisierter String (z. B. `aabbccdd`).
- **Zweck**: Stellt eine konsistente Abgleichung mit der `AllowedThumbprints`-Liste sicher.

### 6.3 Design der Datenstrukturen

#### 6.3.1 `DxlMessage`-Struktur
```rust
struct DxlMessage {
    version: u8,
    message_type: MessageType, // Request, Response, Publish
    topic: String,
    payload: Vec<u8>,
    metadata: HashMap<String, String>, // Includes client_id, certs, etc.
}
```

#### 6.3.2 `OcsfEvent`-Struktur
```rust
struct OcsfEvent {
    metadata: OcsfMetadata,
    class_id: u16,
    event_name: String,
    severity_id: u8,
    activity_id: u8,
    // Class-specific fields (e.g., NetworkActivity, DetectionFinding)
}
```

### 6.4 Strategien zur Leistungsoptimierung
- **Asynchrones I/O**: Verwendet `tokio`, um MQTT, Syslog, Kafka und HTTP parallel zu verarbeiten, ohne die Haupt-Event-Loop zu blockieren.
- **Zero-Copy-Parsing**: Der `rmp`- (MessagePack-)Parser ist für minimale Speicherzuweisung optimiert.
- **Effiziente Zustandsabfrage**: `HashMap`s bieten eine durchschnittliche O(1)-Abfrage für den Zustand von Diensten und Clients.
- **Batching**: Sinks können Ereignisse bündeln, sofern das Protokoll dies unterstützt (z. B. Kafka), was den Netzwerk-Overhead reduziert.

---

## 7. Deployment-Architektur

### 7.1 Anforderungen an die Laufzeitumgebung
- **Betriebssystem**: Linux (empfohlen), macOS, Windows.
- **Rust-Toolchain**: Erforderlich für die Kompilierung (`cargo build --release`).
- **OpenDXL-Broker**: Kompatibel mit OSS-Broker oder Trellix Broker (v6.1.3+).
- **TLS-Anforderungen**: Der Broker muss PFS-Chiffresuites (ECDHE oder TLS 1.3) unterstützen. RSA-Key-Exchange wird nicht unterstützt.
- **Zertifikate**: Dediziertes Clientzertifikat für den Sensor, provisioniert über Python-Tooling.

### 7.2 Struktur der Deployment-Topologie
Der Sensor wird als **einzelnes Binary** auf einem Host mit Netzwerkzugriff auf den OpenDXL-Broker und die SIEM-Sinks deployed.

```mermaid
graph TD
    subgraph Fabric ["OpenDXL Fabric"]
        Broker1[Broker 1]
        Broker2[Broker 2]
        Agent1[Endpunkt-Agent 1]
        Agent2[Endpunkt-Agent 2]
    end

    subgraph SensorHost ["Sensor-Host"]
        Sensor[OpenDXL SIEM-Sensor]
    end

    subgraph SIEM ["SIEM-Infrastruktur"]
        Syslog[Syslog-Server]
        Kafka[Kafka-Cluster]
        Webhook[HTTP-Webhook]
    end

    Broker1 <-->|MQTT/TLS| Sensor
    Broker2 <-->|MQTT/TLS| Sensor
    Agent1 -->|Veröffentlicht Ereignisse| Broker1
    Agent2 -->|Veröffentlicht Ereignisse| Broker2
    
    Sensor -->|Syslog| Syslog
    Sensor -->|Kafka| Kafka
    Sensor -->|HTTP| Webhook
```

### 7.3 Skalierbarkeitsdesign
- **Horizontale Skalierung**: Es können mehrere Sensorinstanzen bereitgestellt werden, die jeweils mit demselben Broker verbunden sind. Sie empfangen dieselben Ereignisse, was Redundanz ermöglicht.
- **Vertikale Skalierung**: Der Sensor ist leichtgewichtig und kann dank asynchroner E/A hohe Durchsatzraten von Ereignisströmen bewältigen.
- **Sink-Skalierung**: Kafka- und HTTP-Sinks können unabhängig voneinander skaliert werden, um steigende Ereignismengen zu verarbeiten.

### 7.4 Überwachung und Betrieb
- **Protokollierung**: Wird durch die Umgebungsvariable `RUST_LOG` gesteuert. Standardmäßig ist das Level `info` aktiviert.
- **Health Checks**: Der Sensor stellt keinen Health-Check-Endpoint bereit. Die Überwachung erfolgt über die Protokollausgabe und die Erfassung von Ereignissen im SIEM.
- **Konfigurationsverwaltung**: Die Konfiguration wird über INI-Dateien verwaltet. Änderungen erfordern einen Neustart des Sensors.
- **Exit Codes**:
    - `0`: Normaler Abschluss.
    - `2`: Konfigurationsfehler.

### 7.5 Entwicklungshinweise
- **Tests**: Verwenden Sie `cargo test` für Unit-Tests. Integrationstests erfordern Umgebungsvariablen, die auf lokale Brokerinstanzen zeigen (`DXL_SENSOR_TEST_CONFIG_DIR`, `DXL_SENSOR_TEST_CONFIG_TLS13`).
- **Erweiterung**: Um einen neuen Sink hinzuzufügen, implementieren Sie eine neue `start_*_sender`-Funktion, die einen Sender-Handle zurückgibt und Ereignisse aus einem Channel konsumiert.
- **Erkennungsregeln**: Um eine neue Erkennungsregel hinzuzufügen, erweitern Sie die `DetectionEngine` um neuen Zustand und Logik in `process_event_with_cert`.

### 7.6 Betriebshinweise
- **Bereitstellung**: Stellen Sie den Sensor auf einem Host mit Netzwerkzugriff auf den Broker und das SIEM bereit. Stellen Sie sicher, dass der Host über ein gültiges Client-Zertifikat verfügt.
- **Überwachung**: Überwachen Sie die Protokollausgabe des Sensors auf Fehler. Stellen Sie sicher, dass die Ereignisse vom SIEM empfangen werden.
- **Fehlerbehebung**: Wenn keine Ereignisse empfangen werden, prüfen Sie den Verbindungsstatus von MQTT und die Gültigkeit des TLS-Zertifikats. Wenn keine Erkennungen generiert werden, überprüfen Sie die Konfiguration der erlaubten Thumbprints und der sensiblen Topics.