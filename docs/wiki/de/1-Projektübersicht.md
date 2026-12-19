# Projektübersicht: OpenDXL SIEM Sensor

## 1. Projektvorstellung

### 1.1 Projektname und Beschreibung
Der **OpenDXL SIEM Sensor** ist ein leichtgewichtiges, eigenständiges Command-Line-Interface (CLI)-Tool, das in Rust geschrieben ist. Er dient als passiver Sicherheitsüberwachungsagent für OpenDXL-basierte Endpoint-Sicherheitsarchitekturen. Der Sensor verbindet sich mit dem OpenDXL-Broker-Netzwerk als Abonnent, überwacht sicherheitsrelevante Ereignisse und exportiert diese in standardisierten Formaten (Common Event Format [CEF] und Open Cybersecurity Schema Framework [OCSF]) an Security Information and Event Management (SIEM)-Systeme.

### 1.2 Kernfunktionalität und Geschäftswert
Das Hauptziel des Sensors besteht darin, Echtzeit-Sichtbarkeit und Bedrohungserkennung für OpenDXL-Architekturen bereitzustellen, ohne dass Änderungen an bestehenden Endpoint-Clients erforderlich sind. Zu seinen zentralen Geschäftswerten gehören:

*   **Passive Überwachung:** Funktioniert auf dem Event-Bus, ohne bestehende Clients zu stören oder das Verhalten der Architektur zu verändern.
*   **Bedrohungserkennung:** Identifiziert spezifische Sicherheitsanomalien wie gefälschte Broker-Ereignisse, unbekannte Zertifikats-Thumbprints, die Nutzung veralteter Cipher-Suiten, Versuche zur Übernahme von Diensten und Ratenanomalien.
*   **Standardisierte Ausgabe:** Normalisiert rohe DXL-Protokollereignisse in branchenübliche Formate (CEF für ArcSight/Splunk, OCSF für moderne SIEMs) und erleichtert so die nahtlose Integration in bestehende Sicherheitsbetrieb-Workflows.
*   **Compliance und Incident Response:** Ermöglicht Sicherheitsteams, die Einhaltung von Vorschriften sicherzustellen und schnell auf Vorfälle zu reagieren, indem er hochpräzise, geräuscharme Warnungen bereitstellt.

### 1.3 Übersicht der technischen Merkmale
*   **Sprache & Laufzeitumgebung:** Entwickelt in Rust, nutzt die `tokio`-Async-Laufzeitumgebung für die parallele Ereignisverarbeitung.
*   **Protokollunterstützung:** Verbindet sich über MQTT mit TLS (1.2/1.3) und analysiert binäre DXL-Nachrichten mit MessagePack.
*   **Zustandsbehaftete Erkennung:** Verwaltet internen Zustand für Dienste, Broker und Client-Raten, um kontextsensitive Erkennungslogik zu ermöglichen.
*   **Multi-Sink-Verteilung:** Unterstützt die gleichzeitige Weiterleitung von Ereignissen an Syslog (UDP/TCP), Kafka und HTTP-Webhooks.
*   **Konfiguration:** Verwendet die Standard-`dxlclient.config` (INI-Format), erweitert um sensor-spezifische Abschnitte, was eine einfache Bereitstellung neben bestehenden DXL-Clients ermöglicht.

## 2. Zielnutzer

Der OpenDXL SIEM Sensor ist so konzipiert, dass er drei primäre Nutzerrollen in einer unternehmensweiten Sicherheitsumgebung bedient:

### 2.1 Security Operations Center (SOC)-Analyst
*   **Rolle:** Überwacht Sicherheitsereignisse und untersucht Warnungen, die vom Sensor generiert werden.
*   **Nutzungsszenario:** Prüft normalisierte CEF/OCSF-Ereignisse im SIEM-Dashboard, um potenzielle Bedrohungen wie unbefugten Zugriff oder Service-Anomalien zu identifizieren.
*   **Wesentliche Anforderungen:**
    *   Standardisierte Ereignisformate für eine einfache SIEM-Integration.
    *   Hochpräzise Erkennung von Fabric-Anomalien zur Minimierung der Untersuchungsdauer.
    *   Warnungen mit geringem Rauschen zur Reduzierung von Fehlalarmen und Alert Fatigue.

### 2.2 Endpoint-Sicherheitsadministrator
*   **Rolle:** Verwaltet das OpenDXL-Fabric und stellt die Integrität des Broker-Netzwerks sicher.
*   **Nutzungsszenario:** Stellt den Sensor bereit und konfiguriert ihn, um den Gesundheitszustand und die Sicherheit der Endpoint-Sicherheitsinfrastruktur zu überwachen.
*   **Wesentliche Anforderungen:**
    *   Passive Überwachung, die bestehende Endpoint-Clients nicht stört.
    *   Konfiguration über Standard-DXL-Client-Konfigurationsdateien für Konsistenz.
    *   Einblicke in den Status der Service-Registrierung und die Gültigkeit von Zertifikaten.

### 2.3 Security Architect
*   **Rolle:** Entwirft die gesamte Sicherheitsarchitektur und integriert den Sensor in das unternehmensweite SIEM.
*   **Nutzungsszenario:** Bewertet die Fähigkeiten des Sensors für eine unternehmensweite Bereitstellung und stellt sicher, dass er die organisatorischen Sicherheitsstandards erfüllt.
*   **Wesentliche Anforderungen:**
    *   Unterstützung mehrerer Ausgabekanäle (Syslog, Kafka, HTTP) für eine flexible Integration.
    *   Konformität mit OCSF-Standards für die Datennormalisierung.
    *   Robuste TLS 1.2/1.3-Unterstützung mit flexiblen Optionen für die Zertifikatsprüfung.

## 3. Systemgrenzen

### 3.1 Definition des Systemumfangs
Der OpenDXL SIEM Sensor ist ein **autonomer CLI-Sensor**, der sich mit einem OpenDXL-Fabric verbindet, Ereignisse auf Sicherheitsbedrohungen hin analysiert und normalisierte Datensätze an externe Ausgabekanäle weiterleitet. Er agiert als **passiver Teilnehmer** (Subscriber) im OpenDXL-Netzwerk. Er verändert das Fabric **nicht**, agiert nicht als Broker und interagiert nicht direkt mit Endpoint-Agenten.

### 3.2 Enthaltene Kernkomponenten
Die folgenden Komponenten befinden sich innerhalb der Systemgrenze des OpenDXL SIEM Sensors:

*   **MQTT-Client mit TLS-Unterstützung:** Stellt sichere Verbindungen zum OpenDXL-Broker her.
*   **DXL-Protokoll-Parser (MessagePack):** Dekodiert binäre DXL-Nachrichten in strukturierte Daten.
*   **Security-Detection-Engine:** Analysiert Ereignisse auf Anomalien (z. B. Spoofing, schwache Chiffren, Rate Limits).
*   **OCSF-Event-Normalisierung:** Wandelt interne Event-Darstellungen in OCSF-konforme Strukturen um.
*   **CEF-Formatter:** Serialisiert Ereignisse in das ArcSight-CEF-Format.
*   **Syslog-Sender:** Leitet Ereignisse über UDP/TCP-Syslog weiter.
*   **Kafka-Producer:** Veröffentlicht Ereignisse in ein Kafka-Topic.
*   **HTTP-Webhook-Sender:** Leitet Ereignisse an einen konfigurierten HTTP-Endpoint weiter.
*   **CLI-Schnittstelle und Konfigurations-Loader:** Verarbeitet Kommandozeilenargumente und die INI-Konfigurationsanalyse.

### 3.3 Ausgeschlossene externe Abhängigkeiten
Die folgenden Komponenten befinden sich **außerhalb** der Systemgrenze und werden als externe Systeme behandelt:

*   **OpenDXL-Broker-Implementierung:** Der zentrale Message-Broker (z. B. Trellix Broker, OSS-Broker).
*   **Endpoint-Security-Agenten:** Clients wie Trellix EPO, die Ereignisse in die Fabric veröffentlichen.
*   **SIEM-Korrelations-Engine:** Das nachgelagerte System, das Ereignisse konsumiert und korreliert (z. B. ArcSight, Splunk).
*   **Zertifizierungsstellen- (CA-)Verwaltung:** Die Infrastruktur, die Client-Zertifikate ausstellt und verwaltet.
*   **Benutzeroberfläche (GUI):** Der Sensor ist ein CLI-Tool und enthält keine grafische Oberfläche.

## 4. Interaktionen mit externen Systemen

Der OpenDXL SIEM Sensor interagiert mit drei primären externen Systemen:

### 4.1 OpenDXL-Broker
*   **Beschreibung:** Der zentrale Message-Broker für die OpenDXL-Fabric.
*   **Interaktionstyp:** MQTT-Subscriber (TLS).
*   **Details:** Der Sensor verbindet sich mit dem Broker unter Verwendung eines dedizierten Client-Zertifikats. Er abonniert Registry- und Event-Topics, um sicherheitsrelevante Ereignisse zu überwachen. Der Sensor führt beim Start eine aktive Abfrage durch, um den aktuellen Zustand der Fabric zu erfassen.

### 4.2 SIEM-System (z. B. ArcSight, Splunk)
*   **Beschreibung:** Das nachgelagerte System, das normalisierte Sicherheitsereignisse für Korrelation, Alarmierung und Berichterstattung empfängt.
*   **Interaktionstyp:** Syslog (UDP/TCP), Kafka oder HTTP-Webhook.
*   **Details:** Der Sensor überträgt Ereignisse im CEF- oder OCSF-Format. Der konkrete Sink (Syslog, Kafka, HTTP) wird durch die Konfiguration bestimmt.

### 4.3 Kafka-Cluster
*   **Beschreibung:** Ein optionaler Message-Broker für das Streaming von Ereignissen mit hoher Durchsatzrate an nachgelagerte Consumer.
*   **Interaktionstyp:** Kafka-Producer.
*   **Details:** Falls konfiguriert, veröffentlicht der Sensor OCSF-Ereignisse in einem angegebenen Kafka-Topic. Dies ist nützlich für Umgebungen, die Kafka als zentrale Datenpipeline verwenden.

## 5. Systemkontextdiagramm

Das folgende C4-SystemContext-Diagramm veranschaulicht den OpenDXL-SIEM-Sensor und seine Interaktionen mit externen Benutzern und Systemen.

```mermaid
graph TD
    SOCAnalyst["SOC-Analyst"]
    EndpointAdmin["Endpoint-Sicherheitsadministrator"]
    SecurityArchitect["Sicherheitsarchitekt"]

    Sensor["OpenDXL SIEM-Sensor"]

    Broker["OpenDXL Broker"]
    SIEM["SIEM-System (ArcSight/Splunk)"]
    Kafka["Kafka-Cluster"]

    SOCAnalyst -->|Überwacht Warnungen| SIEM
    EndpointAdmin -->|Konfiguriert| Sensor
    SecurityArchitect -->|Integriert| SIEM

    Sensor -->|Abonnieren via MQTT/TLS| Broker
    Sensor -->|Sendet CEF/OCSF via Syslog/HTTP| SIEM
    Sensor -->|Veröffentlicht OCSF via Kafka| Kafka
```

### 5.1 Wichtige Interaktionsabläufe
1.  **Ereignisübernahme:** Der Sensor stellt eine sichere MQTT-Verbindung zum OpenDXL-Broker her. Er abonniert die relevanten Topics und empfängt binäre DXL-Nachrichten.
2.  **Sicherheitsanalyse:** Der Sensor parst die DXL-Nachrichten und analysiert sie mithilfe seiner zustandsbehafteten Erkennungseinheit. Er identifiziert Anomalien wie gefälschte Ereignisse, unbekannte Zertifikate und Ratenlimits.
3.  **Ereignisnormalisierung:** Erkannte Ereignisse werden in das OCSF-Format normalisiert und für die Kompatibilität mit Legacy-SIEMs in das CEF-Format umgewandelt.
4.  **Ereignisverteilung:** Die normalisierten Ereignisse werden über Syslog, HTTP oder Kafka an das konfigurierte SIEM-System weitergeleitet.

### 5.2 Beschreibungen der Architekturentscheidungen
*   **Passive Überwachung:** Der Sensor ist so konzipiert, dass er passiv arbeitet und sicherstellt, dass er den normalen Betrieb des OpenDXL-Gewebes nicht beeinträchtigt. Dies wird erreicht, indem er Ereignisse abonniert, anstatt Zustände zu veröffentlichen oder zu ändern.
*   **Standardisierte Ausgabe:** Die Verwendung der Formate CEF und OCSF stellt die Kompatibilität mit einer breiten Palette von SIEM-Systemen sicher und reduziert den Integrationsaufwand.
*   **Unterstützung mehrerer Ausgabekanäle:** Die Unterstützung mehrerer Ausgabekanäle (Syslog, Kafka, HTTP) bietet Flexibilität für verschiedene Unternehmensarchitekturen.

## 6. Übersicht der technischen Architektur

### 6.1 Haupttechnologiestack
*   **Sprache:** Rust
*   **Async-Runtime:** Tokio
*   **MQTT-Client:** `rumqttc` (mit `rustls` für TLS)
*   **Protokoll-Parsing:** `rmp-serde` (MessagePack)
*   **Konfiguration:** `ini` (für INI-Dateien), `clap` (für CLI-Argumente)
*   **Protokollierung:** `env_logger`

### 6.2 Architekturmuster
Der Sensor folgt einer **Pipeline-Architektur** mit klarer Trennung der Zuständigkeiten:

1.  **Übernahme:** Der MQTT-Client empfängt Ereignisse.
2.  **Parsing:** Der DXL-Protokoll-Parser dekodiert binäre Nachrichten.
3.  **Erkennung:** Die zustandsbehaftete Erkennungseinheit analysiert Ereignisse auf Anomalien.
4.  **Normalisierung:** OCSF-/CEF-Formatter wandeln Ereignisse in Standardformate um.
5.  **Verteilung:** Syslog-, Kafka- und HTTP-Sender leiten Ereignisse an externe Systeme weiter.

### 6.3 Wichtige Designentscheidungen
*   **Zustandsbehaftete Erkennung:** Die Erkennungseinheit verwaltet den Zustand für Dienste, Broker und Client-Raten, um kontextsensitive Erkennung zu ermöglichen. Dadurch können Anomalien wie Dienstentführung und Ratenbegrenzungen erkannt werden.
*   **Fehlertoleranz:** Der Sensor ist so konzipiert, dass er zuverlässig arbeitet, selbst wenn bestimmte Ereignisse (z. B. Connect-Ereignisse) nicht vom Broker veröffentlicht werden. Er stützt sich auf Dienstepregistrierungen als primäre Quelle der Wahrheit.
*   **Flexible Konfiguration:** Der Sensor verwendet Standard-DXL-Client-Konfigurationsdateien, die um sensor-spezifische Abschnitte erweitert wurden. Dies ermöglicht eine einfache Bereitstellung und Verwaltung neben bestehenden DXL-Clients.
*   **Zeilenweises Flushen:** Ereignisse werden zeilenweise geflusht, um sicherzustellen, dass das letzte Ereignis nicht verloren geht, falls der Sensor unterbrochen wird. Dies ist für die Incident Response entscheidend.