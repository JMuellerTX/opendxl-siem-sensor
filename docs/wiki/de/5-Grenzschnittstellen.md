# Dokumentation der Systemgrenzschnittstellen

Dieses Dokument beschreibt die externen Aufrufschnittstellen des Systems, einschließlich CLI-Befehlen, API-Endpunkten, Konfigurationsparametern und anderen Grenzmechanismen.

## Command Line Interface (CLI)

### opendxl-siem-sensor

**Beschreibung**: Haupt-Einstiegspunkt für den OpenDXL SIEM-Sensor. Analysiert CLI-Argumente, lädt die Konfiguration, stellt die MQTT-Verbindung her und führt die Haupt-Event-Loop für die Sicherheitsüberwachung aus.

**Quelldatei**: [`src/main.rs`](../../../src/main.rs)

**Argumente**:

- `config_path` (String): erforderlich – Pfad zur INI-Konfigurationsdatei, die Broker-, Zertifikats- und Sink-Einstellungen enthält.

**Optionen**:

- `--config, -c`(String): erforderlich – Pfad zur INI-Konfigurationsdatei.

**Verwendungsbeispiele**:

```bash
opendxl-siem-sensor --config /etc/opendxl/sensor.ini
```

```bash
opendxl-siem-sensor -c /path/to/config.ini
```

## API-Schnittstellen

### POST konfigurierbar über [Webhook] webhook_url in der Konfigurationsdatei

**Beschreibung**: Sendet normalisierte OCSF-/CEF-Sicherheitsereignisse an einen externen SIEM- oder Webhook-Endpunkt per HTTP POST.

**Quelldatei**: [`src/http.rs`](../../../src/http.rs)

**Anfrageformat**: JSON (OCSF- oder CEF-formatiertes Ereignis)

**Antwortformat**: Keine (fire-and-forget)

**Authentifizierung**: Keine (konfiguriert über webhook_url)

### MQTT SUBSCRIBE konfigurierbar über [Brokers]-Abschnitt in der Konfigurationsdatei

**Beschreibung**: Stellt eine Verbindung zum OpenDXL-MQTT-Broker her, um sich für Registry- und Event-Themes zu abonnieren und eine passive Überwachung durchzuführen.

**Quelldatei**: [`src/mqtt.rs`](../../../src/mqtt.rs)

**Anfrageformat**: MQTT-Publish-Pakete (DXL MessagePack)

**Antwortformat**: MQTT-Publish-Pakete (DXL MessagePack)

**Authentifizierung**: TLS-gegenseitige Authentifizierung (Client-Zertifikat und privater Schlüssel)

### Kafka PRODUCE konfigurierbar über [Kafka] kafka_brokers und kafka_topic in der Konfigurationsdatei

**Beschreibung**: Erzeugt normalisierte Sicherheitsereignisse in einem Kafka-Topic für das Hochdurchsatz-Streaming an nachgelagerte Consumer.

**Quelldatei**: [`src/kafka.rs`](../../../src/kafka.rs)

**Anfrageformat**: JSON (OCSF- oder CEF-formatiertes Ereignis)

**Antwortformat**: Keine (fire-and-forget)

**Authentifizierung**: Keine (konfiguriert über kafka_brokers)

### SYSLOG SEND konfigurierbar über [Syslog] syslog_host und syslog_port in der Konfigurationsdatei

**Beschreibung**: Sendet normalisierte Sicherheitsereignisse an einen Syslog-Server zur Aufnahme durch SIEM-Systeme.

**Quelldatei**: [`src/syslog.rs`](../../../src/syslog.rs)

**Anfrageformat**: Syslog-Nachricht (CEF- oder OCSF-formatiert)

**Antwortformat**: Keine (fire-and-forget)

**Authentifizierung**: Keine (konfiguriert über syslog_host und syslog_port)

## Integrationsvorschläge

### MQTT-Broker-Verbindung

Konfigurieren Sie die MQTT-Verbindung zum OpenDXL-Broker mit den entsprechenden TLS-Einstellungen und Zertifikatspfaden.

**Beispielcode**:

```
[Certs]
BrokerCertChain = ca-bundle.crt
CertFile = client.crt
PrivateKey = client.key

[General]
TlsMinVersion = 1.2
VerifyHostname = false

[Brokers]
broker1 = {broker-guid};8883;broker1.example.com;10.0.0.1
```

**Best Practices**:

- TLS 1.2 oder höher für MQTT-Verbindungen verwenden
- Gegenseitiges TLS (mTLS) mit Client-Zertifikaten für die Broker-Authentifizierung konfigurieren
- `VerifyHostname = true` in Produktion nur setzen, wenn die Broker-Zertifikate passende Subject Alternative Names (SANs) enthalten; OSS- und Trellix-6.1.x-Broker-Zertifikate enthalten oft keine SANs und erfordern `VerifyHostname = false`
- Eine dedizierte CA-Zertifikatskette für die OpenDXL-Fabric verwenden

### Syslog-Ausgabe

Konfigurieren Sie die Syslog-Ausgabe, um Sicherheitsereignisse an ein SIEM-System weiterzuleiten.

**Beispielcode**:

```
[Syslog]
Host = siem.example.com
Port = 514
Protocol = udp
```

**Best Practices**:

- Verwenden Sie UDP für Umgebungen mit hoher Durchsatzrate, in denen der Verlust von Nachrichten akzeptabel ist
- Verwenden Sie TCP für eine zuverlässige Zustellung in kritischen Szenarien der Sicherheitsüberwachung
- Konfigurieren Sie den Syslog-Port so, dass er zu den Ingestion-Einstellungen der SIEM-Lösung passt
- Testen Sie die Konnektivität, bevor Sie in die Produktion übergehen

### Kafka Output

Konfigurieren Sie die Kafka-Ausgabe für das Streaming von Ereignissen mit hohem Durchsatz an nachgelagerte Verbraucher.

**Beispielcode**:

```
[Kafka]
Brokers = kafka1.example.com:9092,kafka2.example.com:9092
Topic = opendxl-security-events
```

**Best Practices**:

- Verwenden Sie ein dediziertes Kafka-Topic für OpenDXL-Sicherheitsevents
- Konfigurieren Sie die Kafka-Broker mit geeigneter Authentifizierung, falls erforderlich
- Überwachen Sie das Consumer-Lag von Kafka, um eine zeitnahe Eventverarbeitung sicherzustellen
- Verwenden Sie JSON-Serialisierung für OCSF-/CEF-Events

### HTTP-Webhook-Ausgabe

Konfigurieren Sie die HTTP-Webhook-Ausgabe, um Events an einen benutzerdefinierten Endpoint zu senden.

**Beispielcode**:

```
[Webhook]
Url = https://siem.example.com/api/events
```

**Best Practices**:

- Verwenden Sie HTTPS für Webhook-Endpunkte in der Produktion
- Implementieren Sie Rate Limiting auf dem Webhook-Endpunkt
- Validieren Sie eingehende Ereignisse auf der Empfängerseite
- Überwachen Sie Fehlschläge bei der Webhook-Zustellung

### Detection Configuration

Konfigurieren Sie die Erkennungsparameter für die Erkennung von Sicherheitsanomalien.

**Example Code**:

```
[Detections]
AllowedThumbprints = abc123def456, 789ghi012jkl
SensitiveTopics = /dxl/registry/service, /dxl/registry/broker
ServiceTtlGracePeriodMins = 5
```

**Best Practices**:

- `AllowedThumbprints` regelmäßig bei Zertifikatsrotation aktualisieren
- Alarme für unbekannte Zertifikats-Thumbprints überwachen
- `SensitiveTopics` nutzen, um die Erkennung auf kritische Dienste zu fokussieren
- `ServiceTtlGracePeriodMins` anhand der tatsächlichen Service-Registrierungsmuster abstimmen
