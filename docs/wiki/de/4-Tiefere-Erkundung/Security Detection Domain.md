# Sicherheitsdetektionsdomäne — Technische Implementierungsdokumentation

## 1. Domänenübersicht

Die **Sicherheitsdetektionsdomäne** ist der analytische Kern des `opendxl-siem-sensor`. Sie wird vollständig im Modul [`src/detections.rs`](../../../../src/detections.rs) implementiert (1.297 Zeilen, das größte und komplexeste Modul im Codebase, Komplexitätsscore 0,9). Ihre Aufgabe besteht darin, jedes dekodiertes DXL-Event zu verarbeiten und zu bestimmen, ob es eine Sicherheitsanomalie darstellt, wobei für jede identifizierte Bedrohung normalisierte **OCSF-Detektionsbefunde** ausgegeben werden.

Die Domäne ist *zustandsbehaftet*: Sie hält In-Memory-Register bekannter Broker, registrierter Dienste sowie Ratenfenster pro Client und pro Topic vor, um nicht nur Anomalien einzelner Nachrichten (z. B. ein gefälschtes Broker-Topic), sondern auch zeitliche Anomalien (z. B. ein Dienst, dessen TTL überschritten wurde) zu erkennen.

Die Domäne befindet sich zwischen der **Event-Ingestionsdomäne** (die rohe MQTT-Payloads in DXL-Nachrichten parst) und der **Event-Normalisierungsdomäne** (die Befunde in OCSF/CEF serialisiert). Sie wird von der Orchestrierungsebene in `main.rs` aufgerufen, die jede dekoderte Payload in die Engine einliest und die resultierenden `OcsfEvent`-Datensätze an die aktiven Sinks weiterleitet.

### Geschäftswert
Die Domäne bietet Echtzeit-Bedrohungserkennung mit hoher Genauigkeit für OpenDXL-Endpunkt-Sicherheitsfabriken. Sie ermöglicht Sicherheitsteams, unbefugten Zugriff, Dienstentführung, gefälschte Broker-Aktivitäten und schwache (Legacy-)Verschlüsselung **ohne Änderung bestehender Clients** zu identifizieren, was Compliance und schnelle Incident-Response unterstützt.

---

## 2. Zentrale Datenstrukturen

### 2.1 `DetectionEngine`

Die Engine-Struktur ist in `detections.rs` L55–L63 definiert:

```rust
pub struct DetectionEngine {
    grace_period_mins: u32,
    allowed_thumbprints: Vec<String>,
    sensitive_topics: Vec<String>,
    pub services: HashMap<String, ServiceState>,
    client_rates: HashMap<String, VecDeque<i64>>,
    topic_rates: HashMap<String, VecDeque<i64>>,
    pub brokers: HashMap<String, serde_json::Value>,
}
```

| Feld | Typ | Zweck |
|-------|------|---------|
| `grace_period_mins` | `u32` | Zusätzliche Zeit (in Minuten), die über die TTL eines Dienstes hinaus erlaubt ist, bevor ein Timeout-Alarm ausgelöst wird. Quelle: `config.service_ttl_grace_period_mins`. |
| `allowed_thumbprints` | `Vec<String>` | Whitelist normalisierter Zertifikat-Thumbprints. Ein leerer Wert bedeutet, dass die Thumbprint-Prüfung deaktiviert ist. |
| `sensitive_topics` | `Vec<String>` | Zusätzliche Topics zum Abonnieren/Beobachten, die aus der Konfiguration stammen. |
| `services` | `HashMap<String, ServiceState>` | Laufzeit-Register der registrierten Dienste, indexiert über die Service-GUID. |
| `client_rates` | `HashMap<String, VecDeque<i64>>` | Gleitende Zeitfenster der Ereignis-Zeitstempel pro Client für die Rate Limiting. |
| `topic_rates` | `HashMap<String, VecDeque<i64>>` | Gleitende Zeitfenster der Ereignis-Zeitstempel pro Topic für die Rate Limiting. |
| `brokers` | `HashMap<String, serde_json::Value>` | Bekannte Broker-Identitäten (GUID → Broker-Zustand als JSON), initialisiert während der Registry-Synchronisation. |

### 2.2 `ServiceState`

Definiert in `detections.rs` L65–L72:

```rust
pub struct ServiceState {
    pub guid: String,
    pub service_type: String,
    pub client_guid: Option<String>,
    pub registration_time_secs: i64,
    pub ttl_mins: u32,
    pub reported: bool,
}
```

- `guid` — die Service-GUID (Schlüssel der Map).
- `service_type` — menschenlesbarer String für den Servicetyp.
- `client_guid` — der Client, dem die Registrierung gehört (wird zur Erkennung von Hijacks verwendet).
- `registration_time_secs` — Sekunden seit dem Epoch, zu dem der Service registriert wurde.
- `ttl_mins` — die vom Service deklarierte Lebensdauer (Time-to-Live) in Minuten.
- `reported` — Flag, das doppelte Timeout-Warnungen verhindert, nachdem ein Service bereits gemeldet wurde.

### 2.3 Bekannte Broker-Topic-Konstanten

Die Engine definiert einen festen Satz legitimer Broker-Event-Topics. Die öffentlichen Konstanten befinden sich in `detections.rs` L23–L29:

```rust
pub const TOPIC_CLIENT_CONNECT: &str = "/mcafee/event/dxl/clientregistry/connect";
pub const TOPIC_CLIENT_DISCONNECT: &str = "/mcafee/event/dxl/clientregistry/disconnect";
pub const TOPIC_SVC_REGISTER: &str = "/mcafee/event/dxl/svcregistry/register";
pub const TOPIC_SVC_UNREGISTER: &str = "/mcafee/event/dxl/svcregistry/unregister";
pub const TOPIC_FABRIC_CHANGE: &str = "/mcafee/event/dxl/fabricchange";
pub const TOPIC_BROKER_STATE: &str = "/mcafee/event/dxl/brokerregistry/brokerstate";
pub const TOPIC_REVOCATION_LIST: &str = "/mcafee/event/dxl/revocation/list";
```

Diese werden in der privaten Allow-List `KNOWN_BROKER_EVENT_TOPICS` (L31–L47) aggregiert, die zusätzlich `brokerstatetopics`, `topicadded`, `topicremoved`, `eventsubscribernotfound`, `dumpbrokerstate`, `dumpservicestate` sowie die Tenant-Limit-Topics enthält. Der Helper `is_known_broker_event_topic` (L49) führt den Membership-Test durch:

```rust
pub fn is_known_broker_event_topic(topic: &str) -> bool {
    KNOWN_BROKER_EVENT_TOPICS.contains(&topic)
}
```

### 2.4 Hilfsfunktionen zur Normalisierung von Identität / Thumbprint

- `normalize_thumbprint` (L7) — entfernt Leerzeichen, entfernt `:`-Trennzeichen, konvertiert in Kleinbuchstaben.
- `normalize_identity` (L11) — extrahiert das Head-Token vor `:`, entfernt `{}`-Klammern, entfernt `:`, konvertiert in Kleinbuchstaben.
- `is_hex_thumbprint` (L18) — gibt `true` zurück, wenn das Head-Token genau 40 ASCII-Hexadezimalziffern enthält:

```rust
pub fn is_hex_thumbprint(id: &str) -> bool {
    let head = id.trim().split(':').next().unwrap_or("");
    head.len() == 40 && head.bytes().all(|b| b.is_ascii_hexdigit())
}
```

Diese Helper-Funktionen sind zentral für die Spoofing-Erkennung: Ein legitimer Broker veröffentlicht unter seiner GUID, während ein Spoofing-Client in der Regel einen 40-stelligen hexadezimalen Thumbprint oder eine GUID vorlegt, die nicht mit seiner angegebenen Identität übereinstimmt.

### 2.5 Rate-Limiting-Grenzwert

`MAX_RATE_KEYS` (L53) begrenzt die Anzahl der erfassten Rate-Keys auf `10_000` und begrenzt so das Speicherwachstum der Maps `client_rates` / `topic_rates`.

---

## 3. Öffentliche Schnittstelle

| Methode | Signatur | Zeile | Zweck |
|--------|-----------|------|---------|
| `new` | `pub fn new(config: &DxlConfig) -> Self` | L75 | Konstruktion der Engine aus der Konfiguration. |
| `is_known_broker` | `pub fn is_known_broker(&self, id: &str) -> bool` | L92 | Prüft, ob eine Identität ein registrierter Broker ist. |
| `report_spoofed_broker_event` | `pub fn report_spoofed_broker_event(&self, topic: &str, source_client_id: &str, reason: &str) -> OcsfEvent` | L96–L99 | Erzeugt einen einzelnen „Spoofed Broker Event“-Befund. |
| `process_event` | `pub fn process_event(&mut self, topic: &str, payload: &serde_json::Value, source_client_id: &str) -> Vec<OcsfEvent>` | L120–L123 | Komfort-Wrapper, der an `process_event_with_cert` mit `None` als Zertifikat delegiert. |
| `process_event_with_cert` | `pub fn process_event_with_cert(&mut self, topic: &str, payload: &serde_json::Value, source_client_id: &str, cert_thumbprint: Option<&str>) -> Vec<OcsfEvent>` | L129–L132 | Primärer Einstiegspunkt für die Erkennung pro Ereignis. |
| `poll_timeouts` | `pub fn poll_timeouts(&mut self) -> Vec<OcsfEvent>` | L498 | Erzeugt TTL-Ablauf-Warnungen unter Verwendung der aktuellen Systemzeit. |
| `poll_timeouts_at` | `pub fn poll_timeouts_at(&mut self, now_secs: i64) -> Vec<OcsfEvent>` | L502 | Testbare Variante von `poll_timeouts` mit injizierter Uhrzeit. |
| `get_service_name` | `pub fn get_service_name(&self, guid: &str) -> Option<String>` | L626 | Ermittelt den Typ eines Dienstes anhand der GUID. |
| `process_sync_response` | `pub fn process_sync_response(&mut self, payload: &serde_json::Value) -> Vec<OcsfEvent>` | L630 | Initialisiert/aktualisiert die `services`-Map aus einer Registry-Sync-Antwort. |
| `process_broker_sync_response` | `pub fn process_broker_sync_response(&mut self, payload: &serde_json::Value)` | L688 | Initialisiert/aktualisiert die `brokers`-Map aus einer Broker-Registry-Sync-Antwort. |

---

## 4. Erkennungslogik

### 4.1 Konstruktion (`new`, L75)

`new` liest aus `DxlConfig`:
- `grace_period_mins` ← `config.service_ttl_grace_period_mins`
- `allowed_thumbprints` ← jeder `config.allowed_thumbprints`-Eintrag, der durch `normalize_thumbprint` verarbeitet wird, wobei leere Einträge herausgefiltert werden
- `sensitive_topics` ← `config.sensitive_topics.clone()`
- `services`, `client_rates`, `topic_rates`, `brokers` ← initialisiert als leer

### 4.2 Primäre Ereignisverarbeitung (`process_event_with_cert`, L129)

Die Methode gibt einen `Vec<OcsfEvent>` zurück (null oder mehrere Befunde). Sie berechnet `now` (Epoch in Millisekunden), ein Standard-`OcsfMetadata` und löst `publisher_id` in den Zertifikats-Thumbprint auf, wenn dieser vorhanden ist, andernfalls in die `source_client_id`. Die Erkennungspipeline durchläuft die folgenden geordneten Prüfungen:

#### (a) Wächter für gefälschte Broker-Ereignisse
Für jedes Thema, das mit `/mcafee/event/dxl/` beginnt:
1. Wenn das Thema **nicht** in `KNOWN_BROKER_EVENT_TOPICS` enthalten ist, wird ein Befund **"Spoofed Broker Event"** ("veröffentlicht auf nicht erkanntem Broker-Event-Thema") ausgegeben und die Funktion gibt zurück.
2. Wenn `source_client_id` leer ist, wird ein Befund **"Spoofed Broker Event"** ("leere source_client_id") ausgegeben und die Funktion gibt zurück.
3. Speziell für `TOPIC_BROKER_STATE` wird ein Spoofing-Befund ausgegeben, wenn eine der folgenden Bedingungen erfüllt ist:
   - `source_client_id` ist ein hexadezimaler Thumbprint (`is_hex_thumbprint`), oder
   - der im Payload behauptete `guid` ist ein hexadezimaler Thumbprint, oder
   - der behauptete `guid` stimmt nicht mit `source_client_id` überein, oder
   - die Broker-Map ist nicht leer und `source_client_id` ist kein bekannter Broker.
4. Für alle anderen bekannten Broker-Themen wird ein Spoofing-Befund ausgegeben, wenn die Broker-Map nicht leer ist und `source_client_id` kein bekannter Broker ist.

#### (b) Unbekannter Zertifikats-Thumbprint
Nur aktiv, wenn `allowed_thumbprints` nicht leer ist. Drei Teilprüfungen:
1. **Connect-Ereignisse** (`TOPIC_CLIENT_CONNECT`): liest `certThumbprint` (mit Rückgriff auf den Kopf von `clientGuid`); wenn der normalisierte Wert nicht in der Allow-Liste enthalten ist, wird **"Unknown Certificate Thumbprint"** ausgegeben.
2. **Nicht-Broker-Veröffentlicher**: für Themen *nicht* unter `/mcafee/event/dxl/`, wenn der Veröffentlicher kein bekannter Broker ist und der normalisierte `publisher_id` nicht erlaubt ist, wird **"Unknown Certificate Thumbprint"** ausgegeben.
3. **Dienstregistrierung** (`TOPIC_SVC_REGISTER`): iteriert über das `certificates`-Array im Payload; jeder nicht erkannte Thumbprint erzeugt einen Befund.

#### (f) Legacy Cipher Suite
Für `TOPIC_CLIENT_CONNECT`: Wenn das Feld `cipher` mit `TLS_RSA_` beginnt und **nicht** `ECDHE` enthält, wird ein Befund **"Legacy Cipher Suite"** ausgegeben, wobei der Thumbprint (aus `certThumbprint` oder dem Kopf von `clientGuid`) angehängt wird.

#### (a) Service Registration Tracking & Hijack Protection
Für `TOPIC_SVC_REGISTER`: Wenn `serviceGuid`, `serviceType`, `ttlMins` und `registrationTime` alle vorhanden sind:
- Der neue Eigentümer wird aus `clientGuid` aufgelöst.
- Wenn bereits ein Service mit derselben GUID existiert und dessen `client_guid` (nach `normalize_identity`) vom neuen Eigentümer abweicht, wird ein Befund **"Service Hijack Attempt"** ausgegeben.
- Andernfalls wird ein `ServiceState` in der `services`-Map mit `reported: false` eingefügt bzw. aktualisiert.

Für `TOPIC_SVC_UNREGISTER`: Wenn der Service in der Map vorhanden ist, wird er entfernt. Da der TTL-Reaper des Brokers `svcregistry/unregister` genau bei `(ttlMins + grace) * 60` auslöst, prüft die Engine, ob der Service bereits seine Ablaufzeit `registration_time_secs + ttl*60 + grace*60` überschritten hat. Ist dies der Fall und wurde noch kein Befund gemeldet (`reported` ist falsch), wird ein Befund **"Service TTL Expired"** ausgegeben, damit das Broker-Event `poll_timeouts()` nicht vorwegnimmt.

### 4.3 Timeout Polling (`poll_timeouts` / `poll_timeouts_at`, L498 / L502)

`poll_timeouts` verwendet die aktuelle Systemzeit; `poll_timeouts_at` akzeptiert einen injizierten Wert `now_secs` für deterministische Tests. Beide Funktionen iterieren über die `services`-Map und geben für jeden Service, dessen `registration_time_secs + ttl_mins*60 + grace_period_mins*60` in der Vergangenheit liegt und noch nicht als `reported` markiert ist, einen Befund **"Service TTL Expired"** aus und setzen `reported = true`. Dies wird periodisch aus der Event-Loop in `main.rs` (mit einem 10-Sekunden-Timeout) aufgerufen, damit die Erkennung von TTL-Abläufen auch dann ausgelöst wird, wenn kein MQTT-Verkehr eintrifft.

### 4.4 Registry Sync Seeding
- `process_sync_response` (L630) befüllt die `services`-Map aus einer Service-Registry-Sync-Antwort und legt die Grundlage für die Erkennung von Hijacks und TTL-Abläufen.
- `process_broker_sync_response` (L688) befüllt die `brokers`-Map aus einer Broker-Registry-Sync-Antwort und legt die Grundlage für die Erkennung von gespooften Brokern.

Beide Funktionen werden während der Phase `subscribe_and_sync` in `main.rs` nach dem MQTT `ConnAck` aufgerufen, damit die nachfolgende Anomalieerkennung gegen eine bekannte, fehlerfreie Referenzbasis arbeitet.

---

## 5. Typen von Erkennungsergebnissen

Die Engine gibt OCSF-Erkennungsergebnisse aus (erstellt über den internen `build_detection`-Helper) mit den folgenden Ergebnistiteln:

| Ergebnistitel | Auslösende Bedingung |
|---------------|-------------------|
| **Gefälschtes Broker-Event** | Nicht erkanntes Broker-Topic, leere Source-ID oder eine nicht-Broker-Identität, die auf einem Broker-Topic veröffentlicht (einschließlich `brokerstate`-Fälschung). |
| **Unbekannter Zertifikats-Thumbprint** | Ein Connect-, Service-Register- oder nicht-Broker-Veröffentlicher zeigt einen Thumbprint, der in `allowed_thumbprints` nicht vorhanden ist. |
| **Legacy-Chiffresuite** | Ein Connect-Event verwendet eine `TLS_RSA_*`-Chiffresuite ohne `ECDHE`. |
| **Service-Hijack-Versuch** | Eine Service-GUID wird von einem anderen Client als dem aktuellen Eigentümer neu registriert. |
| **Service-TTL abgelaufen** | Ein Service überschreitet `ttlMins + grace_period_mins` ohne erneute Registrierung. |

Jedes Ergebnis wird in einem `OcsfEvent` verpackt, das `OcsfMetadata` und – sofern verfügbar – eine zugehörige Identität (Thumbprint oder Client-GUID) enthält.

---

## 6. Interaktion mit anderen Domänen

```mermaid
sequenceDiagram
    participant MAIN as "main.rs (Orchestrator)"
    participant DXL as "DXL Parser (dxl.rs)"
    participant DE as "DetectionEngine (detections.rs)"
    participant OCSF as "OCSF Model (ocsf.rs)"
    participant SINK as "Sinks (syslog/kafka/http)"

    MAIN->>DE: "process_event_with_cert(topic, payload, source_client_id, cert)"
    DE->>DE: "Prüfe, ob das Topic ein bekanntes Broker-Event ist"
    alt "Topic unbekannt"
        DE->>OCSF: "Erstelle 'Spoofed Broker Event'-Ergebnis"
    else "Topic bekannt"
        DE->>DE: "Verifiziere, ob die Quelle ein bekannter Broker ist"
        alt "Quelle unbekannt"
            DE->>OCSF: "Erstelle 'Spoofed Broker Event'-Ergebnis"
        else "Quelle bekannt"
            DE->>DE: "Prüfe den Zertifikats-Thumbprint"
            alt "Thumbprint ungültig"
                DE->>OCSF: "Erstelle 'Unknown Certificate Thumbprint'-Ergebnis"
            else "Thumbprint gültig"
                DE->>DE: "Prüfe die Chiffresuite"
                alt "Chiffre veraltet"
                    DE->>OCSF: "Erstelle 'Legacy Cipher Suite'-Ergebnis"
                else "Chiffre modern"
                    DE->>DE: "Dienstezustand aktualisieren / Hijack prüfen"
                    DE->>OCSF: "Erstelle 'Service Hijack Attempt', falls zutreffend"
                end
            end
        end
    end
    DE-->>MAIN: "Vec<OcsfEvent>"
    MAIN->>SINK: "dispatch_record (OCSF/CEF)"
    Note over MAIN,DE: "Alle 10s: MAIN ruft DE.poll_timeouts() auf"
    DE-->>MAIN: "Vec<OcsfEvent> (TTL-Ablauf-Ergebnisse)"
```

### Upstream (Ingestion)
- `main.rs` analysiert jede MQTT-Payload über `dxl::parse_dxl_message` und ruft anschließend `process_event_with_cert` auf (bzw. `report_spoofed_broker_event`, wenn ein Nicht-Broker-Client erkannt wird, der auf einem Broker-Topic publiziert). Die dekodierten Payload-Daten und der Zertifikats-Thumbprint des Publishers sind die Eingabeparameter.

### Downstream (Normalization & Distribution)
- Das zurückgegebene `Vec<OcsfEvent>` wird über `dispatch_record` weitergeleitet, das jeden Datensatz als OCSF-JSON oder CEF serialisiert (entsprechend der CLI-Option `Format`) und an die aktiven Sinks (Syslog, Kafka, HTTP-Webhook) verteilt.

### State Seeding
- Bei der Verbindungsaufnahme stellt `subscribe_and_sync` DXL-Registry-Abfragen aus; die Antworten werden an `process_sync_response` und `process_broker_sync_response` übergeben, um die Maps `services` und `brokers` zu initialisieren.

---

## 7. Detection Flow (Decision Model)

```mermaid
flowchart TD
    A["Eingehendes DXL-Ereignis"] --> B{"Thema unter /mcafee/event/dxl/ ?"}
    B -->|"Nein"| T1["Prüfe Publisher-Thumbprint (falls Allow-List gesetzt)"]
    B -->|"Ja"| C{"Thema in KNOWN_BROKER_EVENT_TOPICS ?"}
    C -->|"Nein"| S1["Gib gefälschtes Broker-Ereignis aus"]
    C -->|"Ja"| D{"source_client_id leer ?"}
    D -->|"Ja"| S2["Gib gefälschtes Broker-Ereignis aus"]
    D -->|"Nein"| E{"Quelle ist bekannter Broker ?"}
    E -->|"Nein"| S3["Gib gefälschtes Broker-Ereignis aus"]
    E -->|"Ja"| F{"Thema ist brokerstate ?"}
    F -->|"Ja"| G{"Hex-Thumbprint / GUID-Mismatch ?"}
    G -->|"Ja"| S4["Gib gefälschtes Broker-Ereignis aus"]
    G -->|"Nein"| H["Fortfahren"]
    F -->|"Nein"| H
    T1 --> H
    H --> I{"Verbindungsereignis ?"}
    I -->|"Ja"| J{"Thumbprint in Allow-List ?"}
    J -->|"Nein"| K["Gib unbekannten Zertifikats-Thumbprint aus"]
    J -->|"Ja"| L{"Ziffernfolge TLS_RSA_ ohne ECDHE ?"}
    L -->|"Ja"| M["Gib veraltete Ziffernsuite aus"]
    L -->|"Nein"| N["Fortfahren"]
    I -->|"Nein"| N
    K --> N
    M --> N
    N --> O{"Dienstregistrierung ?"}
    O -->|"Ja"| P{"Eigentümer geändert im Vergleich zu vorhandenem ?"}
    P -->|"Ja"| Q["Gib Dienst-Übernahmeversuch aus"]
    P -->|"Nein"| R["Dienstzustand einfügen/aktualisieren"]
    O -->|"Nein"| S["Fortfahren"]
    Q --> S
    R --> S
    S --> T["Gib Vektor von OcsfEvent-Befunden zurück"]
```

---

## 8. Konfigurations-Eingaben

Die Engine wird durch die folgenden Felder von `DxlConfig` gesteuert (geladen aus der INI-DXL-Client-Konfiguration über `config::DxlConfig::load`):

| Konfigurationsfeld | Engine-Feld | Wirkung |
|--------------|--------------|--------|
| `service_ttl_grace_period_mins` | `grace_period_mins` | Zusätzliche Minuten, bevor eine TTL-Ablauf-Warnung ausgelöst wird. |
| `allowed_thumbprints` | `allowed_thumbprints` | Whitelist; leer deaktiviert die Thumbprint-Prüfungen. |
| `sensitive_topics` | `sensitive_topics` | Zusätzliche Topics zum Beobachten/Abo. |

---

## 9. Designhinweise & Eigenschaften

1. **Zustandsbehaftete, hochpräzise Erkennung.** Die Engine hält aktive Register (`services`, `brokers`) und Raten-Fenster (`client_rates`, `topic_rates`), um über Ereignisse hinweg zu korrelieren, anstatt jede Nachricht isoliert zu bewerten.
2. **Zweistufige Ausgabe.** `main.rs` erzeugt sowohl normalisierte *Aktivitätsereignisse* (über `handle_dxl_message`) als auch *Erkennungsergebnisse* (über diesen Bereich). Ergebnisse werden mit einem eigenen `Kind::Detection`-Label verschickt, um Bedrohungssignale von roher Aktivität zu trennen.
3. **Baseline vor Erkennung.** Die Prüfungen für gefälschte Broker und Hijacks sind daran gekoppelt, dass die Maps `brokers`/`services` nicht leer sind, damit die Engine vor dem Seeding einer Baseline durch die Register-Synchronisation keine Fehlalarme erzeugt.
4. **Entdoppelung.** Die Flagge `ServiceState.reported` und die Ablaufprüfung bei der Abmeldung verhindern doppelte „Service TTL Expired“-Warnungen, wenn sowohl der eigene TTL-Reaper des Brokers als auch `poll_timeouts()` denselben Ablauf feststellen.
5. **Begrenzter Speicherbedarf.** `MAX_RATE_KEYS` (10.000) begrenzt die Maps für die Ratenbegrenzung, und die Maps `services`/`brokers` werden bei der Abmeldung bereinigt, wodurch der Speicherbedarf der Engine für den Langzeitbetrieb begrenzt bleibt.
6. **Testbarkeit.** `poll_timeouts_at` akzeptiert eine injizierte Uhr, und `process_event` bietet einen bequemen Pfad ohne Zertifikat, was die Unit-Tests der zeitlichen und Identitätslogik vereinfacht.

---

## 10. Zusammenfassung

Der Security-Detection-Bereich, implementiert in [`src/detections.rs`](../../../../src/detections.rs), ist das analytische Herzstück des Sensors. Die `DetectionEngine`-Struktur (L55) hält konfigurationsabgeleitete Parameter und Live-Zustandsmappen und stellt eine fokussierte öffentliche API bereit, die sich auf `process_event_with_cert` (L129) für die Ereignis- und `poll_timeouts` (L498) für die zeitbasierte TTL-Erkennung konzentriert. Sie erkennt fünf Bedrohungsklassen – gefälschte Broker-Ereignisse, unbekannte Zertifikats-Thumbprints, Legacy-Chiffriersuiten, Service-Hijack-Versuche und Service-TTL-Ablauf – und gibt jede davon als normalisiertes OCSF-Finding für die nachgelagerte SIEM-Verteilung aus. Ihr zustandsbehaftetes Design, die basisspezifischen Prüfungen und die Deduplizierungslogik liefern gemeinsam die hochpräzise, geräuscharme Erkennung, die die Zielnutzer des Sensors (SOC-Analysten, Endpoint-Security-Administratoren und Security-Architekten) benötigen.