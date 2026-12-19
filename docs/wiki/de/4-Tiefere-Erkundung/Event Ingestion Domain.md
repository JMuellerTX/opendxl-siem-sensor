# Event-Ingestion-Domain

## 1. Übersicht

Die Event-Ingestion-Domain ist der Einstiegspunkt des `opendxl-siem-sensor`. Sie ist dafür verantwortlich, rohe, binäre DXL-Protokollnachrichten von der OpenDXL-Fabric über einen sicheren MQTT-Kanal zu empfangen, diese in eine strukturierte, in-memory-Repräsentation zu decodieren und diese Repräsentation an die nachgelagerte Sicherheits-Erkennungspipeline weiterzugeben.

Die Domain ist bewusst passiv gestaltet: Der Sensor abonniert Fabric-Topics, veröffentlicht jedoch nie, verändert keinen Zustand und agiert nicht als Broker. Seine einzige Aufgabe besteht darin, das, was die Fabric emittiert, getreu zu erfassen und die kryptografischen sowie protokollbezogenen Fakten (Quellclient, Quellbroker, Tenant-GUIDs, Fehlercodes) bereitzustellen, die der Erkennungsmechanismus später zur Identifizierung von gefälschten Brokern, unbekannten Zertifikaten und veralteten Chiffren verwendet.

Die Domain besteht aus drei zusammenarbeitenden Modulen:

| Modul | Datei | Verantwortung |
|--------|------|----------------|
| DXL-Protokoll-Parser | [`src/dxl.rs`](../../../../src/dxl.rs) | Decodieren/Encodieren binärer MessagePack-DXL-Nachrichten in `DxlMessage` |
| MQTT-Client-Builder | [`src/mqtt.rs`](../../../../src/mqtt.rs) | Erstellen einer TLS-gesicherten `MqttOptions` für die Broker-Verbindung |
| TLS-Verifier | [`src/tls.rs`](../../../../src/tls.rs) | Bereitstellen eines Hostname-ignorierenden Zertifikats-Verifiers für flexible Broker-Deployment |

Gemeinsam implementieren diese Module den „Empfang → Parsing → Übergabe“-Vertrag, auf den der restliche Teil des Sensors (Erkennung, Normalisierung, Sink-Dispatch) angewiesen ist.

## 2. Domain-Grenzen

### 2.1 Enthaltene Komponenten
- **MQTT-Client mit TLS-Unterstützung** — stellt und pflegt die Abonnentenverbindung zum OpenDXL-Broker her.
- **DXL-Protokoll-Parser (MessagePack)** — wandelt das binäre Wire-Format in einen typisierten `DxlMessage` um.
- **Flexible TLS-Verifizierung** — optionales Umgehen der Hostname-Verifizierung für Broker, deren Zertifikat nicht mit dem DNS-Namen übereinstimmt.

### 2.2 Ausgeschlossene Komponenten
- Die OpenDXL-Broker-Implementierung selbst.
- Endpoint-Sicherheitsagenten (z. B. Trellix EPO), die die Ereignisse erzeugen.
- Die SIEM-Korrelationsengine und die nachgelagerten Senken (Syslog, Kafka, HTTP), die zum Verteilungsbereich gehören.
- Das Zertifikatsstellen- (CA-)Management.

Der Ingestion-Bereich konsumiert die vom Broker veröffentlichten Pakete und erzeugt einen Stream von `DxlMessage`-Werten. Er interpretiert den semantischen Inhalt der Nutzlast nicht; dafür ist der Detection-Bereich zuständig.

## 3. Zentrales Datenmodell: `DxlMessage`

Das zentrale Artefakt des Ingestion-Bereichs ist die `DxlMessage`-Struktur, definiert in [`src/dxl.rs`](../../../../src/dxl.rs). Sie ist ein treues, versionsbewusstes Abbild des DXL-Übertragungsformats.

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

Die Struktur ist mit `#[derive(Debug, PartialEq, Clone)]` annotiert, was sie für das Protokollieren, das Vergleichen in Tests und das Übergeben per Wert über die asynchrone Pipeline hinweg sicher macht.

### 3.1 Feldsemantik

Die Felder sind nach dem Protokollelement gruppiert, das sie darstellen:

- **Envelope-/Routing-Felder** (immer vorhanden):
  - `version` (`u8`) — die DXL-Protokollversion; bestimmt, welche optionalen Abschnitte vorhanden sind.
  - `message_type` (`u8`) — einer der vier Nachrichtentypen (siehe §3.2).
  - `message_id` — eindeutige Kennung für die Nachricht.
  - `source_client_id` — der Client, der die Nachricht originär gesendet hat; eine wichtige Eingabe für die Erkennung von gefälschten Brokern.
  - `source_broker_id` — der Broker, der die Nachricht weitergeleitet hat.
  - `broker_ids` — die Liste der Broker im Routing-Pfad.
  - `client_ids` — die Liste der Clients im Routing-Pfad.
  - `payload` (`Vec<u8>`) — der rohe, opake Nachrichtenkörper. Das Ingestion-Domain decodiert ihn nicht.

- **Request-spezifische Felder** (`message_type == 0`):
  - `reply_to_topic` — das Topic, an das der Antwortende veröffentlichen soll.
  - `service_id` — der aufgerufene Dienst.

- **Response-/Error-spezifische Felder** (`message_type == 1` oder `3`):
  - `request_message_id` — die ID der Anfrage, auf die diese Nachricht antwortet.
  - `error_code` (`Option<i32>`) — nur für Error-Nachrichten vorhanden.
  - `error_message` — menschenlesbarer Fehlertext.

- **Versionsabhängige Felder**:
  - `other_fields` (`HashMap<String, String>`) — vorhanden für `version >= 1`; ein beliebiger Schlüssel-Wert-Erweiterungsblock.
  - `source_tenant_guid` (`Option<String>`) und `destination_tenant_guids` (`Vec<String>`) — vorhanden für `version >= 2`; Multi-Tenant-Routing-Metadaten.
  - `source_client_instance_id` (`Option<String>`) — vorhanden für `version >= 3`; unterscheidet mehrere Instanzen desselben Clients.

### 3.2 Konstanten für Nachrichtentypen

Die vier Nachrichtentypen werden als modulweite Konstanten in [`src/dxl.rs`](../../../../src/dxl.rs) bereitgestellt:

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

| Konstante | Wert | Bedeutung |
|----------|-------|---------|
| `MESSAGE_TYPE_REQUEST` | `0` | Eine Anfrage von einem Client an einen Dienst. |
| `MESSAGE_TYPE_RESPONSE` | `1` | Eine Dienstantwort auf eine Anfrage. |
| `MESSAGE_TYPE_EVENT` | `2` | Ein asynchrones, fire-and-forget-Ereignis. Dies ist der dominierende Typ in einem Security Fabric und die primäre Eingabe für die Erkennungseinheit. |
| `MESSAGE_TYPE_ERROR` | `3` | Eine Fehlerantwort, die einen Code und eine Meldung enthält. |

## 4. DXL-Protokoll-Parsing

### 4.1 Einstiegspunkt

Das Parsing wird von `parse_dxl_message` durchgeführt, das einen rohen Byte-Slice entgegennimmt und eine `DxlMessage` zurückgibt:

```rust
// src/dxl.rs
L100: pub fn parse_dxl_message(raw: &[u8]) -> Result<DxlMessage, Box<dyn std::error::Error>>
```

Die Funktion arbeitet über einem `std::io::Cursor`, der die Eingabedaten umschließt, und liest die Felder exakt in der vom DXL-Wire-Format vorgegebenen Reihenfolge. Sie basiert auf dem `rmp`-Crate (Rust MessagePack) für das Dekodieren von Markern und Ganzzahlen, kombiniert mit kompakten eigenen Hilfsfunktionen für Strings, Binärdaten und String-Arrays.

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

Die zugehörige Quellcode-Kommentierung erläutert die Begründung: Python- und JavaScript-Clients packen Fabric-Fehlercodes wie `0x80000001` (`FABRICSERVICEUNAVAILABLE`) als unsigned `uint32` (`0xce 80 00 00 01 = 2147483649`), während der C++-Broker und der Java-Client sie als signed `int32` packen (`0xd2 80 00 00 01 = -2147483647`). Durch das Lesen in `i64`, die Validierung des Wertebereichs und die Neuinterpretation über `u32` liefert der Parser unabhängig davon, welcher Client die Nachricht erzeugt hat, einen konsistenten `i32`-Wert.

### 4.4 `other_fields` Key-Value Array

Für `version >= 1` wird der `other_fields`-Erweiterungsblock als flaches Array aus abwechselnden Keys und Werten kodiert. Der Parser durchläuft das Array und ordnet jeden Key dem darauffolgenden Wert zu:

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

Wenn das Array eine ungerade Länge hat, wird der verbleibende, nicht gepaarte Schlüssel als Warnung protokolliert und verworfen, anstatt einen harten Fehler auszulösen – eine defensive Entscheidung, die den Ingestions-Loop gegenüber fehlerhaften, aber anderweitig wiederherstellbaren Nachrichten resilient hält.

### 4.5 Low-Level-Lese-Helfer

Der Parser stützt sich auf einen kleinen Satz privater Helfer, die strenge, längenüberprüfte Lesevorgänge erzwingen:

- `read_u8`, `read_u16`, `read_u32` – Lesevorgänge für Integer-Werte mit fester Breite im Big-Endian-Format.
- `read_str_or_bin` – liest entweder einen MessagePack-String- oder Binärmarker, leitet anhand des Markertyps (`FixStr`, `Str8/16/32`, `Bin8/16/32`) weiter und liest exakt die deklarierte Anzahl an Bytes. Es wird ein `UnexpectedEof`-Fehler zurückgegeben, wenn weniger Bytes verfügbar sind als deklariert.
- `read_string` – kapselt `read_str_or_bin` und konvertiert die Bytes in einen UTF-8-`String`.
- `read_string_array` – liest ein MessagePack-Array aus Strings.

Diese Helfer garantieren, dass ein abgeschnittenes oder fehlerhaftes Paket schnell mit einem beschreibenden Fehler fehlschlägt, anstatt stillschweigend ein teilweise befülltes `DxlMessage` zu erzeugen.

## 5. DXL-Protokoll-Kodierung

Die umgekehrte Operation wird von `encode_dxl_message` bereitgestellt:

```rust
// src/dxl.rs
L229: pub fn encode_dxl_message(msg: &DxlMessage) -> Result<Vec<u8>, Box<dyn std::error::Error>>
```

Diese Funktion serialisiert eine `DxlMessage` zurück in das binäre Wire-Format. Eine zentrale Designeigenschaft ist die **deterministische Ausgabe für `other_fields`**: Da `other_fields` ein `HashMap` ist, ist die Iterationsreihenfolge nicht deterministisch. Der Encoder sortiert die Schlüssel vor dem Schreiben, sodass die Kodierung derselben logischen Nachricht immer dieselbe Bytefolge erzeugt. Diese Deterministik ist wichtig für Byte-Ebene-Tests und für alle nachgelagerten Verbraucher, die sich auf eine stabile Serialisierung verlassen.

Der Encoder spiegelt die Versionssteuerung des Parsers wider: Er schreibt die typspezifischen Felder nur für den relevanten `message_type` und schreibt die Abschnitte für `other_fields`, Tenant-GUID und Client-Instanz-ID nur, wenn der entsprechende `version`-Schwellenwert erreicht ist.

## 6. MQTT-Transportebene

Das Ingestion-Domain erhält seine Rohdaten über MQTT. Die Verbindung wird durch `build_mqtt_options` in [`src/mqtt.rs`](../../../../src/mqtt.rs) aufgebaut, das eine vollständig TLS-gesicherte `MqttOptions` für den `rumqttc`-Client zusammenstellt:

```rust
// src/mqtt.rs
L98: pub fn build_mqtt_options(
L99:     client_id: &str,
L100:    host: &str,
L101:    port: u16,
...
```

Die vollständige Signatur lautet:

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

### 6.1 Konstruktionschritte

`build_mqtt_options` führt die folgenden Schritte in der angegebenen Reihenfolge aus:

1. **Auflösung der Protokollversionen** — ruft `protocol_versions(tls_min_version)` auf, um die erlaubten TLS-Versionen zu ermitteln.
2. **Erstellung des Trust Stores** — erstellt einen leeren `RootCertStore` und befüllt ihn mit den CA-Zertifikaten, die aus `ca_cert_path` geladen werden.
3. **Laden der Client-Credentials** — lädt die Client-Zertifikatskette aus `client_cert_path` und den privaten Schlüssel aus `client_key_path`.
4. **Konfiguration des Clients** — erstellt eine `rustls::ClientConfig` mit den aufgelösten Protokollversionen, dem Root Store sowie dem Client-Authentifizierungszertifikat und dem zugehörigen Schlüssel.
5. **Optionales Umgehen der Hostname-Prüfung** — wenn `verify_hostname` auf `false` gesetzt ist, wird ein `NoHostnameVerifier` (siehe §7) über die `dangerous()`-API installiert.
6. **Normalisierung des Hosts** — entfernt Leerzeichen und streift die umgebenden IPv6-Klammern (`[...]`) von `host`.
7. **Zusammenstellung von `MqttOptions`** — erstellt `MqttOptions::new(client_id, host, port)` und setzt den Transport auf `Transport::tls_with_config(client_config.into())`.

### 6.2 Auswahl der TLS-Protokollversionen

Die erlaubten Protokollversionen werden durch `protocol_versions` ausgewählt, die eine Konfigurationszeichenkette in ein statisches Array von `rustls::SupportedProtocolVersion` abbildet:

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

Die akzeptierten Eingaben (nach Trimmen) sind:

| Eingabe | Resultierende Versionen |
|-------|--------------------|
| `"1.2"`, `"TLSv1.2"`, `"tlsv1.2"` | `TLS12_AND_13` (TLS 1.3 und 1.2) |
| `"1.3"`, `"TLSv1.3"`, `"tlsv1.3"` | `TLS13_ONLY` (nur TLS 1.3) |
| alles andere | `TlsSetupError::ProtocolVersion` |

Damit können Betreiber eine minimale TLS-Version pro Deployment durchsetzen, während weiterhin das stärkste verfügbare Protokoll bevorzugt wird.

### 6.3 Laden von Zertifikaten und Schlüsseln

Zertifikat- und Schlüsselmaterial wird über die PEM-Parsers von `rustls::pki_types` geladen:

```rust
// src/mqtt.rs
L71: pub fn load_certs(path: &str) -> Result<Vec<CertificateDer<'static>>, TlsSetupError>
L89: pub fn load_keys(path: &str) -> Result<PrivateKeyDer<'static>, TlsSetupError>
```

`load_certs` verwendet `CertificateDer::pem_file_iter`, um alle PEM-Blöcke in einer Datei zu lesen, und lehnt ein leeres Ergebnis explizit mit dem Grund `"no certificate found in the file"` ab. Diese Prüfung ist absichtlich vorgesehen: Eine leere Zertifikatsdatei würde andernfalls fehlerfrei geparst werden und erst viel später, während des Handshakes, mit einem scheinbar unzusammenhängenden Fehler fehlschlagen. `load_keys` verwendet `PrivateKeyDer::from_pem_file`.

Die Quelldokumentation weist darauf hin, dass das PEM-Parsing aus `rustls-pki-types` stammt (eingeführt durch `rustls`) und nicht aus dem nicht mehr gewarteten `rustls-pemfile`-Crate (RUSTSEC-2025-0134).

### 6.4 Fehlermodell: `TlsSetupError`

Alle TLS-Setup-Fehler werden in eine einzelne, für Betreiber verständliche Fehler-Enum zusammengefasst:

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

| Variante | Auslöser | Anzeigemeldung |
|---------|---------|-----------------|
| `Certificates` | CA- oder Client-Zertifikatsdatei kann nicht gelesen/geparst werden | `cannot read certificates from {path}: {reason}` |
| `PrivateKey` | Private-Key-Datei kann nicht gelesen/geparst werden | `cannot read the private key from {path}: {reason}` |
| `ClientAuth` | Das Zertifikat/Key-Paar wird von rustls abgelehnt | `the client certificate and key were rejected: {reason}` |
| `Verifier` | Der Zertifikatsverifizierer kann nicht erstellt werden | `cannot build the certificate verifier: {reason}` |
| `ProtocolVersion` | Nicht erkannter `TlsMinVersion`-Wert | `unsupported TlsMinVersion '{version}' (expected '1.2' or '1.3')` |

Das Designziel, das in der Modul-Dokumentation festgehalten ist, lautet, dass ein Sensor, der aufgrund eines falschen Pfades stoppt, diesen Pfad benennen soll, anstatt einen Backtrace auszugeben – der Operator, der die Meldung liest, betrachtet in der Regel ein Provisioning-Verzeichnis und nicht den Quellcode. Die Unit-Tests in `mqtt.rs` stellen explizit sicher, dass jeder Fehlermodus den fehlerhaften Dateipfad benennt.

## 7. Flexible TLS-Verifizierung: `NoHostnameVerifier`

OpenDXL-Broker werden häufig mit Zertifikaten bereitgestellt, deren Subject nicht mit dem DNS-Namen übereinstimmt, der für den Zugriff verwendet wird (z. B. ein selbstsigniertes Zertifikat oder ein Zertifikat, das für einen internen Alias ausgestellt wurde). Um solche Bereitstellungen zu unterstützen, ohne die Kettenvalidierung vollständig zu deaktivieren, stellt der Ingestion-Bereich `NoHostnameVerifier` in [`src/tls.rs`](../../../../src/tls.rs) bereit:

```rust
// src/tls.rs
L10: pub struct NoHostnameVerifier {
L11:     pub inner: Arc<dyn ServerCertVerifier>,
L12:     pub roots: Arc<RootCertStore>,
L13: }
L16:     pub fn new(roots: Arc<RootCertStore>) -> Result<Self, Error>
```

### 7.1 Konstruktion

`NoHostnameVerifier::new` kapselt einen Standard-`rustls::client::WebPkiServerVerifier` (aufgebaut aus dem übergebenen Root-Store) als `inner` und behält einen Klon des `RootCertStore` als `roots` bei:

```rust
// src/tls.rs
pub fn new(roots: Arc<RootCertStore>) -> Result<Self, Error> {
    let inner = rustls::client::WebPkiServerVerifier::builder(roots.clone())
        .build()
        .map_err(|e| Error::General(e.to_string()))?;
    Ok(Self { inner, roots })
}
```

### 7.2 Verifizierungsverhalten

`NoHostnameVerifier` implementiert das `ServerCertVerifier`-Trait. Seine `verify_server_cert`-Methode:

1. Parst das End-Entity-Zertifikat in ein `webpki::EndEntityCert`.
2. Wandelt die Vertrauensanker aus dem gespeicherten `RootCertStore` in `webpki::TrustAnchor`-Werte um.
3. Ruft die Signaturverifizierungsalgorithmen des Providers von `rustls::crypto::aws_lc_rs::default_provider()` ab.
4. Ruft `cert.verify_for_usage(...)` mit `KeyUsage::server_auth()` auf und validiert die vollständige Zertifikatskette gegen die Vertrauensanker.
5. **Ignoriert den `_server_name`-Parameter**, was der einzige Unterschied zum Standard-Verifier ist.

Die Methoden `verify_tls12_signature`, `verify_tls13_signature` und `supported_verify_schemes` delegieren direkt an den internen `WebPkiServerVerifier`.

Das Nettoergebnis ist, dass die Zertifikatskette weiterhin vollständig validiert wird (Signatur, Ablaufdatum, Schlüsselverwendung, Vertrauensanker), aber die DNS-Namensprüfung übersprungen wird. Dies ist eine gezielte Lockerung — sie deaktiviert nicht die TLS-Sicherheit, sondern entfernt lediglich die Hostname-Beschränkung, die häufig die Ursache für Deployment-Probleme ist.

### 7.3 Integration

`build_mqtt_options` installiert diesen Verifier nur, wenn `verify_hostname` auf `false` gesetzt ist:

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

Wenn `verify_hostname` auf `true` gesetzt ist, wird der Standard-Verifier von rustls verwendet, und der Hostname muss mit dem Zertifikat übereinstimmen.

## 8. Datenfluss der Ingestion

Das folgende Sequenzdiagramm zeigt, wie sich der Ingestion-Bereich in die allgemeine Ereignisschleife des Sensors einfügt. Der Ingestion-Bereich ist für die Schritte von der Verbindungsaufnahme bis zur Erzeugung von `DxlMessage` verantwortlich; alles nach der Übergabe gehört zu den Bereichen Detection und Distribution.

```mermaid
sequenceDiagram
    participant Broker as "OpenDXL Broker"
    participant Mqtt as "MQTT Client (mqtt.rs)"
    participant Tls as "TLS Verifier (tls.rs)"
    participant Parser as "DXL Parser (dxl.rs)"
    participant Engine as "DetectionEngine"

    Broker->>Mqtt: "Veröffentlichen (binäres DXL-Paket)"
    Mqtt->>Tls: "Serverzertifikat verifizieren (nur Kette)"
    Tls-->>Mqtt: "ServerCertVerified"
    Mqtt->>Parser: "raw: &[u8]"
    Parser->>Parser: "parse_dxl_message(raw)"
    Parser-->>Mqtt: "DxlMessage"
    Mqtt->>Engine: "DxlMessage (Übergabe)"
```

Der Vertrag des Ingestion-Bereichs lautet daher:

1. **Aufbau** einer TLS-gesicherten MQTT-Subscriber-Verbindung unter Verwendung von `build_mqtt_options`.
2. **Empfang** roher `Publish`-Pakete vom Broker.
3. **Parsing** jedes Pakets mit `parse_dxl_message` zu einer `DxlMessage`.
4. **Übergabe** der `DxlMessage` an die Erkennungsengine, die Checks auf gefälschte Broker, Validierung von Zertifikats-Thumbprints, Erkennung von Legacy-Chiffren und die Verfolgung der Service-TTL durchführt.

## 9. Designmerkmale

- **Passiv und nicht-intrusiv.** Der Sensor abonniert nur; er veröffentlicht niemals und verändert den Fabric-Zustand nicht. Dadurch ist eine Bereitstellung in produktiven Fabrics möglich, ohne bestehende Endpoint-Sicherheitsoperationen zu stören.
- **Versionsbewusst und vorwärtskompatibel.** Der Parser liest optionale Abschnitte nur dann, wenn die Protokoll-`version` dies erfordert, sodass er Nachrichten von Brokern und Clients aus DXL-Versionen 0 bis 3 verarbeiten kann.
- **Defensiv gegenüber fehlerhaften Eingaben.** Abgeschnittene Pakete, unbekannte Nachrichtentypen, Fehlercodes außerhalb des gültigen Bereichs und `other_fields`-Arrays mit ungerader Länge erzeugen alle beschreibende Fehler oder Warnungen, anstatt Panics oder stille Datenkorruptionen auszulösen.
- **Sprachübergreifende Normalisierung von Fehlercodes.** Die Behandlung von signierten/unsigned Fehlercodes stellt sicher, dass unabhängig davon, ob die Nachricht von einem Python-, JavaScript-, C++- oder Java-Client stammt, ein konsistenter `i32`-Wert vorliegt.
- **Deterministische Serialisierung.** `encode_dxl_message` sortiert die Schlüssel von `other_fields` und garantiert so eine stabile Byte-Ausgabe für dieselbe logische Nachricht.
- **Bedienerfreundliche Fehlerberichterstattung.** `TlsSetupError` benennt den genauen Dateipfad und den Grund für jeden TLS-Setup-Fehler, sodass ein Bediener ein Bereitstellungsproblem diagnostizieren kann, ohne einen Stack Trace lesen zu müssen.
- **Gezielte TLS-Relaxation.** `NoHostnameVerifier` überspringt nur den Hostname-Check, während die vollständige Kettenvalidierung beibehalten wird. Dies ermöglicht die Nutzung von Brokern mit nicht übereinstimmenden DNS-Namen, ohne die Transport-Sicherheit zu schwächen.

## 10. Wichtige Quellreferenzen

| Aspekt | Datei | Symbol | Zeile |
|---------|------|--------|------|
| Nachrichten-Datenmodell | [`src/dxl.rs`](../../../../src/dxl.rs) | `DxlMessage` | L7 |
| Konstanten für Nachrichtentypen | [`src/dxl.rs`](../../../../src/dxl.rs) | `MESSAGE_TYPE_REQUEST` … `MESSAGE_TYPE_ERROR` | L38–L44 |
| Einstiegspunkt für das Parsen | [`src/dxl.rs`](../../../../src/dxl.rs) | `parse_dxl_message` | L100 |
| Einstiegspunkt für das Kodieren | [`src/dxl.rs`](../../../../src/dxl.rs) | `encode_dxl_message` | L229 |
| Fehlermodell für die TLS-Einrichtung | [`src/mqtt.rs`](../../../../src/mqtt.rs) | `TlsSetupError` | L16 |
| Auswahl der Protokollversion | [`src/mqtt.rs`](../../../../src/mqtt.rs) | `protocol_versions` | L55 |
| Laden von Zertifikaten | [`src/mqtt.rs`](../../../../src/mqtt.rs) | `load_certs` | L71 |
| Laden von Schlüsseln | [`src/mqtt.rs`](../../../../src/mqtt.rs) | `load_keys` | L89 |
| Builder für MQTT-Optionen | [`src/mqtt.rs`](../../../../src/mqtt.rs) | `build_mqtt_options` | L98 |
| Verifizierer, der den Hostnamen ignoriert | [`src/tls.rs`](../../../../src/tls.rs) | `NoHostnameVerifier` | L10 |
| Konstruktion des Verifizierers | [`src/tls.rs`](../../../../src/tls.rs) | `NoHostnameVerifier::new` | L16 |

Diese Referenzen stellen die vollständige, wortwörtliche Oberfläche des Event-Ingestion-Bereichs dar. Die Aspekte der Erkennung, Normalisierung (OCSF/CEF) und der Sink-Weiterleitung, die die hier erzeugte `DxlMessage` verbrauchen, sind in ihren jeweiligen Bereichen dokumentiert.