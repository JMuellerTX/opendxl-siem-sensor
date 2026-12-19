# Event-Normalisierung-Domain

## 1. Übersicht

Die **Event-Normalisierung-Domain** ist die vierte Stufe der `opendxl-siem-sensor`-Pipeline. Sie befindet sich zwischen der Security-Detection-Domain (`detections.rs`) und der Event-Distribution-Domain (`syslog.rs`, `kafka.rs`, `http.rs`). Ihre Aufgabe besteht darin, die rohen, domänenspezifischen Sicherheitsbeobachtungen, die von der Detection-Engine erzeugt werden, in **standardisierte, für SIEM-Systeme verwertbare Datensätze** umzuwandeln.

Die Domain wird über zwei Module implementiert:

| Modul | Rolle |
|--------|------|
| [`src/ocsf.rs`](../../../../src/ocsf.rs) | Definiert das **OCSF (Open Cybersecurity Schema Framework)**-Datenschema — die kanonische, strukturierte Darstellung jedes normalisierten Events. |
| [`src/cef.rs`](../../../../src/cef.rs) | Implementiert die **ArcSight CEF (Common Event Format)**-Serialisierungsschicht, die ein `OcsfEvent` in eine einzeilige CEF-Zeichenfolge für die SIEM-Übernahme konvertiert. |

Ein wichtiger architektonischer Aspekt: **OCSF ist die Single Source of Truth; CEF ist ein Serialisierungsziel.** Der CEF-Formatter verarbeitet OCSF-Daten, anstatt als eigenständiger Normalisierungspfad zu fungieren. Das Ausgabeformat (OCSF JSON oder CEF) wird zur Dispatch-Zeit über die CLI-Option `Format` ausgewählt.

```mermaid
flowchart LR
    DET["DetectionEngine (detections.rs)"] -->|"OcsfEvent"| OCSF["ocsf.rs<br/>OcsfEvent-Datenmodell"]
    OCSF -->|"serde JSON"| JSON["OCSF-JSON-Ausgabe"]
    OCSF -->|"format_cef"| CEF["cef.rs<br/>ArcSight-CEF-Zeichenkette"]
    JSON --> SINKS["Verteilungssenken"]
    CEF --> SINKS
```

## 2. OCSF-Datenmodell (`ocsf.rs`)

Das OCSF-Modell besteht aus einer Reihe von `serde`-abgeleiteten Structs und einem einzigen untagged Enum, das alle Ereignistypen vereinheitlicht. Jedes Struct leitet `Debug, Serialize, Deserialize, Clone` ab, was sowohl die JSON-Serialisierung als auch die Round-Trip-Deserialisierung ermöglicht.

### 2.1 Gemeinsame Metadaten

Alle Ereignisse enthalten einen gemeinsamen `OcsfMetadata`-Block, der das erzeugende Produkt identifiziert.

```rust
// ocsf.rs L6-L15
pub struct OcsfMetadata {
    pub product: OcsfProduct,
}

pub struct OcsfProduct {
    pub name: String,
    pub vendor_name: String,
    pub version: String,
}
```

Für `OcsfMetadata` wird eine `Default`-Implementierung bereitgestellt, die die Produktidentität wie folgt befüllt:
- `name`: `"OpenDXL SIEM Sensor"`
- `vendor_name`: `"OpenDXL"`
- `version`: `"1.0.0"`

Dieser Standardwert wird im gesamten Codebase (und in den CEF-Unit-Tests) verwendet, sodass Event-Konstruktoren den Produktblock nicht wiederholen müssen.

### 2.2 Event-Varianten

Der `OcsfEvent`-Enum wird als `#[serde(untagged)]` deklariert. Das bedeutet, dass bei der Serialisierung die innere Struktur direkt ausgegeben wird (ohne Wrapper-Tag) und bei der Deserialisierung die Variante anhand der Feldstruktur abgeleitet wird.

```rust
// ocsf.rs L196-L201
#[serde(untagged)]
pub enum OcsfEvent {
    NetworkActivity(NetworkActivity),
    ApiActivity(ApiActivity),
    DetectionFinding(DetectionFinding),
}
```

Die drei Varianten werden drei OCSF-Klassen zugeordnet:

| Variante | OCSF-Klassen-UID | Kategorie | Zweck |
|---------|---------------|----------|---------|
| `NetworkActivity` | `4001` | `4` (Network Activity) | Client-Verbindung/Getrenntwerden am Fabric |
| `ApiActivity` | `6003` | `6` (Application Activity) | API-Aufrufe für Service-Registrierung/Abmeldung |
| `DetectionFinding` | `2004` | `2` (Findings) | Sicherheitsanomalien, die von der Engine gemeldet werden |

### 2.3 `NetworkActivity` (Klasse 4001)

Stellt ein Netzwerkverbindungsereignis dar (z. B. ein Client, der sich mit dem Broker verbindet).

```rust
// ocsf.rs L31-L48
pub struct NetworkActivity {
    pub activity_id: i32, // 1: Connect, 2: Disconnect, etc.
    pub activity_name: String,
    pub category_uid: i32, // 4: Network Activity
    pub category_name: String,
    pub class_uid: i32, // 4001
    pub class_name: String,
    pub severity_id: i32, // 1: Informational
    pub severity: String,
    pub time: i64,     // Epoch milliseconds
    pub type_uid: i32, // 400101 for connect
    pub type_name: String,
    pub metadata: OcsfMetadata,

    // Custom context
    pub src_endpoint: Option<OcsfEndpoint>,
    pub tls: Option<OcsfTls>,
    pub connection_info: Option<OcsfConnectionInfo>,
    pub client_guid: String,                  // Split out (thumbprint)
    pub client_instance_guid: Option<String>, // Full value
}
```

Die Felder des „custom context“ sind die sicherheitsrelevanten Payloads:

- **`OcsfEndpoint`** (`L54-L59`) — Quellidentität, mit optionalen `uid` und `ip`. Beide verwenden `#[serde(skip_serializing_if = "Option::is_none")]`, sodass fehlende Werte aus dem JSON weggelassen werden.
- **`OcsfTls`** (`L62-L67`) — Details zur TLS-Verhandlung: `version`, `cipher_suites: Vec<String>` und ein optionales `certificate`.
- **`OcsfCertificate`** (`L70-L72`) — enthält einen einzelnen `fingerprint` (den Zertifikats-Thumbprint).
- **`OcsfConnectionInfo`** (`L75-L77`) — enthält `protocol_name` (z. B. `"mqtt"`).

Das Feld `client_guid` speichert den Zertifikats-Thumbprint (die ausgegliederte Identität), während `client_instance_guid` optional den vollständigen Client-GUID-Wert speichert.

### 2.4 `ApiActivity` (Klasse 6003)

Stellt eine API-Operation auf Anwendungsebene dar, die für die Registrierung und Abmeldung von Diensten verwendet wird.

```rust
// ocsf.rs L81-L97
pub struct ApiActivity {
    pub activity_id: i32, // 1: Create, 2: Read, 3: Update, 4: Delete
    pub activity_name: String,
    pub category_uid: i32, // 6: Application Activity
    pub category_name: String,
    pub class_uid: i32, // 6003
    pub class_name: String,
    pub severity_id: i32, // 1: Informational
    pub severity: String,
    pub time: i64,     // Epoch milliseconds
    pub type_uid: i32, // 600301 for create (register), 600304 for delete (unregister)
    pub type_name: String,
    pub metadata: OcsfMetadata,

    pub api: OcsfApi,
    pub actor: Option<OcsfActor>,
}
```

Unterstützte Typen:

```rust
// ocsf.rs L100-L112
pub struct OcsfApi {
    pub operation: String,
    pub service: OcsfService,
}

pub struct OcsfService {
    pub name: String,
    pub uid: String, // Service GUID
}

pub struct OcsfActor {
    pub user: OcsfUser,
}
```

`OcsfUser` enthält eine `uid` (die Client-GUID). Das Feld `type_uid` unterscheidet zwischen Registrierung (`600301`, create) und Abmeldung (`600304`, delete).

### 2.5 `DetectionFinding` (Klasse 2004)

Stellt einen Sicherheitsbefund dar, der von der Erkennungseinheit ausgegeben wird (z. B. gespoofter Broker, unbekanntes Zertifikat, Legacy-Chiffre, TTL-Ablauf usw.).

```rust
// ocsf.rs L120-L135
pub struct DetectionFinding {
    pub activity_id: i32, // 1: Create
    pub activity_name: String,
    pub category_uid: i32, // 2: Findings
    pub category_name: String,
    pub class_uid: i32, // 2004
    pub class_name: String,
    pub severity_id: i32, // 3: Medium, 4: High, 5: Critical, 6: Fatal
    pub severity: String,
    pub time: i64,     // Epoch milliseconds
    pub type_uid: i32, // 200401
    pub type_name: String,
    pub metadata: OcsfMetadata,

    pub finding_info: OcsfFindingInfo,
    pub suser: Option<String>,
}
```

`OcsfFindingInfo` (`L138-L141`) enthält `title` und `desc`. Das Feld `suser` benennt optional das Subjekt (Client), auf das sich der Befund bezieht. Beachten Sie, dass die Schweregradskala für Befunde, im Gegensatz zu den Aktivitätsereignissen, bei `3: Medium` beginnt (Befunde sind nie rein informativ).

### 2.6 Vereinheitlichte Accessor-Methoden

Da `OcsfEvent` ein untagged Enum ist, benötigt der nachgelagerte Code (Dispatch, menschenlesbare Ausgabe, CEF-Formatierung) eine einheitliche Möglichkeit, gemeinsame Eigenschaften zu lesen, ohne an jedem Aufrufort ein Pattern-Matching durchführen zu müssen. Der `impl OcsfEvent`-Block stellt diese Accessors bereit:

| Methode | Rückgabe | Verhalten |
|--------|--------|----------|
| `class_id()` | `i32` | Gibt die `class_uid` der Variante zurück (4001 / 6003 / 2004). |
| `event_name()` | `&str` | Gibt `activity_name` für Aktivitätsereignisse oder `finding_info.title` für Befunde zurück. |
| `severity_id()` | `i32` | Gibt die `severity_id` der Variante zurück. |
| `time()` | `i64` | Gibt die Ereigniszeit in Epoch-Millisekunden zurück. |
| `severity()` | `&str` | Gibt das menschenlesbare Schweregrad-Label zurück. |
| `principal()` | `Option<&str>` | Gibt das Subjekt zurück, auf das sich der Datensatz bezieht: den Client für eine Verbindung, den aufrufenden Client für eine API-Aktivität oder das Subjekt für eine Erkennung. Gibt `None` zurück, wenn der Payload niemanden benannt hat. Wird vom Pfad für die menschenlesbare Ausgabe verwendet. |

Diese Accessors sind die primäre Schnittstelle, die von `cef.rs` (der `class_id()`, `event_name()` und `severity_id()` aufruft, um den CEF-Header zu erstellen) und vom Dispatch bzw. der menschenlesbaren Ausgabe in `main.rs` genutzt wird.

## 3. CEF-Serialisierungsschicht (`cef.rs`)

Die CEF-Schicht wandelt ein `OcsfEvent` in eine einzeilige ArcSight-CEF-Zeichenkette um. Sie stellt drei öffentliche Funktionen bereit:

```rust
// cef.rs L4
pub fn escape_cef_header(value: &str) -> String
// cef.rs L15
pub fn escape_cef_extension(value: &str) -> String
// cef.rs L26
pub fn format_cef(event: &OcsfEvent) -> String
```

### 3.1 CEF-Escaping-Regeln

CEF verfügt über zwei unterschiedliche Escaping-Kontexte, die jeweils eigene reservierte Zeichen besitzen. Beide Funktionen escapen zunächst den Backslash, dann den kontextspezifischen Trenner, danach Zeilenumbruch/Wagenrücklauf und entfernen abschließend alle verbleibenden Steuerzeichen.

**Header-Escaping** (`escape_cef_header`, `L4-L13`) — Der Header ist durch Pipes getrennt, daher ist `|` der reservierte Trenner:

| Eingabe | Ausgabe |
|-------|--------|
| `\` | `\\` |
| `\|` | `\|` |
| `\n` | `\n` (wörtlicher Backslash-n) |
| `\r` | `\r` (wörtlicher Backslash-r) |
| andere Steuerzeichen | entfernt |

**Extension-Escaping** (`escape_cef_extension`, `L15-L24`) — Die Extension besteht aus `key=value`-Paaren, daher ist `=` der reservierte Trenner:

| Eingabe | Ausgabe |
|-------|--------|
| `\` | `\\` |
| `=` | `\=` |
| `\n` | `\n` (wörtlicher Backslash-n) |
| `\r` | `\r` (wörtlicher Backslash-r) |
| andere Steuerzeichen | entfernt |

Die Reihenfolge ist entscheidend: Der Backslash wird **zuerst** escapet, damit nachfolgend eingefügte Escape-Sequenzen nicht doppelt escapet werden. Der Unit-Test `test_escape_cef` bestätigt das Verhalten:

```rust
assert_eq!(escape_cef_header("foo|bar\\baz"), "foo\\|bar\\\\baz");
assert_eq!(escape_cef_extension("key=value\\line\n"), "key\\=value\\\\line\\n");
```

### 3.2 CEF-Header-Konstruktion

`format_cef` (`L26`) erstellt den CEF-Header mit einem festen Satz von identifizierenden Werten:

| CEF-Header-Feld | Wert |
|------------------|-------|
| Version | `0` |
| Device Vendor | `OpenDXL` |
| Device Product | `opendxl-siem-sensor` |
| Device Version | `1.0` |
| Device Class ID | `event.class_id()` (4001 / 6003 / 2004) |
| Device Event Class ID / Name | `event.event_name()` |
| Device Severity | `event.severity_id()` |

Der Header wird wie folgt zusammengebaut:

```rust
let mut header = format!(
    "CEF:{}|{}|{}|{}|{}|{}|{}|",
    version,
    escape_cef_header(vendor),
    escape_cef_header(product),
    escape_cef_header(dev_version),
    escape_cef_header(&class_id),
    escape_cef_header(name),
    escape_cef_header(&severity)
);
```

Jeder Header-Wert wird durch `escape_cef_header` verarbeitet, um eine gültige, einzeilige CEF-Aufzeichnung zu gewährleisten.

### 3.3 Abbildung von Erweiterungsfeldern

Erweiterungsfelder werden in einem `BTreeMap<String, String>` gesammelt. Die Verwendung eines `BTreeMap` (anstelle eines `HashMap`) garantiert eine **deterministische, lexikografisch sortierte Schlüsselreihenfolge** in der Ausgabe, was für reproduzierbare Aufzeichnungen und eine stabile SIEM-Auswertung wichtig ist.

Die Abbildung ist variantenspezifisch:

**`NetworkActivity`** — bildet den Verbindungs- und TLS-Kontext ab:

| CEF Key | Source Field |
|---------|-------------|
| `deviceCustomNumber1` | `type_uid` |
| `deviceCustomNumber1Label` | `"type_uid"` |
| `deviceCustomString1` | `client_guid` |
| `deviceCustomString1Label` | `"client_guid"` |
| `src` | `src_endpoint.ip` (falls vorhanden) |
| `app` | `connection_info.protocol_name` (falls vorhanden) |
| `deviceCustomString2` | `tls.version` (falls nicht leer) |
| `deviceCustomString2Label` | `"tls_version"` |
| `deviceCustomString3` | erster Eintrag in `tls.cipher_suites` (falls vorhanden) |
| `deviceCustomString3Label` | `"cipher"` |
| `deviceCustomString4` | `tls.certificate.fingerprint` (falls vorhanden) |
| `deviceCustomString4Label` | `"cert_thumbprint"` |

**`ApiActivity`** — bildet den Service und den Akteur ab:

| CEF Key | Source Field |
|---------|-------------|
| `deviceCustomNumber1` | `type_uid` |
| `deviceCustomNumber1Label` | `"type_uid"` |
| `deviceCustomString1` | `api.service.uid` |
| `deviceCustomString1Label` | `"service_uid"` |
| `deviceCustomString2` | `api.service.name` |
| `deviceCustomString2Label` | `"service_name"` |
| `deviceCustomString3` | `actor.user.uid` (falls vorhanden) |
| `deviceCustomString3Label` | `"client_guid"` |

**`DetectionFinding`** — bildet die Beschreibung und das Subjekt des Befunds ab:

| CEF Key | Source Field |
|---------|-------------|
| `deviceCustomNumber1` | `type_uid` |
| `deviceCustomNumber1Label` | `"type_uid"` |
| `msg` | `finding_info.desc` |
| `suser` | `suser` (falls vorhanden) |

### 3.4 Zusammenbau der Erweiterungszeichenkette

Nachdem die Map befüllt wurde, wird die Erweiterungszeichenkette erstellt, indem über die (sortierten) Einträge iteriert und `key=value`-Paare angehängt werden, wobei jeder Wert durch `escape_cef_extension` verarbeitet wird:

```rust
let mut ext_str = String::new();
for (k, v) in ext {
    ext_str.push_str(&format!("{}={} ", k, escape_cef_extension(&v)));
}

header.push_str(ext_str.trim_end());
```

Der nachfolgende Leerzeichen wird entfernt, sodass das endgültige CEF-Record kein Leerzeichen am Ende enthält.

### 3.5 Beispielausführungen

Die Unit-Tests in `cef.rs` dokumentieren die genaue Ausgabe für repräsentative Eingaben.

**Minimales Netzwerkereignis** (ohne TLS, ohne Quell-IP):

```
CEF:0|OpenDXL|opendxl-siem-sensor|1.0|4001|Connect|1|deviceCustomNumber1=400101 deviceCustomNumber1Label=type_uid deviceCustomString1=client-123 deviceCustomString1Label=client_guid
```

**Vollständiges Netzwerkereignis** (mit TLS, Quell-IP und Protokoll):

```
CEF:0|OpenDXL|opendxl-siem-sensor|1.0|4001|Connect|1|app=mqtt deviceCustomNumber1=400101 deviceCustomNumber1Label=type_uid deviceCustomString1=5a752ed6a24f6d2dd77634b0c68dd729b48d4613 deviceCustomString1Label=client_guid deviceCustomString2=TLSv1.3 deviceCustomString2Label=tls_version deviceCustomString3=TLS_AES_256_GCM_SHA384 deviceCustomString3Label=cipher deviceCustomString4=5a752ed6a24f6d2dd77634b0c68dd729b48d4613 deviceCustomString4Label=cert_thumbprint src=172.17.0.1
```

Beachte die lexikografische Sortierung der Extension-Keys (`app`, `deviceCustomNumber1`, `deviceCustomNumber1Label`, `deviceCustomString1`, …, `src`), die eine direkte Folge des `BTreeMap`-Containers ist.

## 4. Domain Flow

Die folgende Abbildung zeigt den internen Ablauf der Event Normalization Domain, von einem rohen Detection-/Event-Eingang bis zu einer formatierten Ausgabestring:

```mermaid
flowchart TD
    A["OcsfEvent-Eingabe"] --> B{"Eventvariante?"}
    B -->|"NetworkActivity"| C["Netzwerkfelder extrahieren<br/>(type_uid, client_guid, src IP, Protokoll, TLS)"]
    B -->|"ApiActivity"| D["API-Felder extrahieren<br/>(type_uid, service uid/name, actor)"]
    B -->|"DetectionFinding"| E["Ergebnisfelder extrahieren<br/>(type_uid, Beschreibung, Subjekt)"]
    C --> F["BTreeMap-Erweiterungsfelder befüllen"]
    D --> F
    E --> F
    F --> G["CEF-Header erstellen<br/>(version, vendor, product, class, name, severity)"]
    G --> H["Headerwerte escapen<br/>(escape_cef_header)"]
    H --> I["Erweiterungswerte escapen<br/>(escape_cef_extension)"]
    I --> J["Einzeilige CEF-Zeichenkette zusammenstellen"]
    J --> K["CEF-Zeichenkette an Dispatch zurückgeben"]
```

## 5. Integration mit der Pipeline

Der Normalisierungsbereich wird aus der Orchestrierungsebene in `main.rs` aufgerufen. Das zweistufige Ausgabemodell bedeutet, dass die Pipeline pro verarbeiteter Nachricht **zwei Arten** normalisierter Datensätze erzeugt:

1. **Aktivitätsereignisse** (`Kind::Event`) — `NetworkActivity`- und `ApiActivity`-Datensätze, die von `handle_dxl_message` erzeugt werden und beobachtete Fabric-Aktivitäten (Verbindungen, Registrierungen) darstellen.
2. **Erkennungsergebnisse** (`Kind::Detection`) — `DetectionFinding`-Datensätze, die von `DetectionEngine::process_event_with_cert` oder `report_spoofed_broker_event` erzeugt werden und Sicherheitsanomalien darstellen.

Beide Arten werden über `dispatch_record` geleitet, das das per CLI ausgewählte Ausgabeformat anwendet:
- **OCSF JSON** — Das `OcsfEvent` wird direkt über `serde_json` serialisiert (unter Nutzung der `Serialize`-Derivates und des `#[serde(untagged)]`-Enums).
- **CEF** — Das `OcsfEvent` wird an `format_cef` übergeben, um die einzeilige CEF-Zeichenfolge zu erzeugen.

Die normalisierten Datensätze werden anschließend über ihre jeweiligen Kanäle an die aktiven Sinks (Syslog, Kafka, HTTP-Webhook) verteilt.

## 6. Designüberlegungen

- **OCSF als kanonisches Modell.** Alle strukturierten Daten befinden sich in `ocsf.rs`. CEF ist ein reines Serialisierungsziel, was eine einzige Quelle der Wahrheit beibehält und abweichende Felddefinitionen zwischen den beiden Ausgabeformaten vermeidet.
- **Deterministische CEF-Ausgabe.** Das `BTreeMap` garantiert eine stabile Schlüsselreihenfolge, wodurch CEF-Datensätze reproduzierbar und leichter zu diffen, zu loggen und nachgelagert zu parsen sind.
- **Selektive Serialisierung.** Optionale OCSF-Felder verwenden `#[serde(skip_serializing_if = "Option::is_none")]`, was die JSON-Ausgabe kompakt hält, indem fehlende Werte weggelassen werden (z. B. ein fehlendes Zertifikat oder eine fehlende Quell-IP).
- **Robustes Escaping.** Das Escaping in zwei Kontexten (Header vs. Extension) mit Backslash-priorisierter Reihenfolge und der Entfernung von Steuerzeichen stellt sicher, dass beliebige Feldwerte (einschließlich Zertifikats-Thumbprints, Chiffrenamen und Freitext-Beschreibungen von Befunden) die einzeilige CEF-Struktur nicht brechen können.
- **Uniforme Accessors.** Die Accessor-Methoden von `OcsfEvent` (`class_id`, `event_name`, `severity_id`, `time`, `severity`, `principal`) ermöglichen es den Dispatch- und Formatierungsebenen, alle drei Ereignisvarianten einheitlich zu behandeln, was den Boilerplate-Code für Pattern-Matching reduziert.
- **Schweregrad-Semantik.** Aktivitätsereignisse verwenden die informative Baseline (`severity_id: 1`), während Erkennungsergebnisse die erhöhte Skala verwenden (`3: Medium` bis `6: Fatal`), was widerspiegelt, dass Befunde inhärent sicherheitsrelevant sind.

## 7. Zusammenfassung

Der Event-Normalisierungsbereich stellt die Brücke zwischen den internen Sicherheitsbeobachtungen des Sensors und den standardisierten Formaten dar, die von nachgelagerten SIEM-Plattformen erwartet werden. `ocsf.rs` definiert ein sauberes, serde-basiertes OCSF-Datenmodell mit drei Event-Varianten (Network Activity 4001, API Activity 6003, Detection Finding 2004) und einem Satz einheitlicher Accessor-Methoden. `cef.rs` implementiert die ArcSight-CEF-Serialisierung mit kontextspezifischem Escaping, einer deterministischen, auf `BTreeMap` basierenden Erweiterungsstruktur und variantenspezifischer Feldzuordnung. Zusammen stellen sie sicher, dass jeder normalisierte Datensatz sowohl strukturell standardisiert (OCSF) als auch direkt von führenden SIEM-Produkten verarbeitet werden kann (CEF), wobei das Ausgabeformat zur Dispatch-Zeit ausgewählt wird.