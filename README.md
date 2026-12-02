# Controlul dinamic al accesului (ABAC/RBAC) pentru flote de dispozitive IoT

Proiect de licență. Sistemul decide, la fiecare mesaj MQTT, dacă un dispozitiv IoT sau un operator uman are voie să publice ori să se aboneze la un topic. Decizia combină două modele:

- **RBAC** (Role-Based Access Control): ce are voie un rol, în principiu;
- **ABAC** (Attribute-Based Access Control): dacă situația de acum permite accesul (scor de încredere, firmware, rețea, oră, MFA, carantină).

Spre deosebire de un ACL static, accesul nu se acordă o singură dată la conectare. Dacă un dispozitiv începe să se comporte suspect, scorul lui de încredere scade, cererile următoare sunt refuzate, iar dispozitivul ajunge automat în carantină. Și abonamentele lui deja active sunt revocate imediat.

> **Stadiu:** prototipul nucleului este funcțional (Python, fără dependențe externe). Broker-ul MQTT este deocamdată simulat în proces. Integrarea cu EMQX, Redis, PostgreSQL și Docker urmează (vezi [Plan](#plan)).

---

## Arhitectură

```
 Dispozitive IoT ── mTLS ──┐
                           ▼
 Operatori ── JWT+MFA ──▶ Broker MQTT + PEP ──── cerere ────▶ PDP (motor de decizie)
                           │   ▲            ◀─── decizie ────   │ 1. RBAC  2. ABAC
              telemetrie   │   │ revocare abonamente            │
                           ▼   │                                ├── politică ◀── PAP (JSON versionat)
                 Detector anomalii ── scor ──▶ PIP (atribute, încredere, stare) ──┘
                           │
                           ▼
                 Jurnal de audit (lanț de hash SHA-256)
```

| Componentă | Rol | Fișier |
|---|---|---|
| **PEP** (Policy Enforcement Point) | Interceptează fiecare publish/subscribe, aplică decizia, revocă abonamentele când se schimbă atributele | [`iotac/pep.py`](iotac/pep.py) |
| **PDP** (Policy Decision Point) | Ia decizia PERMIT / DENY și dă motivul | [`iotac/engine.py`](iotac/engine.py) |
| **PAP** (Policy Administration Point) | Politica: roluri și reguli, încărcate din JSON, cu reîncărcare fără restart | [`iotac/policy.py`](iotac/policy.py), [`policies/fleet_policy.json`](policies/fleet_policy.json) |
| **PIP** (Policy Information Point) | Atributele curente, scorul de încredere, carantina | [`iotac/attributes.py`](iotac/attributes.py) |
| Detector de anomalii | Frecvența mesajelor și valori imposibile fizic | [`iotac/anomaly.py`](iotac/anomaly.py) |

## Cum se ia o decizie

1. **Validare:** acțiunea este `publish` sau `subscribe`, iar topicul este corect format (fără wildcard-uri la publicare).
2. **Atribute:** se citește starea curentă a subiectului din PIP. Un subiect necunoscut primește DENY.
3. **RBAC:** rolurile se extind prin moștenire. Șabloanele de topic (`fleet/{subject.site}/{subject.id}/telemetry`) se completează cu datele subiectului, iar permisiunea trebuie să *acopere* complet topicul cerut. Așa este oprită falsificarea identității.
4. **ABAC:** se evaluează toate regulile care se *suprapun* cu cererea. Orice regulă încălcată duce la DENY, cu lista completă a motivelor.
5. **Aplicare și feedback:** decizia intră în jurnalul de audit. Un refuz RBAC (falsificare, mișcare laterală) scade scorul de încredere al dispozitivului.

Principii de siguranță:
- ABAC poate doar restrânge drepturile date de RBAC, niciodată să le lărgească.
- Un atribut lipsă sau imposibil de evaluat duce la refuz (*fail-closed*).
- Rezultatele ABAC nu se păstrează în cache, deci o schimbare de atribut contează chiar de la următoarea cerere.

## Scorul de încredere

```
T = 1 − 0,5·[firmware nesemnat] − 0,25·[firmware vechi] − 0,4·anomalie − min(0,05·refuzuri_RBAC, 0,4)
```

- **T < 0,6:** dispozitivul pierde accesul la date.
- **T < 0,4:** carantină automată. Toate cererile sunt refuzate, abonamentele sunt revocate și se trimite o alertă. Doar un administrator poate reactiva dispozitivul.

## Rulare

Ai nevoie de Python 3.11 sau mai nou. Nu trebuie instalat nimic altceva.

```bash
git clone https://github.com/tovarovskyi-oleksandr/Controlul-dinamic-al-accesului-ABAC-RBAC-pentru-flote-de-dispozitive-IoT.git
cd Controlul-dinamic-al-accesului-ABAC-RBAC-pentru-flote-de-dispozitive-IoT

python -m unittest -v          # 16 teste
python simulate.py             # scenarii + atac simulat + benchmark
python simulate.py bench 200000
```

`simulate.py` rulează trei etape:

1. **Scenarii de decizie:** 19 cazuri (senzor normal, falsificare de topic, rețea străină, firmware vechi sau nesemnat, gateway care încearcă să-și lărgească accesul, operator fără MFA sau în afara ferestrei de mentenanță, reîncărcare de politică, carantină).
2. **Compromitere live:** supapa `valve-07` trimite valori false și încearcă să comande alte dispozitive, până când este blocată și pusă în carantină.
3. **Benchmark:** debitul și latența motorului de decizie.

Exemplu de ieșire:

```
[ok ] PERMIT healthy sensor, own topic             therm-01 publish fleet/site-a/therm-01/telemetry
[ok ] DENY   spoofing another device's topic       therm-01 publish fleet/site-a/therm-02/telemetry
                - rbac: roles ['sensor'] grant no publish on 'fleet/site-a/therm-02/telemetry'
[ok ] DENY   outdated firmware -> data plane       therm-02 publish fleet/site-a/therm-02/telemetry
                - abac:firmware-compliance: subject.firmware_version='2.1.0' fails version_gte '2.4.0'
```

## Rezultate preliminare

Măsurate pe un laptop cu Windows, pe un singur fir de execuție:

| Ce s-a măsurat | Rezultat |
|---|---|
| Scenarii de decizie | 19 / 19 corecte |
| Mesaje malițioase până la primul refuz | 5 (~61 ms) |
| Timp până la carantina automată | ~231 ms |
| Dispozitiv sănătos în timpul atacului | 50 / 50 mesaje permise |
| Debitul motorului de decizie | ~51.000 decizii/s |
| Latența unei decizii (p50 / p95 / p99) | 20,9 / 24,1 / 35,2 µs |

Timpii în milisecunde depind de rezoluția ceasului din Windows (~15 ms). De aceea metrica principală este numărul de mesaje până la blocare.

## Structura proiectului

```
iotac/
  topics.py       validarea topicurilor MQTT: acoperire (RBAC) și suprapunere (ABAC)
  policy.py       roluri, permisiuni, reguli, operatori, încărcare din JSON
  engine.py       motorul de decizie (PDP)
  attributes.py   atribute, scor de încredere, carantină (PIP)
  anomaly.py      detector de anomalii
  pep.py          broker simulat (PEP) + jurnal de audit
  fleet.py        flota de test
policies/
  fleet_policy.json
simulate.py       demonstrație și benchmark
tests/
  test_engine.py
```

## Plan

- [x] Nucleul: model RBAC + ABAC, motor de decizie, scor de încredere, carantină, audit
- [ ] API REST cu FastAPI (`/decide`, `/policies`, `/subjects`, `/audit`)
- [ ] Broker EMQX real, cu autorizare prin HTTP; clienți MQTT cu mTLS
- [ ] Redis pentru atribute, PostgreSQL pentru politici și audit
- [ ] Docker Compose: tot sistemul pornește cu `docker compose up`
- [ ] Monitorizare cu Prometheus + Grafana
- [ ] Evaluare experimentală: 100 / 1.000 / 10.000 de dispozitive, comparație cu ACL static (Mosquitto) și cu OPA

## Tehnologii

Python 3.11+ · FastAPI · EMQX / MQTT 5 · TLS 1.3 / mTLS · JWT · Redis · PostgreSQL · Prometheus · Grafana · Docker Compose · pytest · Locust

## Autor

Oleksandr Tovarovskyi, Universitatea „Ștefan cel Mare” din Suceava. Lucrare de licență, 2026–2027.
