# BZTIoT — Blockchain-Based Zero Trust Security Framework for IoT Devices

> **Academic Project** | CVR College of Engineering  
> **Core Principle:** Never Trust, Always Verify  
> **Current Stack:** Spring Boot, React, PostgreSQL, ESP32/Wokwi, MQTT  
> **Planned Extension:** Hyperledger Besu Blockchain Integration

## 1. Project Overview

BZTIoT is a Zero Trust security framework designed to protect IoT devices and their communication with backend services.

Traditional perimeter-based IoT security can place too much trust in devices after initial authentication. This project applies continuous verification by evaluating every incoming device message using identity, behavior, historical activity, and security-state signals before access is granted.

The system uses ESP32 devices simulated with Wokwi, MQTT for communication, a Spring Boot backend for authentication and policy decisions, PostgreSQL for operational persistence, and a React administration dashboard.

Blockchain audit logging using Hyperledger Besu is a planned next development phase.

## 2. Project Objectives

- Authenticate registered IoT devices using challenge-response verification.
- Continuously evaluate device trust.
- Detect suspicious behavior such as excessive message rates, replay attempts, and unauthorized topics.
- Apply risk-based access decisions.
- Maintain trust history and security event records.
- Extend the system with a blockchain-based audit trail.

## 3. System Architecture

### Current implementation

```text
ESP32 + DHT22 (Wokwi)
          |
          v
       MQTT Broker
          |
          v
   Spring Boot Backend
   +--------------------------+
   | Device Authentication    |
   | Zero Trust Evaluation    |
   | Trust Score Calculation  |
   | Policy Risk Decision     |
   | Security Event Logging   |
   +--------------------------+
          |
          v
       PostgreSQL
          |
          v
      REST APIs
          |
          v
    React Dashboard
```

### Planned blockchain extension

```text
Spring Boot Security Events
          |
          v
Blockchain Audit Service
          |
          v
        Web3j
          |
          v
   Hyperledger Besu
          |
          v
 Solidity Smart Contract
```

## 4. Technology Stack

| Layer | Technology | Purpose |
|---|---|---|
| IoT simulation | ESP32, Wokwi, DHT22 | Device and sensor simulation |
| Firmware | Arduino C++ | Authentication and MQTT publishing |
| Messaging | MQTT | Device communication |
| Backend | Java, Spring Boot | Authentication, trust evaluation, APIs |
| Database | PostgreSQL | Operational and security data |
| ORM | Spring Data JPA, Hibernate | Database access |
| Frontend | React, Vite | Administration dashboard |
| Security | ECDSA, SHA-256 | Device authentication and firmware hash validation |
| Planned blockchain | Hyperledger Besu, Solidity, Web3j | Tamper-evident audit records |

## 5. Zero Trust Model

The system evaluates four trust dimensions:

| Dimension | Symbol | Weight |
|---|---|---:|
| Identity | I | 35% |
| Behavioral | B | 30% |
| Historical | H | 15% |
| Security State | S | 20% |

The composite trust score is:

```text
T = 0.35I + 0.30B + 0.15H + 0.20S
```

| Trust Score | Decision |
|---|---|
| 80–100 | ALLOW |
| 60–79 | RESTRICT |
| 40–59 | QUARANTINE |
| Below 40 | DENY |

Special security conditions, such as a revoked device or detected replay, can trigger denial independently of the numeric score.

## 6. Implemented Features

### Device Authentication
- Device registration and public-key association.
- ECDSA challenge-response authentication.
- Nonce validation.
- Firmware hash validation.
- Device re-authentication.

### Zero Trust and Policy Risk Decision
- Dynamic trust score calculation.
- Identity, behavioral, historical, and security-state evaluation.
- Message-rate monitoring.
- Replay-attempt detection.
- Unauthorized-topic detection.
- ALLOW, RESTRICT, QUARANTINE, and DENY decisions.
- Trust-score history and access-decision logging.

### Backend and Database
- Spring Boot REST APIs.
- MQTT message handling.
- PostgreSQL persistence.
- Device and security-event management.

### Dashboard
- Device monitoring.
- Trust-score information.
- Device details and history.
- Security-event monitoring.

### IoT Simulation
- ESP32 and DHT22 using Wokwi.
- MQTT sensor data publishing.
- Backend authentication and communication.

## 7. End-to-End Data Flow

1. Administrator registers an IoT device.
2. Device requests an authentication challenge.
3. Device signs the challenge using its private key.
4. Backend verifies the signature using the registered public key.
5. Authenticated device publishes sensor data through MQTT.
6. Backend evaluates device identity, behavior, history, and security state.
7. Policy service determines the access decision.
8. Relevant sensor readings, trust history, decisions, and security events are stored in PostgreSQL.
9. React dashboard displays device and security information.

## 8. Database Overview

| Table / Entity | Purpose |
|---|---|
| devices | Registered device information and status |
| sensor_readings | Accepted sensor measurements |
| trust_score_history | Trust component values and composite score |
| access_decision_log | Access decisions and reasons |
| security_events | Authentication and security events |

PostgreSQL will continue to handle operational data. The planned blockchain layer will record selected security-critical events.

## 9. Project Structure

```text
.
├── firmware/
│   └── sketch.ino
├── frontend/
│   └── src/
├── src/
│   ├── main/
│   │   ├── java/edu/cvr/bztiot/
│   │   │   ├── config/
│   │   │   ├── controller/
│   │   │   ├── dto/
│   │   │   ├── model/
│   │   │   ├── repository/
│   │   │   └── service/
│   │   └── resources/
│   └── test/
├── pom.xml
├── mvnw
└── README.md
```

## 10. Setup and Execution

### Prerequisites

- Java compatible with the project configuration.
- PostgreSQL.
- Node.js and npm.
- MQTT broker.
- Wokwi account.
- ngrok or another suitable development tunnel when required.

### Clone the repository

```bash
git clone https://github.com/mnjayanthkumar/Blockchain-Based-Zero-Trust-IoT.git
cd Blockchain-Based-Zero-Trust-IoT
```

### Configure the backend

Create the PostgreSQL database and configure the database connection using environment variables or local, untracked configuration.

Do not commit passwords, private keys, API tokens, or other secrets.

### Start the backend

```bash
./mvnw spring-boot:run
```

### Start the frontend

```bash
cd frontend
npm install
npm run dev
```

Open the local URL printed by Vite.

### Run the ESP32 simulation

1. Open the firmware project in Wokwi.
2. Configure the backend URL in the firmware.
3. Provision the device private key locally.
4. Register the corresponding public key and expected firmware hash with the backend.
5. Start the simulation and verify the serial output, backend logs, and dashboard.

**Note:** The public repository intentionally excludes a usable device private key.

## 11. Testing and Validation

Validation scenarios have included:

- Successful device authentication.
- Message-rate threshold violations.
- Sensor/anomaly-related trust evaluation.
- Firmware hash mismatch handling.
- Replay-attempt rejection.
- Unauthorized MQTT topic handling.
- Security-event recording.

Run automated tests:

```bash
./mvnw test
```

## 12. Development Roadmap

### Phase 1 — Core IoT Framework

**Status: Completed**

- ESP32/Wokwi simulation.
- MQTT communication.
- Spring Boot backend.
- PostgreSQL integration.
- Initial React dashboard.

### Phase 2 — Device Authentication and Monitoring

**Status: Completed**

- Device registration.
- ECDSA challenge-response authentication.
- Firmware hash validation.
- Device status monitoring.
- Authentication and security-event logging.

### Phase 3 — Zero Trust and Policy Risk Decision

**Status: Completed**

- Dynamic trust-score calculation.
- Identity, behavior, history, and security-state evaluation.
- Behavioral monitoring and rate limiting.
- Replay detection.
- Unauthorized-topic detection.
- Risk-based ALLOW, RESTRICT, QUARANTINE, and DENY decisions.
- Trust history and access-decision persistence.

### Phase 4 — Hyperledger Besu Blockchain Integration

**Status: Planned — Next Major Phase**

**Objective:** Introduce a permissioned blockchain audit layer for selected security-critical events.

Planned tasks:

1. Set up a private Hyperledger Besu network.
2. Design and develop Solidity smart contracts for audit records.
3. Integrate the smart contract with Spring Boot using Web3j.
4. Record selected trust decisions and security events on-chain.
5. Record device registration and revocation events.
6. Store transaction hashes and blockchain references.
7. Implement audit retrieval and verification.

**Data placement:**

- PostgreSQL: sensor readings, device information, and operational records.
- Blockchain: selected security-critical events requiring tamper-evident auditing.

### Phase 5 — Blockchain Audit Dashboard and Production Readiness

**Status: Planned**

The existing React dashboard will be extended with blockchain audit functionality.

Planned dashboard enhancements:

- Dedicated Blockchain Audit page.
- Display transaction hashes and block numbers.
- Display timestamps, device identifiers, trust scores, and access decisions.
- Retrieve blockchain audit history through backend APIs.
- Show transaction verification status.
- Add audit-history filtering and inspection.
- Integrate a block explorer if deployed.

Production-readiness improvements:

- Secure device and blockchain key management.
- MQTT TLS for production communication.
- Role-based access control.
- Improved monitoring and error handling.
- Deployment and configuration improvements.

**Not currently in scope:** Additional sensor types and device-to-device trust. The remaining major development work is blockchain integration and extending the existing dashboard.

## 13. Security Notes

- Never commit database passwords, dashboard credentials, API tokens, private keys, or certificates.
- The firmware private key is intentionally excluded from this public repository.
- Rotate credentials that may have been exposed in earlier commits or documentation.
- Use secure key storage and strong credentials for deployed environments.
- Public MQTT brokers and development tunnels are intended for simulation/testing, not production.
- A fixed demonstration firmware hash is not equivalent to hardware-backed firmware attestation.

---

**Project:** BZTIoT — Blockchain-Based Zero Trust Security Framework for IoT Devices  
**Repository:** https://github.com/mnjayanthkumar/Blockchain-Based-Zero-Trust-IoT
