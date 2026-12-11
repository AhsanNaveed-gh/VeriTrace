# VeriTrace

**VeriTrace** is a cryptographic honeypot, digital forensics, and chain-of-custody platform built with **.NET 10**, **PostgreSQL**, **ECDSA P-256**, **Ethereum Sepolia anchoring**, and **React**.  
It captures adversarial probes against realistic decoy API endpoints, classifies attacks using **MITRE ATT&CK**, seals evidence into a sequential SHA-256 hash chain signed with ECDSA P-256, anchors chain-head digests on-chain via Nethereum, and generates court-ready forensic PDF certificates.

---

## Architecture Overview

```text
VeriTrace.slnx
├── src/
│   ├── VeriTrace.Domain/           # Entities, Enums, Cryptographic & Blockchain Interfaces
│   ├── VeriTrace.Infrastructure/   # EF Core DbContext (PostgreSQL), Migrations, Services
│   ├── VeriTrace.API/              # ASP.NET Core 10 Web API, JWT Auth, Rate Limiting, Controllers
│   └── veritrace-ui/               # React 19 SPA (Login, Investigator & Judicial Dashboards)
└── tools/
    └── network_load_and_alert.py   # Async Python traffic/evaluation & alert helper
```

### Forensic Pipeline (Capture → Verification)
1. **Honeypot Capture & Flood Guard**: Requests to decoy routes under `/api/v1/honeypot/*` are rate-limited per IP (`30` requests per `10s` fixed window via `HoneypotFloodGuard`).
2. **MITRE ATT&CK Classification**: `AttackDetectionService` double-URL-decodes inputs, strips inline/line SQL comments (`/* */`, `--`), and classifies traffic:
   - `Honeytoken` (`T1530` — Data from Cloud Storage / Sensitive Repository Access)
   - `SQLInjection` (`T1190` — Exploit Public-Facing Application)
   - `BOLA` (`T1078` — Valid Accounts / Unauthorized Object Access)
   - `BruteForce` (`T1110` — Brute Force)
   - `SuspiciousProbe` (`T1595` — Active Scanning)
3. **Deterministic Sealing & ECDSA P-256 Signing**: Inside a PostgreSQL transaction, the API serializes a canonical JSON evidence record (`Evidence.RawData`), computes its `SHA256Hash`, and signs the digest using ECDSA P-256 (`EcdsaSignatureService`), storing both `DigitalSignatureBase64` and `SignerPublicKeySpkiBase64`.
4. **Concurrency-Safe Hash Chaining**: Using a PostgreSQL transaction-scoped advisory lock (`pg_advisory_xact_lock`), each event appends an entry to `ChainOfCustodyLogs` linking `SequenceNumber`, `PreviousHash`, `CurrentHash`, and its ECDSA signature.
5. **Blockchain Anchoring & PDF Export**: Auditors can anchor the latest chain-head digest to Ethereum Sepolia (0-ETH self-transfer embedding `0x<sha256>` in transaction `Data` via `Nethereum.Web3`) and export A4 forensic certificates via `QuestPDF` (with both UTC and PKT timestamps).

---

## Tech Stack

- **Backend**: .NET 10 (`net10.0`), ASP.NET Core Web API, `Microsoft.AspNetCore.Authentication.JwtBearer`, `BCrypt.Net-Next`
- **Database**: PostgreSQL with Entity Framework Core 10 (`Npgsql.EntityFrameworkCore.PostgreSQL`)
- **Cryptography & PDF**: `System.Security.Cryptography` (`SHA256`, `ECDsa` NIST P-256), `QuestPDF` (Community License)
- **Blockchain**: `Nethereum.Web3` (Ethereum / Sepolia JSON-RPC)
- **Frontend**: React 19, `react-router-dom`, `axios` (`src/veritrace-ui`)
- **Load Testing Tooling**: Python (`httpx`, `asyncio`)

---

## Prerequisites

- [.NET 10 SDK](https://dotnet.microsoft.com/)
- [PostgreSQL](https://www.postgresql.org/) (running locally or accessible via connection string)
- [Node.js & npm](https://nodejs.org/) (for `src/veritrace-ui`)
- *(Optional for Sepolia anchoring)* An EVM RPC endpoint (e.g., Alchemy Sepolia) and a funded Sepolia test wallet private key
- *(Optional for load script)* Python 3.10+ with `httpx` (`pip install httpx`)

---

## Configuration (Secrets & Local Setup)

Do **not** commit real credentials to `appsettings.json`. Place local secrets in `src/VeriTrace.API/appsettings.Development.json` (gitignored) or environment variables.

### Required Configuration Keys

| Key | Description |
| --- | --- |
| `ConnectionStrings:DefaultConnection` | PostgreSQL connection string (`Host=...;Database=...;Username=...;Password=...`) |
| `Jwt:Key` | Symmetric secret key used to sign/validate HMAC-SHA256 JWT tokens |
| `Signing:PrivateKeyPem` | ECDSA P-256 private key in PEM format (supports `\n`-escaped single-line strings). If omitted, an ephemeral P-256 key is generated at startup. |
| `Blockchain:RpcUrl` | EVM JSON-RPC URL (e.g., Alchemy Sepolia endpoint) |
| `Blockchain:PrivateKey` | Hex private key of the Sepolia wallet paying gas for `0x` digest anchoring |
| `Blockchain:NetworkName` | Network label stored with anchor metadata (defaults to `sepolia`) |

Example `src/VeriTrace.API/appsettings.Development.json`:

```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "Microsoft.AspNetCore": "Warning"
    }
  },
  "ConnectionStrings": {
    "DefaultConnection": "Host=localhost;Port=5432;Database=veritrace;Username=postgres;Password=YOUR_DB_PASSWORD"
  },
  "Jwt": {
    "Key": "YOUR_LONG_RANDOM_JWT_SIGNING_SECRET"
  },
  "Signing": {
    "PrivateKeyPem": "-----BEGIN EC PRIVATE KEY-----\nYOUR_P256_PRIVATE_KEY\n-----END EC PRIVATE KEY-----"
  },
  "Blockchain": {
    "RpcUrl": "https://eth-sepolia.g.alchemy.com/v2/YOUR_ALCHEMY_API_KEY",
    "PrivateKey": "0xYOUR_SEPOLIA_WALLET_PRIVATE_KEY",
    "NetworkName": "sepolia"
  }
}
```

---

## Getting Started

### 1. Apply Database Migrations
From the repository root:

```bash
dotnet ef database update --project src/VeriTrace.Infrastructure --startup-project src/VeriTrace.API
```

*(If `dotnet-ef` is not installed globally, run `dotnet tool install --global dotnet-ef` first.)*

### 2. Run the Backend API
```bash
dotnet run --project src/VeriTrace.API
```
- HTTP: `http://localhost:5251`
- OpenAPI spec (Development): `http://localhost:5251/openapi/v1.json`

### 3. Run the React Frontend
```bash
cd src/veritrace-ui
npm install
npm start
```
- Frontend UI: `http://localhost:3000`

### 4. Register Users
Create accounts via `POST /api/v1/auth/register` with `role` set to `Investigator`, `JudicialReviewer`, or `Admin`:
- **Investigator / Admin** → redirected to `/investigator` (`InvestigatorDashboard`: live 5s threat feed, MITRE ATT&CK distribution, search/filter/pagination)
- **JudicialReviewer** → redirected to `/judge` (`JudgeDashboard`: cryptographic hash + ECDSA verification, full chain audit, Sepolia anchoring, and PDF report downloads)

---

## API Endpoints

### Authentication (`/api/v1/auth`)
| Method | Route | Auth | Description |
| --- | --- | --- | --- |
| `POST` | `/api/v1/auth/register` | Public | Register user (`username`, `password`, optional `role`) |
| `POST` | `/api/v1/auth/token` | Public | Authenticate and receive 8-hour JWT bearer token |

### Honeypot Traps & Live Feed (`/api/v1/honeypot`)
| Method | Route | Rate Limited | Description |
| --- | --- | --- | --- |
| `POST` | `/api/v1/honeypot/login` | Yes | Fake login trap (detects SQLi vs. Brute Force) |
| `GET` | `/api/v1/honeypot/accounts/{id}/balance` | Yes | Fake account balance trap (detects SQLi vs. BOLA) |
| `GET` | `/api/v1/honeypot/internal-database-backup` | Yes | Critical honeytoken tripwire (`T1530`) |
| `GET` | `/api/v1/honeypot/search?q=...` | Yes | Decoy search trap (SQLi / obfuscation detection) |
| `GET` | `/api/v1/honeypot/events` | No | Returns latest 100 captured honeypot events |

### Evidence, Verification & Anchoring (`/api/v1/evidence` — Requires Bearer JWT)
| Method | Route | Description |
| --- | --- | --- |
| `GET` | `/api/v1/evidence/all` | List all sealed evidence records with attack & anchor metadata |
| `GET` | `/api/v1/evidence/{id}/verify` | Recompute SHA-256, verify ECDSA P-256 signature, and log verification event |
| `GET` | `/api/v1/evidence/verify-chain` | Audit sequential `PreviousHash` links and signatures across `ChainOfCustodyLogs` |
| `POST` | `/api/v1/evidence/anchor-integrity` | Anchor the latest chain-head SHA-256 digest onto Ethereum Sepolia |
| `GET` | `/api/v1/evidence/{id}/pdf` | Download QuestPDF Forensic Evidence Certificate (`VeriTrace_Evidence_{id}.pdf`) |

---

## Load & Attack Simulation

To generate concurrent simulated attacks against the local API (`http://127.0.0.1:5251`):

```bash
python tools/network_load_and_alert.py
```

Outputs throughput, HTTP status distribution, average latency, and P95 latency across SQLi (including comment-obfuscated and double-URL-encoded payloads), Brute Force, Honeytoken, and BOLA scenarios.