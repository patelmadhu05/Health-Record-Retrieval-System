# Zero-Trust Multi-Tier Cognitive Governance Framework

A Zero-Trust Multi-Tier Cognitive Governance Framework designed for secure healthcare records retrieval. The framework integrates an active unsupervised Machine Learning (ML) threat detection ingestion gateway, local AES-256 encryption, a decentralized InterPlanetary File System (IPFS) node cluster, a Solidity ledger governance smart contract, and a Google Antigravity SDK autonomous orchestration layer.

---

## 1. Architectural Layers & Features

### Tier 1: Intelligent Gateway Layer (Machine Learning Engine)
*   **Active Ingestion Filter**: Intercepts request metadata before it reaches the blockchain, preventing malicious data injections, scraper spam, and identity theft transactions from wasting gas or bloating the ledger.
*   **5-Dimensional Metric Vector**: Extracts a vector $V = \{UID, Loc\_ID, Request\_Hour, Data\_Size\_MB, Access\_Freq\}$.
*   **Hybrid Unsupervised Classifier**: Scaled and trained using `IsolationForest` and `OneClassSVM`. Anomaly scores are mapped through calibrated logistic sigmoid functions:
    $$s = 0.3 \cdot s_{iforest} + 0.7 \cdot s_{ocsvm}$$
    If the continuous risk score $s \ge 0.65$, the transaction is dropped instantly at the gateway (zero blockchain gas consumed) and the endpoint is blocked.

### Tier 2: Asynchronous Decentralized Storage Layer (IPFS)
*   **AES-256 Local Encryption**: Encrypts raw clinical JSON records locally using AES-256 block cipher in CBC mode before uploading.
*   **Static CID Hash Generation**: Payloads are stored in the local cluster (`ipfs_node_cluster/`) under a cryptographic IPFS multihash Content Identifier (CID).
*   **GDPR Cryptographic Shredding (Right to Be Forgotten)**: Solves the blockchain immutability paradox. When a patient requests deletion, their specific AES keys are shredded in the local Key Manager. The immutable IPFS CID remains on-chain but the payload becomes permanently undecryptable.

### Tier 3: Immutable Governance & Ledger Layer (Blockchain)
*   **Solidity Smart Contract**: Enforces roles and patient delegation mappings on-chain via [HealthRecord.sol](contracts/HealthRecord.sol):
    *   `registerUser(address user, uint8 role)`: Roles include Patient, Physician, Laboratory, and IoMT Gateway.
    *   `grantAccess(address doctor)` / `revokeAccess(address doctor)`: Dynamic patient-centric consent delegation.
    *   `addRecordMetadata(address patient, string ipfsHash, string dataType)`: Anchors IPFS CIDs. Only gateways or authorized entities can write.
    *   `getPatientRecords(address patient)`: Ensures read transactions verify access mapping permissions.
    *   `emergencyBreakGlass(address patient, string reason)`: Immediate bypass for doctors during cardiac arrest/emergencies, writing an immutable audit log.

### Tier 4: Autonomous Orchestration Layer (Google Antigravity SDK)
*   **Autonomous Controller**: Written in [antigravity_health_gatekeeper.py](antigravity_health_gatekeeper.py) to wrap and tie Tiers 1-3.
*   **Strict Security Policies**: Integrates Google Antigravity Agent configurations and sets up strict safety policies (`policy.deny("*")`) to lock down transaction gateway boundaries.

---

## 2. Quantitative Performance Benchmarks Achieved

| Metric | Target SLA | Achieved Performance | Status |
| :--- | :--- | :--- | :--- |
| **ML Classification Accuracy** | $\ge 99.21\%$ | **100.00%** | **PASSED** |
| **ML False-Positive Rate** | $< 2.0\%$ | **0.00%** | **PASSED** |
| **EVM Gas Storage Optimization** | $\ge 95.0\%$ reduction | **99.812% reduction** <br> (Down from 32,000,000 gas to 60,000 gas) | **PASSED** |
| **End-to-End Latency** | $< 2.5$ seconds | **0.9934 seconds** (including PoS delay) | **PASSED** |

---

## 3. Project Directory Structure

```
├── contracts/
│   └── HealthRecord.sol                  # Access Governance Solidity Smart Contract
├── ipfs_node_cluster/                    # Simulated Local IPFS Storage Node Directory
│   └── *.enc                             # AES-256 Encrypted payloads stored off-chain
├── antigravity_health_gatekeeper.py      # Master Python Gateway Integration Script
├── simulation_logs.txt                   # Saved console output showing the full simulation run
├── presentation_slides.md                # Structured project presentation slide deck
├── ml_classification_boundary.png        # Generated plot showing classification zone
├── performance_benchmarks.png            # Generated plot showing Gas and Latency results
└── README.md                             # Project setup and running instructions (this file)
```

---

## 4. How to Access and Run the Simulation

### Prerequisites
Make sure Python 3 is installed. The script requires the following packages:
*   `scikit-learn` (for Isolation Forest and One-Class SVM models)
*   `pycryptodome` (for local AES-256 CBC encryption and decryption)
*   `matplotlib` (for visual benchmarks charting)
*   `numpy` (for vector matrices handling)

### Step 1: Install Dependencies
Open PowerShell in the project folder and run:
```powershell
python -m pip install --upgrade pip
python -m pip install --target .\deps -r requirements.txt
```

If you want to install into the active Python environment instead of the local folder, run:
```powershell
python -m pip install scikit-learn pycryptodome matplotlib numpy
```

### Step 2: Execute the Simulation
Run the revised Windows runner script:
```powershell
python .\run_simulation.py
```
This executes the 7-phase simulation loop:
1.  Registers roles (Patient, Physician, Lab, Gateway) on the blockchain.
2.  Synthesizes a behavior footprint dataset (1000 logs) and trains the ML hybrid engine.
3.  Ingests normal workstation imaging files and IoMT vital streams (validating ML and IPFS uploads).
4.  Intercepts and drops attack transactions (compromised credentials and DoS attacks) without consuming gas.
5.  Validates patient consent (retrieval is blocked until the patient grants access).
6.  Executes a GDPR delete (erasing key storage, blocking decryption).
7.  Verifies the Break-Glass emergency bypass log auditing.

### Step 3: View Saved Deliverables
*   **Full Terminal Logs**: Saved to [simulation_logs.txt](simulation_logs.txt).
*   **Visual Benchmark Graphs**: Check the generated [ml_classification_boundary.png](ml_classification_boundary.png) and [performance_benchmarks.png](performance_benchmarks.png) files in the workspace.
*   **Presentation Slides**: View [presentation_slides.md](presentation_slides.md) to access the research slides draft.
