# CyberShield Research Suite — 最小變更整合架構（ARCHITECTURE）

## 1. 整合策略：Freeze Core, Extend via Sidecar Lab

為保護 `D:\CyberSC`（`v0.1.3-alpha`）的穩定性與 `HOLDOUT_FREEZE.md` 的不可變承諾，採用**最小變更整合架構**：

1. **`D:\CyberSC` 保持唯讀凍結**：不修改既有 FastAPI 後端、PostgreSQL Schema、Next.js 前端與 Chrome Extension。
2. **`D:\CyberSC-Security-Lab` 作為整合與研究實驗室**：
   - 承載 **Module C（Code Lab）** 完整研究流程。
   - 建立 **Unified Security Event Schema** 與 **Unified Security Decision Engine**，作為 Modules A–E 的共用資料契約與決策骨幹。
   - 透過唯讀匯入／橋接方式，直接對 `D:\CyberSC\backend\app\federation` 執行 **Module D（Federation）** 驗證與跨企業對照實驗。

## 2. 五大模組與統一架構圖

```mermaid
flowchart TB
    subgraph Modules["CyberShield Research Suite Modules"]
        A["Module A: Sentinel\n(165 Intel / URL / Extension)"]
        B["Module B: AI Guard\n(Prompt Injection / Skill & MCP)"]
        C["Module C: Code Lab\n(SAST + Validation + ELF + ASan)"]
        D["Module D: Federation\n(Additive Secret Sharing Z_q)"]
        E["Module E: Analytics\n(Offline Event Correlation)"]
    end

    Schema["Unified Security Event Schema\n(Privacy Classification + Evidence Refs)"]
    Decision["Unified Security Decision Engine\n(Detect -> Evidence -> Validate -> Risk -> Policy -> Enforce -> Audit)"]
    LocalOnly["Local Sensitive Store\n(Raw Code, PoC, Keys, Full Logs)"]
    FedShare["Secret-Shared Counts Only\n(N*B < 2^61 - 1)"]

    A --> Schema
    B --> Schema
    C --> Schema
    E --> Schema
    Schema --> LocalOnly
    Schema -->|"Minimization & Sanitization"| FedShare
    FedShare --> D
    D -->|"Reconstructed Aggregate Stats"| Decision
    Schema --> Decision
```

## 3. 資料分層與隱私邊界

1. **原始事件 / 本機敏感證據（`LOCAL_RAW` / `LOCAL_SENSITIVE_EVIDENCE`）**：原始碼、PoC、API Key、完整 URL Query、ELF 二進位檔，**永遠留在本機**。
2. **脫敏特徵 / 可聚合數值（`SANITIZED_FEATURE` / `AGGREGATABLE_COUNT`）**：僅允許進入 `Module D` Secret Sharing 的整數計數向量（受 `0 <= v <= B` 與 `N*B < q` 約束）。
3. **統一安全決策（`DECISION`）**：須經證據門檻與政策規則，高風險動作與單一企業未驗證情資不得自動觸發全域阻擋。
