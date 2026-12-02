# CyberShield 現況盤點與稽核報告（CURRENT_STATE_AUDIT）

> **盤點日期**：2026-12-02｜**盤點對象**：`D:\CyberSC`（tag `v0.1.3-alpha`、branch `main` @ `416f1d8`）與 `D:\CyberSC-Security-Lab`（`lab/research-prototype`）
> **盤點原則**：所有狀態皆依據實際原始碼、測試輸出與 `docs/RESULTS.md` 紀錄判定，不假設未經查證的功能已完成。

## 狀態定義

- **VERIFIED**：已實作，且在本機有實際執行通過的自動化測試或實驗輸出佐證。
- **IMPLEMENTED**：已有完整原始碼實作，但受限於外部服務（如 PostgreSQL 未啟動）或未執行而尚未於本次重新驗證。
- **EXPERIMENTAL**：研究原型，僅於合成資料、模擬參數或單機多容器模擬上驗證。
- **PARTIAL**：部分完成（僅具基礎結構或離線基線）。
- **PLANNED**：已規劃於路線圖，尚未實作。
- **DEPRECATED**：已淘汰。
- **UNKNOWN**：證據不足，無法確認。

## 1. 五大模組盤點總表

### Module A：CyberShield Sentinel（外部威脅偵測與瀏覽器防護）

| 功能項目 | 狀態 | 實際證據來源 | 備註與限制 |
|---|---|---|---|
| 165 官方涉詐網域情資比對 | **VERIFIED**（既有紀錄） | `D:\CyberSC\backend\app\intel_feeds.py`、`docs/RESULTS.md`、`docs/HOLDOUT_FREEZE.md` | 開發集 96,707 網域；保留集（11511+）尚未公布 |
| 未知網址靜態／啟發式規則 | **EXPERIMENTAL** | `D:\CyberSC\backend\app\analyzers\message_url.py`、`docs/RESULTS.md` | 165 開發集主要判定召回僅 `0.10%`（負面結果保留）；Tranco 誤報 `0.32%` |
| 釣魚訊息／郵件文字規則 | **EXPERIMENTAL** | `D:\CyberSC\backend\experiments\h2_phishing_eval.py` | 40 筆合成資料 F1 `0.811`（ADR-036 後回歸檢查 `0.842`）；與規則同源，不具外部代表性 |
| Chrome Extension（MV3）本地分析與比對 | **IMPLEMENTED** | `D:\CyberSC\extension\src\`、`docs/RESULTS.md` H8 | 未上架 Chrome Web Store；Node 量測延遲中位數 `0.66 ms` |
| 未知詐騙網站 RDAP/DNS/TLS 與 ML 分類 | **PLANNED** | `D:\CyberSC\docs\ROADMAP.md` §3 A3–A4 | 目前分析器刻意不外連 |

### Module B：CyberShield AI Guard（生成式 AI 與 Agent 安全）

| 功能項目 | 狀態 | 實際證據來源 | 備註與限制 |
|---|---|---|---|
| Skill / MCP 設定靜態稽核 | **EXPERIMENTAL** | `D:\CyberSC\backend\app\analyzers\skill_audit.py`、`mcp_audit.py`、`h4_ai_tools_eval.py` | 40 筆合成案例召回 `1.0`、benign 誤報 `0`；僅代表已知樣式覆蓋 |
| Prompt Injection 偵測 | **EXPERIMENTAL** | `D:\CyberSC\backend\experiments\agentdojo_eval.py`、`docs/RESULTS.md` | AgentDojo 整體偵測 `24.0%`、`important_instructions` `8.1%`（負面結果誠實保留） |
| 瀏覽器 AI Privacy Shield（PII / Secret 警告） | **IMPLEMENTED** | `D:\CyberSC\extension\src\` | 屬於使用者端警告與授權阻擋，非系統級 Agent Sandbox |
| Worker 掃描容器網路隔離 | **IMPLEMENTED** | `D:\CyberSC\docker-compose.yml`（`worker` 使用 `internal: true` `scan` 網路） | 僅隔離掃描 worker，並非完整 AI Agent 工具執行沙箱 |
| 完整 AI Agent Runtime Sandbox | **PLANNED** | `D:\CyberSC\docs\ROADMAP.md` | 不可將文字規則或瀏覽器警告描述為完整沙箱 |

### Module C：CyberShield Code Lab（AI 輔助軟體漏洞分析與修補驗證）

| 功能項目 | 狀態 | 實際證據來源 | 備註與限制 |
|---|---|---|---|
| 原專案授權原始碼與依賴掃描（Semgrep/Gitleaks/OSV/Trivy） | **IMPLEMENTED** | `D:\CyberSC\backend\app\analyzers\code_scan\` | OSV/Trivy 需離線漏洞庫 |
| C1：Web Security Analyzer（FastAPI / Flask + Semgrep 自訂規則） | **VERIFIED** | `D:\CyberSC-Security-Lab\rules\python_web_security.yaml`、`src\analyzer\semgrep_runner.py` | 離線容器 `--network=none` 執行 Semgrep `1.187.0`；8 類漏洞規則 |
| C2：Vulnerability Validation & Regression Pipeline | **EXPERIMENTAL**（2026-12-03 由 VERIFIED 下修） | `D:\CyberSC-Security-Lab\src\validator\web_validator.py`、`tests\test_lab.py` | v1 驗證器依檔名判定且對 CWE-798 無條件 Confirmed（標籤洩漏），已重寫為路由導向探針。兩個資料集皆為開發集，尚無保留測試集 |
| C3：Linux ELF 唯讀靜態分析（`pyelftools`） | **VERIFIED** | `D:\CyberSC-Security-Lab\src\elf_analyzer\analyzer.py`、`tests\test_lab.py` | 支援 Header/Arch/Sections/Segments/Symbols/NX/PIE/RELRO/Canary；不執行未知二進位檔 |
| C4：Memory Safety Lab（GCC AddressSanitizer） | **VERIFIED** | `D:\CyberSC-Security-Lab\src\memory_lab\asan_runner.py`、`labs\memory_safety\` | 驗證 `oob_write.c`（heap-buffer-overflow）與 `uaf.c`（heap-use-after-free）及修補版 |
| Capstone / Ghidra 深度逆向分析 | **PLANNED** | `D:\CyberSC-Security-Lab\src\elf_analyzer\analyzer.py` | 列為後續擴充 |

### Module D：CyberShield Federation（跨企業隱私保護與協同防禦）

| 功能項目 | 狀態 | 實際證據來源 | 備註與限制 |
|---|---|---|---|
| n-of-n Additive Secret Sharing（$\mathbb{Z}_q, q=2^{61}-1$） | **VERIFIED** | `D:\CyberSC\backend\app\federation\sharing.py`、`backend\tests\unit\test_sharing.py`（本次實測 **14/14 passed**） | Honest-but-curious 模型；無差分隱私、無惡意輸入防禦 |
| 聚合節點 HTTP 服務與重放防護（`NodeState`） | **VERIFIED** | `D:\CyberSC\backend\app\federation\node.py`、`backend\tests\unit\test_federation_limits.py`（本次實測 **7/7 passed**） | 單機多容器模擬（`node-a`/`node-b`/`node-c`），非真實跨企業信任域 |
| 五容器分散式原型（`api` + `db` + `node-a/b/c`） | **IMPLEMENTED** | `D:\CyberSC\docker-compose.yml` | 本次未啟動 PostgreSQL/多容器 stack，僅驗證單機邏輯與單元測試 |
| H5 安全聚合正確性與成本實驗 | **VERIFIED**（既有紀錄 + 本次擴充驗證） | `D:\CyberSC\backend\experiments\h5_secure_aggregation.py`、`docs\RESULTS.md` | 180 次執行全數與明文相等；傳輸量約明文 7.8–10.3× |
| H6 聯防早期預警模擬實驗 | **EXPERIMENTAL** | `D:\CyberSC\backend\experiments\h6_federated_detection.py` | 假設獨立 Poisson 模型；未模擬惡意投毒 |
| Shamir's Secret Sharing / PSI / DP / Byzantine-resilient | **PLANNED** | `D:\CyberSC\docs\FUTURE_RESEARCH.md` | 後續研究方向 |

### Module E：CyberShield Analytics（執行期異常偵測與事件分析）

| 功能項目 | 狀態 | 實際證據來源 | 備註與限制 |
|---|---|---|---|
| 統一安全事件與決策模型整合 | **PARTIAL**（本次新建） | `D:\CyberSC-Security-Lab\src\schema\security_event.py`、`src\decision\engine.py` | 提供離線事件關聯與決策原型 |
| 執行期系統日誌 / eBPF / Isolation Forest | **PLANNED** | — | 尚無真實標註執行期資料，不宣稱已完成異常偵測模型 |

## 2. 本次稽核對原專案之保護結論

- `D:\CyberSC` 目錄內容、Git `main` 分支（`416f1d8`）與 `v0.1.3-alpha` tag **完全未更動**。
- 所有新開發與整合實驗均在獨立目錄 `D:\CyberSC-Security-Lab` 進行，確保既有防詐、瀏覽器防護與威脅情資功能零退步。
