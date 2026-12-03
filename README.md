# CyberShield Security Lab｜程式碼安全分析、沙箱實證與回歸驗證實驗室

[English version](README.en.md)

**結合多源靜態／資料流融合分析、斷網隔離沙箱實證與修補後回歸驗證的獨立資安研究實驗室。**｜與 [`CyberShield`](https://github.com/Johnnnny0823/CyberShield) 主程式分離之研究原型

> **⚠ 安全警告：本 repository 含有刻意植入漏洞的合成程式碼，僅供分析工具研究與測試使用，請勿部署、勿用於正式環境，也不要暴露在任何網路上。**
> - `targets/`：小型合成 Flask／FastAPI 應用程式（涵蓋 SQLi、路徑穿越、XSS、AuthN/AuthZ 缺失、CSRF、硬編碼假憑證、弱雜湊／亂數、寬鬆 CORS 等）；其中的憑證皆為測試用假字串。
> - `labs/memory_safety/` 與 `labs/elf/`：刻意含記憶體安全錯誤的 C 程式與 ELF 範例檔。
> - 所有 target 皆不會自行啟動對外網路服務；V2 驗證器於 Docker 內以 `--network=none`、唯讀根目錄、移除所有 capabilities 與非特權使用者執行（[`src/sandbox/runner.py`](src/sandbox/runner.py)）。

---

## 專案概述（Project Overview）

單純依賴傳統靜態掃描（SAST）或生成式模型審查程式碼，往往面臨誤報率高、無法確認漏洞是否真實可觸發，以及修補後缺乏自動回歸驗證的問題。**CyberShield Security Lab** 旨在研究三項核心議題：

1. **多源融合漏洞分析**：結合 Semgrep 規則、Python 資料流分析（`pyflow.py`）與 LLM 輔助判讀，降低單一工具盲區。
2. **以獨立隔離沙箱驗證真實證據**：透過斷網、唯讀、無特權 Docker 容器對候選漏洞進行動態實證，區分「靜態告警」與「可重現風險」。
3. **修補後回歸與底層安全實驗**：涵蓋修補後驗證、ELF 唯讀強化檢查、C 語言記憶體安全 ASan/UBSan 實驗與秘密分享聯防偵測研究。

---

## 研究背景與開發目的（Motivation & Purpose）

在為中小企業打造 [`CyberShield`](https://github.com/Johnnnny0823/CyberShield) 資安平台時，需要一個能安全測試各種漏洞偵測規則、驗證修補是否真的有效、並評估 LLM 與靜態工具融合表現的獨立實驗環境。

為了避免將故意植入漏洞的靶機混入主系統，本研究將所有合成漏洞靶機、沙箱驗證器、二進位／記憶體實驗與可重算稽核腳本獨立於本儲存庫，並以嚴格的凍結紀錄與透明的統計限制呈現所有實驗數據。

---

## 主要功能（Key Features）

| 功能 | 說明 | 狀態 |
|---|---|---|
| 多源融合漏洞分析 | 整合 Semgrep、V2 `pyflow.py` / `routes.py` 與 LLM 分析結果進行融合排序 | Implemented |
| V2 隔離沙箱實證 | Docker `--network=none`、RO rootfs、零 capabilities、非特權執行候選漏洞驗證 | Implemented (`src/sandbox/runner.py`) |
| 修補後回歸驗證 | 比對漏洞版與修補版（`*_fixed.py`）之防護效果與基本功能正確性 | Implemented |
| ELF 強化檢查器 | 唯讀分析 `sample_unhardened.elf` 與 `sample_hardened.elf` 之安全編譯選項 | Implemented (`src/elf_analyzer/`) |
| 記憶體安全 ASan/UBSan 實驗 | 於 WSL 本機編譯執行 OOB、UAF、Double Free、Heap/Stack/Int Overflow 案例 | Implemented (`labs/memory_safety/`) |
| 秘密分享聯防偵測研究 | 驗證跨企業秘密分享協定與聯防偵測流程 | Implemented (`src/federation_bridge/`) |
| 可重算稽核與匯出 | 支援免重跑直接重算 `holdout_v2` 數據，並匯出 SARIF / STIX | Implemented (`audit/`, `src/integration/`) |

---

## 沒有 Security Lab vs 有 Security Lab（Before vs After）

| 面向 | 沒有 Security Lab（傳統單一靜態掃描／無驗證審查） | 有 Security Lab（本系統架構） |
|---|---|---|
| **漏洞分析來源** | 依賴單一 SAST 規則或未經校驗的 LLM 輸出，盲區與誤報並存 | 融合 Semgrep + Python 資料流 (`pyflow`) + LLM 多路分析 |
| **證據可信度** | 僅有文字告警，無法確認漏洞在實際路由與權限下是否可觸發 | 進入斷網唯讀 Docker 沙箱實證（`holdout_v2` 沙箱已確認結果 **9/9**，Wilson 95% CI `0.70–1.00`，召回率 `0.53`） |
| **執行安全性** | 直接在本機測試漏洞程式恐造成環境污染或橫向風險 | V2 沙箱強制 `--network=none`、唯讀根目錄、零 capabilities 與非特權使用者 |
| **修補與底層覆蓋** | 缺少修補前後對照與二進位／記憶體層級安全驗證 | 涵蓋 `*_fixed.py` 回歸、ELF 強化檢查與 ASan/UBSan 記憶體安全實驗 |
| **數據透明度** | 常只報有利指標而忽略未標註樣本與統計檢定限制 | 完整揭露 21 筆未標註項目、McNemar `p = 1.0` 與 Freeze Exception |

---

## 系統架構與流程設計（Architecture & Workflows）

### 融合分析與隔離沙箱架構

![CyberShield Security Lab 融合分析與隔離沙箱架構](docs/diagrams/system-architecture.svg)

### 漏洞融合分析、沙箱驗證與回歸流程

![CyberShield Security Lab 漏洞融合分析、沙箱驗證與回歸流程](docs/diagrams/core-workflow.svg)

---

## V2 實測結果與誠實研究限制（`lab/v2` & `holdout_v2`）

所有資料皆為合成資料，完整報告請參閱 [`docs/V2_REPORT.md`](docs/V2_REPORT.md)、[`docs/HOLDOUT_V2_RESULTS.md`](docs/HOLDOUT_V2_RESULTS.md) 與 [`docs/FINAL_EVIDENCE_AUDIT.md`](docs/FINAL_EVIDENCE_AUDIT.md)。

- **`holdout_v2`（17 個漏洞、11 種 CWE，僅執行一次）**：
  - 融合方法共產生 33 個回報：10 個 TP、2 個 FP，以及 **21 個未標註**。
  - 已標註部分精確率為 `10/12 = 83.33%`；若未標註全算錯，保守精確率為 `10/33 = 30.30%`（理論範圍 `30.30%–93.94%`，**整體精確率未知**），召回率 `10/17 = 0.59`。
  - **僅採用沙箱已確認結果**：精確率 **`9/9`**（Wilson 95% 信賴區間 `0.70–1.00`），召回率 `0.53`。
- **已知限制**：
  - 相較於單一工具，尚未建立統計上顯著優勢（McNemar `p = 1.0`）。
  - 驗證器未能重現 2 個真實 CSRF（未重現不代表安全）；`H2-02` 裁決具不確定性。
  - 正式執行含一次有紀錄之 **Freeze Exception**（Semgrep 掛載方式，於 4 組輸入做過回歸測試）。
  - 所有合成資料集與標籤尚待人類專家逐案獨立複核。

免重跑即可從已儲存輸出重算所有數字：

```powershell
.\.venv\Scripts\python.exe audit\recompute_holdout_v2.py
```

---

## 快速開始（Quick Start）

```powershell
cd CyberShield-Security-Lab

# 1. 執行自動化測試（安全控制、驗證器、ELF、ASan）
.\.venv\Scripts\python.exe -m pytest -v

# 2. 執行 V1 五組方法比較（開發資料集）
.\.venv\Scripts\python.exe cli.py run-experiment

# 3. 驗證受控實驗資料集與聯防研究
.\.venv\Scripts\python.exe cli.py validate-web targets/dev_fastapi
.\.venv\Scripts\python.exe cli.py verify-federation

# 4. 唯讀 ELF 強化檢查與記憶體安全 ASan 實驗
.\.venv\Scripts\python.exe cli.py analyze-elf labs/elf/sample_unhardened.elf
.\.venv\Scripts\python.exe cli.py analyze-elf labs/elf/sample_hardened.elf
.\.venv\Scripts\python.exe cli.py run-asan-lab labs/memory_safety/oob_write.c
```

完整設計文件見 [`docs/SECURITY_ARCHITECTURE.md`](docs/SECURITY_ARCHITECTURE.md) 與 [`docs/FINAL_REPORT.md`](docs/FINAL_REPORT.md)。

---

## 授權（Licensing）

本 repository 採雙重授權（皆僅適用於作者擁有權利之內容）：

| 內容 | 路徑 | 授權 |
|---|---|---|
| 程式碼：分析器、驗證器、沙箱、融合、評分、腳本、測試、Semgrep 規則、CLI、稽核腳本 | `src/`、`scripts/`、`audit/*.py`、`sandbox/`、`tests/`、`rules/`、`cli.py` | MIT（[LICENSE](LICENSE)） |
| 合成漏洞應用程式與實驗程式（含由其編譯的兩個 ELF 範例） | `targets/**/*.py`、`labs/**/*.c`、`labs/elf/*.elf` | MIT（[LICENSE](LICENSE)） |
| 文件、報告、圖表 | `README.md`、`README.en.md`、`docs/`、`THIRD_PARTY_NOTICES.md`、`results/v2_experiment.md` | CC BY 4.0（[LICENSE-DATA](LICENSE-DATA)） |
| 資料：標籤、manifest、凍結紀錄、實驗結果、SARIF／STIX 匯出、重算輸出與來源紀錄 | `targets/**/*.json`、`holdout*_freeze.json`、`results/`、`audit/holdout_v2_recount.json` | CC BY 4.0（[LICENSE-DATA](LICENSE-DATA)） |

- 第三方內容不重新授權，各依賴套件與工具保留原授權，見 [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)。
- 歷史說明：公開前曾為隱私改寫一次 git 歷史（替換作者 email 並移除舊版文件本機路徑），實驗資料與結果未更動，對照見 [`docs/HISTORY_REWRITE_NOTE.md`](docs/HISTORY_REWRITE_NOTE.md)。
