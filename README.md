# CyberShield Code Security Lab

[English version](README.en.md)

這是一個研究原型，研究三件事：AI 輔助的漏洞分析、以獨立證據驗證分析結果、修補後的回歸驗證。本 repository 與 CyberShield 主程式完全分開，沒有合併進去。

> **⚠ 安全警告：本 repository 含有刻意植入漏洞的程式碼。**
> - `targets/`：小型合成 Flask／FastAPI 應用程式，刻意植入的漏洞包括 SQL 注入、路徑穿越、XSS、缺少身分驗證或授權、CSRF、硬編碼憑證、弱雜湊或弱亂數、過度寬鬆的 CORS 等。其中的「憑證」都是假的測試字串，不是真正的秘密。
> - `labs/memory_safety/` 與 `labs/elf/`：刻意含記憶體安全錯誤的 C 程式，以及 ELF 範例檔。
> - 這些檔案只是本 repository 分析工具的研究與測試資料。**請勿部署、勿用於正式環境，也不要暴露在任何網路上。**
> - 執行方式與隔離：
>   - 所有 target 都不會自行啟動網路服務。
>   - V2 驗證器在 Docker 內執行 target，設定為斷網（`--network=none`）、唯讀根目錄、移除所有 capabilities、以非特權使用者執行（`src/sandbox/runner.py`）。
>   - V1 指令 `cli.py validate-web` 會在主機程序內，用記憶體內的測試客戶端載入 target（不開監聽 port），所以只能用在隨附的資料集上。
>   - 記憶體安全實驗會在 WSL 本機用 ASan／UBSan 編譯並執行 C 案例。
> - 除了確認植入漏洞所需的請求檢查之外，本 repository 沒有任何攻擊工具。

## V2 現況（分支 `lab/v2`）
所有資料都是合成的。結果請看以下文件：
- `docs/V2_REPORT.md`：主報告。
- `docs/HOLDOUT_V2_RESULTS.md`：holdout_v2 唯一一次正式執行的結果。
- `docs/FINAL_EVIDENCE_AUDIT.md`：最終證據稽核。

holdout_v2（只執行一次，共 17 個漏洞）：
- 融合方法共產生 33 個回報：10 個 TP、2 個 FP，以及 **21 個未標註**。
- 有標籤部分的精確率是 10/12 = 83.33%；若把未標註的全部算錯，保守精確率是 10/33 = 30.30%；**整體精確率未知**。召回率是 10/17 = 0.59。
- 這個未知精確率的理論範圍是 10/33 = 30.30% 到 31/33 = 93.94%。前提是既有標籤正確、評估單位一致，而且每個未標註回報都能判定對或錯。這不是信賴區間；83.33% 也不是上限。
- 只採用沙箱已確認的結果時是 9/9（Wilson 95% 信賴區間 0.70–1.00），召回率 0.53。
- 和單一工具相比，沒有建立統計上顯著的優勢（McNemar p = 1.0）。
- 正式執行使用的是凍結後的管線，外加一次有紀錄的 **Freeze Exception**（Semgrep 掛載方式）。
- 標籤由 AI 交叉複核（與資料作者同一個模型），沒有經過人類專家審查。

歷史說明：公開前，為了隱私改寫過一次 git 歷史。作者 email 換成 noreply 地址，另外從一份稽核文件的兩個舊版本中移除了一個本機路徑。實驗資料、凍結內容和評估結果都沒有改變，已逐檔驗證。檔案中引用的舊 commit id，對應表在 `docs/HISTORY_REWRITE_NOTE.md`。

不必重新執行偵測，就能從儲存的輸出重算所有數字：
`.venv\Scripts\python.exe audit\recompute_holdout_v2.py`

下方的快速開始是 V1 的指令；V2 的指令在 `docs/V2_REPORT.md` §11。

## 快速開始（可重現的執行方式）

```powershell
cd CyberShield-Security-Lab   # repository 根目錄

# 1. 執行自動化測試（安全控制、驗證器、ELF、ASan）
.\.venv\Scripts\python.exe -m pytest -v

# 2. 在兩個「開發」資料集上執行 V1 的五組方法比較（V1 保留集結果見 docs/HOLDOUT_RESULTS.md）
.\.venv\Scripts\python.exe cli.py run-experiment

# 3. 對一個受信任的實驗資料集執行 Semgrep 與依路由的驗證
.\.venv\Scripts\python.exe cli.py validate-web targets/dev_fastapi

# 3b. 秘密分享協定檢查與聯防偵測研究
.\.venv\Scripts\python.exe cli.py verify-federation

# 4. 唯讀的 ELF 強化檢查
.\.venv\Scripts\python.exe cli.py analyze-elf labs/elf/sample_unhardened.elf
.\.venv\Scripts\python.exe cli.py analyze-elf labs/elf/sample_hardened.elf

# 5. 記憶體安全 ASan 實驗
.\.venv\Scripts\python.exe cli.py run-asan-lab labs/memory_safety/oob_write.c
.\.venv\Scripts\python.exe cli.py run-asan-lab labs/memory_safety/uaf.c
```

完整說明見 [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md) 與 [docs/FINAL_REPORT.md](docs/FINAL_REPORT.md)。

## 研究限制（摘要）
- 樣本小：holdout_v2 只有 17 個漏洞、11 種 CWE，而且已經用掉。
- 所有資料集都是 AI 生成的合成資料；標籤由 AI 複核，沒有經過人類專家審查。
- Ground Truth 不完整，只要有未標註回報，整體精確率就是未知。
- 驗證器使用作者提供的 policy，屬於與標籤相鄰的資訊。
- 有一次 Freeze Exception（Semgrep 掛載方式），只在 4 組輸入上做過回歸測試。
- 驗證器沒有重現 2 個真實的 CSRF；未重現不代表安全。
- H2-02 的裁決有不確定性。
- 沒有建立統計上顯著的優勢（McNemar p = 1.0）。

完整清單見 `docs/V2_REPORT.md` §9，勘誤見 `docs/ERRATA.md`。

## 授權
本 repository 使用兩種授權，都只適用於作者擁有權利的內容。

| 內容 | 路徑 | 授權 |
|---|---|---|
| 程式碼：分析器、驗證器、沙箱、融合、評分、腳本、測試、Semgrep 規則、CLI、稽核腳本 | `src/`、`scripts/`、`audit/*.py`、`sandbox/`、`tests/`、`rules/`、`cli.py` | MIT（[LICENSE](LICENSE)） |
| 合成漏洞應用程式與實驗程式（原始碼，以及由這些原始碼編譯的兩個 ELF 範例） | `targets/**/*.py`、`labs/**/*.c`、`labs/elf/*.elf` | MIT（[LICENSE](LICENSE)） |
| 文件、報告、圖表 | `README.md`、`README.en.md`、`docs/`、`THIRD_PARTY_NOTICES.md`、`results/v2_experiment.md` | CC BY 4.0（[LICENSE-DATA](LICENSE-DATA)） |
| 資料：標籤、manifest、資料集文字檔、凍結紀錄、實驗結果、SARIF／STIX 匯出、重算輸出、儲存的 LLM 輸出、holdout 來源紀錄 | `targets/**/*.json`、`targets/**/*.txt`、`holdout_freeze.json`、`holdout_v2_freeze.json`、`results/`（其他檔案）、`audit/holdout_v2_recount.json`、`docs/holdout_provenance/` | CC BY 4.0（[LICENSE-DATA](LICENSE-DATA)） |

- **第三方內容不重新授權。**本 repository 沒有收錄任何第三方程式碼、規則庫、模型權重或資料集。依賴套件、工具和模型都保留各自的授權，見 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。Semgrep、Docker、Ollama、Qwen、OpenAI Codex、CWE、SARIF、STIX 等名稱屬於各自的所有者，這裡只用來指稱這些作品。
- **AI 產生的內容：**大部分程式碼、資料和文字是在 AI 助理協助下產生的（見下方聲明）。在 AI 產出不受著作權保護的法域，作者不主張權利，授權也不會給予超出法律允許範圍的權利。
- **CC BY 4.0 的姓名標示方式：**「CyberShield Security Lab V2, Johnnnny0823, CC BY 4.0」，附上本 repository 的連結，並註明是否有修改。引用資訊見 [CITATION.cff](CITATION.cff)（沒有 DOI，也沒有經同儕審查的發表）。
- **安全警告不是授權條件：**本 README 開頭的安全警告是安全處理建議，**不是**額外的授權條件，也不會限制 MIT 或 CC BY 4.0 授予的權利。兩種授權本身都已排除擔保責任。
- 授權範圍以 [LICENSE](LICENSE)、[LICENSE-DATA](LICENSE-DATA) 的正式條文為準，本節只是說明。

## AI 協作聲明
- 程式碼與文件主要由 AI 程式助理在作者指導下完成：V2 使用 Claude Code，V1 使用另一個 AI 工具。
- holdout_v2 資料集由隔離環境中的 OpenAI Codex session 撰寫，標籤也由 Codex session 複核；唯一的一處分歧由 AI 助理自動裁決。
- 所有標籤和驗證結果都沒有經過人類專家逐案審查。
- 研究設計、文件中記錄的決策，以及本文的各項主張，由作者負責。
