# 整體安全審查報告（SECURITY_REVIEW）與釋出就緒評估（RELEASE_READINESS）

## 1. CyberShield 自身安全審查（Experiment 5）

針對本實驗室與原系統之安全邊界進行逐項檢核：

| 審查項目 | 狀態 | 實作證據 / 緩解控制 | 尚未完成 / 人工確認 |
|---|---|---|---|
| Path Traversal（目標檔案讀取） | **PASS** | `validate_scan_target()` 強制 `is_relative_to(allowed_root)` 與 1MB 上限（`pytest` 驗證） | — |
| 外部 LLM 原始碼外洩防護 | **PASS（2026-12-03 修正後）** | v1 用 `startswith("http://localhost")`，`http://localhost.evil.example` 可繞過。v2 改為解析 URL，hostname 必須是 `localhost`/`127.0.0.1`/`::1`，拒絕 userinfo；5 組繞過案例由 `pytest` 驗證 | 若啟用本地 Ollama 需人工確認模型來源 |
| 動態驗證器執行目標程式 | **PARTIAL** | `validate_findings()` 只載入 `targets/` 內、manifest 標記 `trusted_synthetic` 的自寫檔案（`pytest` 驗證拒絕其他路徑） | 目標在**同一行程內執行、無沙箱**；不可用於不可信程式碼 |
| 掃描器容器沙箱隔離 | **PASS** | Semgrep 執行於 `--network=none --cpus=1 --memory=1g -v ...:ro` | 依賴本機 Docker Daemon 正常運行 |
| 不可信二進位執行風險 | **PASS** | `analyze_elf_readonly()` 僅以 `"rb"` 開啟並由 `pyelftools` 解析 | — |
| ASan 測試隔離 | **PASS** | `run_asan_case()` 限制僅能編譯執行 `labs/memory_safety/*.c`（15s timeout） | — |
| 原專案 `D:\CyberSC` 保護 | **PASS** | 完全獨立目錄 `D:\CyberSC-Security-Lab`，未修改原 `main` 或 `v0.1.3-alpha` | — |
| 聯防節點 mTLS 與每企業獨立憑證 | **PARTIAL** | 原型使用單一 Bearer Token（`hmac.compare_digest`）與 Nonce 防重放 | 正式跨企業部署前須補齊 mTLS 與獨立身分 |

## 2. 結案判定：CONDITIONAL GO

- **判定結論**：**CONDITIONAL GO**（可作為研究所書審研究原型與實驗室成果展示，但不可宣稱為商業成熟產品或真實跨企業部署）。
- **已通過驗證之成果**：
  1. `D:\CyberSC-Security-Lab` 獨立測試 `14 passed`（2026-12-03；執行層隔離、外部 LLM URL 繞過、路由導向驗證器、ELF 強化比對、ASan OOB/UAF、決策引擎、聯防橋接）。
  2. `D:\CyberSC` 原有 `test_sharing.py` 與 `test_federation_limits.py` `21/21 passed`（Antigravity 回報，2026-12-02 複核時未重跑）；秘密分享重建結果與明文一致。
  3. Code Lab 五組對照實驗於兩個**開發集**（`dev_fastapi`、`dev_flask`）取得實測數據；**尚無保留測試集**，數字不可當作泛化結果（見 `FINAL_REPORT.md` v2）。
- **未完成事項（列為未來研究方向）**：
  1. 165 保留集（民國 115 年 11 月後）待官方資料公布後依 `HOLDOUT_FREEZE.md` 執行一次評估。
  2. Arm B 接軌真實本地 LLM（如 Ollama `qwen2.5-coder`）以量測真實非確定性幻覺率。
  3. ~~計分粒度細化~~ 已於 2026-12-03 改為 `(file, anchor, cwe)`。待辦改為：凍結分析器後另行撰寫真正的保留測試集並只跑一次。
  4. Capstone / Ghidra 深度反組譯與 Module E 執行期異常偵測（需真實標註日誌資料集）。
