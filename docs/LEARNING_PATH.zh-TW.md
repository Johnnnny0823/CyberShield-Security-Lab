# CyberShield 資安學習路徑與自我檢核指南（LEARNING_PATH.zh-TW）

> 本文件以「費曼學習法（Feynman Technique）」與「主動回想（Active Recall）」為核心，幫助你真正掌握 CyberShield 五大模組背後的資安原理、程式碼實作、研究限制與研究所面試／書審可能追問。

---

## 一、Web 與網路協定基礎

### 1. HTTP、Host Header 與 DNS
- **解決什麼問題 / 漏洞成因**：HTTP 是無狀態應用層協定，伺服器常依 `Host` Header 判斷虛擬主機或組合重設密碼連結；若未驗證 `Host`，攻擊者可注入惡意網域（Host Header Injection, CWE-644）。DNS 則將網域名稱解析為 IP，釣魚攻擊常利用拼寫仿冒（Typosquatting）或 IDN 同形字欺騙使用者。
- **正常 vs 不安全**：不安全程式直接寫 `f"http://{request.headers['host']}/reset"`；安全程式會比對 `ALLOWED_HOSTS` 白名單並使用固定 `CANONICAL_BASE_URL`（見 `targets/dev_fastapi/patched_fastapi_app.py`）。
- **費曼解釋**：就像寄掛號信時，收信人直接把信封上的「回郵地址」當成公司官方地址；如果別人偷改回郵地址，回信就會寄到錯的地方。
- **主動回想**：為什麼 `TrustedHostMiddleware` 或反向代理（Nginx）沒設好時，後端 `request.host` 仍可能被偽造？教授若問「Host Injection 如何影響 Password Reset？」，你怎麼回答？

### 2. Authentication（身分驗證）與 Authorization（授權）
- **漏洞成因**：Authentication 回答「你是誰」（CWE-306 缺少身分驗證）；Authorization 回答「你能做什麼」（CWE-862 缺少授權 / IDOR）。常見錯誤是只驗證了登入狀態，卻沒檢查 `doc["owner"] == current_user`。
- **程式碼實作**：`patched_fastapi_app.py` 使用 `Depends(require_admin)` 驗證角色，並在 `/api/docs/{doc_id}` 檢查擁有者。
- **移除安全機制會怎樣**：移除 `owner` 檢查後，任何已登入使用者都能透過列舉 `doc_id` 讀取他人機密資料。
- **主動回想**：Authentication 與 Authorization 的差別是什麼？為什麼 RBAC 通過了，仍可能發生 IDOR？

### 3. CSRF、CORS、XSS 與 SQL Injection
- **SQL Injection (CWE-89)**：將不可信字串直接拼進 SQL（如 `f"SELECT ... '{username}'"`），讓輸入改變 SQL 語法樹；修補方式為參數化查詢（Parameterized Query：`?` 佔位符），將「指令」與「資料」分離。
- **CSRF (CWE-352)**：瀏覽器會自動在跨站請求附上 Cookie，若狀態變更端點只靠 Cookie 驗證且無 CSRF Token / SameSite，惡意網頁可誘導使用者送出非預期請求。
- **CORS Misconfiguration (CWE-942)**：設定 `allow_origins=["*"]` 且 `allow_credentials=True`（或動態反射 `Origin` Header），會讓任意第三方網站讀取跨站敏感回應。
- **XSS (CWE-79)**：未經編碼的不可信資料進入 HTML/DOM 執行環境。
- **主動回想**：為什麼單純設定 `allow_origins=["*"]` 且 `allow_credentials=False` 在公開唯讀 API 不一定是漏洞？（提示：觀察 `benign_edge_cases.py` 與 `Semgrep` 誤報分析！）

---

## 二、系統底層、Linux ELF 與記憶體安全

### 4. Linux 與 ELF（Executable and Linkable Format）
- **解決什麼問題**：ELF 是 Linux 執行檔與共享函式庫的標準格式，透過 Header（架構、Entry Point）、Sections（編譯連結視角，如 `.text`、`.symtab`）與 Segments（載入執行視角，如 `PT_LOAD`、`PT_GNU_STACK`、`PT_GNU_RELRO`）描述程式如何被 OS 載入。
- **本專案實作**：`src/elf_analyzer/analyzer.py` 使用 `pyelftools` 以唯讀（`"rb"`）方式解析 Header、Symbols 與四大強化特徵：**NX**（不可執行堆疊）、**PIE**（位置無關執行碼，配合 ASLR）、**RELRO**（GOT 表唯讀保護）、**Stack Canary**（`__stack_chk_fail`）。
- **重要研究界線**：未啟用 NX/PIE/Canary **不等於**一定存在可利用漏洞，只代表缺少緩解機制（Mitigation）。
- **主動回想**：Section 與 Segment 的差別是什麼？為什麼預設絕對不能執行未知 ELF 檔案？

### 5. C 語言指標、陣列、Stack、Heap 與記憶體安全
- **漏洞成因**：C 語言為了效能不自動做陣列邊界檢查與生命週期管理。Stack 存放區域變數與返回位址（由高往低成長）；Heap 由 `malloc`/`free` 動態管理。
- **常見缺失**：Stack/Heap Buffer Overflow（寫入超過配置大小，如 `oob_write.c`）、Use-After-Free（`free(s)` 後仍存取 `s->id`，如 `uaf.c`）、Double Free、Integer Overflow 導致配置過小緩衝區。
- **費曼解釋**：Heap UAF 就像退房後把鑰匙留著，飯店把同一間房租給下一位房客後，你還拿舊鑰匙開門看裡面的東西。
- **主動回想**：為什麼我們在 `oob_write.c` 用 `-O1` 編譯時 ASan 沒抓到錯誤，改成 `-O0` 才抓到？（提示：Dead Store Elimination！）

### 6. SAST、動態分析、AddressSanitizer 與逆向工程基礎
- **SAST（Semgrep）**：不執行程式，透過 AST/語法樣式比對找潛在問題；優點是快、可掃未編譯片段，缺點是無法驗證執行期前置條件，易產生誤報或因語法變異漏報（如我們實驗中 Semgrep 在 `dev_flask` 開發集的召回率 `0.5714`）。
- **Sanitizer（ASan / UBSan）**：編譯期插樁（Instrumentation），在記憶體配置周圍加上 Redzone 與 Shadow Memory，一旦發生越界或 UAF 立即中止並輸出精確堆疊位置。
- **主動回想**：為什麼 `SAST + 獨立證據驗證（Arm C）` 比單獨使用 SAST 或 LLM 更能降低誤報？

---

## 三、密碼學與隱私保護協同防禦

### 7. 密碼學基礎、Secret Sharing、Secure Aggregation 與 MPC
- **解決什麼問題**：多間企業想共同統計攻擊趨勢，但不想把原始威脅數量交給單一中央伺服器。
- **n-of-n Additive Secret Sharing（`D:\CyberSC\backend\app\federation\sharing.py`）**：
  - 選定質數有限域 $\mathbb{Z}_q$（$q = 2^{61}-1$），使用密碼學安全亂數 `secrets.randbelow(q)` 產生 $m-1$ 份隨機份額 $s_1, \dots, s_{m-1}$，最後一份 $s_m = (x - \sum_{j=1}^{m-1} s_j) \bmod q$。
  - **加法同態性**：每個聚合節點只加總自己收到的份額，最後將各節點局部總和相加 $\bmod q$，結果與明文加總完全相等（前提：$N \cdot B < q$ 不溢位）。
- **安全邊界**：若少於 $m$ 個節點串通，任何 $m-1$ 份份額皆呈均勻隨機分布；但若**所有** $m$ 個聚合節點串通，或 $N-1$ 個參與企業串通（從總和反推最後一間企業），就會洩漏隱私。本實作屬於 Honest-but-curious 模型，尚未包含差分隱私或零知識範圍證明。
- **主動回想**：為什麼至少需要 2 個獨立聚合節點？為什麼本機跑 3 個 Docker 容器只能算「模擬」而不能宣稱跨企業實體隔離？

---

## 四、AI 安全、實驗評估與威脅建模

### 8. Prompt Injection、AI Agent Tool Calling 與 Security Sandbox
- **核心風險**：當不可信文件或程式碼進入 LLM Context，內容中的惡意指令可能誘導模型忽略系統提示（Indirect Prompt Injection），進而濫用 Tool Calling（讀檔、外連、寫檔）。
- **四層防護區分**：(1) 偵測/警告（規則/分類器）；(2) 使用者端阻擋；(3) **執行層強制控制**（如 `validate_scan_target()` 路徑白名單、拒絕外部 LLM URL）；(4) **系統隔離**（如 `--network=none`、`:ro`、CPU/RAM 限制）。**提示詞規範不等於沙箱**。
- **主動回想**：如果教授問「你在提示詞寫了忽略程式碼裡的惡意指令，這樣就安全了嗎？」，該如何用「Prompt Layer vs Execution Layer」回答？

### 9. 異常偵測、實驗指標（Precision / Recall / F1 / FPR）與 Threat Modeling
- **指標意義**：
  - $\text{Precision} = \frac{TP}{TP+FP}$（報出來的有多少是真的）
  - $\text{Recall} = \frac{TP}{TP+FN}$（真的問題抓到了多少）
  - $\text{FPR} = \frac{FP}{FP+TN}$（正常程式被誤報的比例）
- **Threat Modeling（威脅建模）**：先定義資產、信任邊界（Trust Boundary）、攻擊者能力（如 Honest-but-curious vs Malicious），再決定控制措施。
- **主動回想**：為什麼 v1 在舊 `holdout_set`（現改名 `dev_flask`）上用 `(file, cwe)` 計分會導致 `FPR = 1.0`？為什麼它其實也不算保留集（提示：誰寫了它、何時寫的）？這教會我們設計 Benchmark 時要注意什麼？
