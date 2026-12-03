# CyberShield Security Lab V2 — Final Evidence Audit Report

稽核日期：2026-12-03。稽核者：Claude Code（AI，自動稽核；非人類專家審查）。
範圍：lab/v2 `a3665b5`、lab/v2-dashboard `10fe8f7`、`D:\CyberSC` main `416f1d8`。
方法：唯讀查核加上從既有輸出重新計算。**沒有重新執行 holdout_v2 偵測管線，沒有修改任何程式碼、標籤或結果。**
本次新增的檔案只有：本報告、`audit/recompute_holdout_v2.py`（獨立重算腳本，不 import 管線）、`audit/holdout_v2_recount.json`（重算輸出）。

---

> **修訂紀錄（同日，Documentation Correction & Research Integrity Closure）：** C1–C5 與 C7(b)(c) 已在文件中修正，C6 已加入限制。
> 修正過程中另外發現三項：
> 1. 開發集表格有一處二次取整：dev_flask 的 LLM 原寫 0.46，正確為 0.45。
> 2. 開發集同樣有未標註回報。
> 3. 本報告的早期版本寫入了本機使用者路徑和作者 email。
>
> 結果見 §11。判定更新見 §11.5。§1–§10 保留稽核當時的原文，只移除了個人資訊。

## 1. 判定：**CONDITIONAL GO**（稽核當時；更新後判定見 §11.5）

支持 GO 的證據：
- 所有計數都能從儲存的原始證據獨立重現：7 個方法的 TP/FP/FN/未標註數量與項目清單，和評分器的輸出逐項一致。
- 凍結雜湊 13/13 相符。holdout_v2 只執行一次，有防重跑機制。D:\CyberSC main 沒有改動。
- 負面結果已誠實揭露：開發集分數是擬合、驗證器丟掉 2 個真實 CSRF。

條件：以下是文件與揭露問題，不涉及資料。修正之前，不應把這些數字寫進備審或公開。

| # | 問題 | 嚴重度 | 建議 |
|---|---|---|---|
| C1 | **融合方法 E 的 Precision 0.83 只以有標籤的回報為分母。** E 共回報 33 項，其中 21 項的 (檔案, 路由, CWE) 不在 44 筆標籤內，評分器既不算 TP 也不算 FP。21 項中有 9 項落在修補版 `_fixed` 檔案，另有 5 項落在全為安全程式的誘餌檔 `ops_console.py`。若把未標註項目一律視為錯誤，E 的 Precision 是 10/33 = 0.30。這個評分規則在凍結前就存在（V1 起都這樣算），不是事後挑選，但 V2 文件沒有揭露。Dashboard 有顯示「未標註」欄位。 | **高** | 所有引用 E Precision 的地方，同時寫出「有標籤分母 0.83／把未標註算錯 0.30」這個區間，以及未標註數量 21。 |
| C2 | 聯集 D 的 Recall 是 13/17 = 0.7647，正確的兩位小數是 **0.76**，文件寫成 0.77。F1 是 26/43 = 0.6047，應為 **0.60**，文件寫成 0.61。兩者都是先四捨五入到三位、再四捨五入到兩位造成的。family 模式的 D Recall 也有同樣問題。 | 中 | 修正 `HOLDOUT_V2_RESULTS.md` 第 27 行和 `V2_REPORT.md` 第 164 行。Dashboard 用 JS `toFixed(2)`，Recall 顯示 0.77（浮點表示 0.765000…01），F1 顯示 0.60，和文件不一致。建議改由原始分數直接取兩位。 |
| C3 | Semgrep 掛載修改在文件中稱為「amendment」。 | 中 | 改稱 **Freeze Exception**，並明寫「凍結管線在正式評估前被修改過一次」。 |
| C4 | `holdout_v2_freeze.json` 的 `detection_logic_changed: false` 說得太滿。規則與旗標確實沒變，但掃描環境（容器內可見的檔案）變了。 | 低 | 文件改寫為「規則、旗標、映像檔未變；掃描環境縮小；等價性只在 4 個開發集上實測」。凍結檔本身不改。 |
| C5 | 標籤複核的獨立性有限（見第 4 節）：作者和複核者是同一個模型，複核者拿到的是作者定義的 44 個候選，裁決也是 AI 自動做的。 | 中 | 備審文字使用「AI 交叉複核」，不要寫「獨立標註」或「專家驗證」。 |
| C6 | 驗證器會讀資料作者提供的 policy（`protected_routes`、`owned_resources`）。這是與標籤相鄰的資訊：它指出哪些路由屬於特權或擁有權範圍，但不指出哪些有漏洞。 | 中 | 在限制中揭露：驗證器需要一份「預期安全行為規格」。 |
| C7 | 可追溯性小問題：(a) `results/llm_cache/` 有 171 個 holdout 與開發重跑的 LLM 原始回應未納入 git，彙整後的 `results/v2_llm_holdout_v2.json` 有納入。(b) integration_bundle 標示 `generated_from_commit: 4e845b5`，但內容包含 22c9e6b 才提交的 holdout_v2 結果。(c) `V2_REPORT.md` 第 201 行的路徑少了 `v2/`。(d) 執行開始時間沒有留在結果檔，只能由完成時間 06:12:08 減去 3070 秒推得約 05:20:58。 | 低 | (a) 決定是否提交快取或附上雜湊清單；(b) 重建 bundle 時以實際 commit 標示；(c) 修正路徑；(d) 在限制中註明。 |

---

## 2. 實驗計數（可追溯）

**重算方式**：`audit/recompute_holdout_v2.py`
- 從 `results/holdout_v2_run.json` 中每筆融合紀錄附帶的各來源證據，重建 A–F 的預測集合。信心門檻和 REPORTED 狀態集合都依凍結的定義。
- 用 `targets/holdout_v2/ground_truth.json`（裁決後）和 `ground_truth_author.json`（原作者）各自計分。
- 結果寫入 `audit/holdout_v2_recount.json`，並與評分器儲存的項目清單比對：7/7 計數相符，7/7 項目相符。

**計算方式**：所有 (檔案, 錨點, CWE) 案例合併後計算的 **micro-average**，沒有 macro-average。Exact 模式要求三者完全相同。Family 模式把 CWE 歸到同一家族後比對。

**TN 的定義**：負類空間（所有路由 × 所有 CWE）沒有被列舉，所以**母體 TN 無定義，FPR 也無法計算**。下表的「TN(標籤)」只是「27 個標註為無漏洞的案例中，沒有被回報的數量」，不能當作一般意義的 TN。

**標籤**
- 裁決後：44 案例，17 個漏洞，27 個無漏洞；漏洞**仍涵蓋 11 種 CWE**：22、79、89、306、330、352、644、798、862、916、942。CWE-327 和 CWE-328 只出現在無漏洞案例中。
- 原作者：18 個漏洞，同樣是這 11 種 CWE。
- 兩組唯一的差異是 H2-02（`clinic_portal.py GET /clinic/documents/{name}` CWE-22）。CWE-22 另有漏洞案例 `media_hub.py GET /media/download`，所以 CWE 種類數不變。

### 2.1 混淆計數（裁決後標籤，exact）

| 方法 | 回報 | TP | FP | FN | TN(標籤) | 未標註 | P（有標籤分母） | P（未標註算錯） | R | F1 |
|---|---|---|---|---|---|---|---|---|---|---|
| A Semgrep | 1 | 1 | 0 | 16 | 27 | 0 | 1/1 = 1.00 | 1.00 | 1/17 = 0.06 | 0.11 |
| B PyFlow ≥ medium | 10 | 9 | 1 | 8 | 26 | 0 | 9/10 = 0.90 | 0.90 | 9/17 = 0.53 | 0.67 |
| C LLM（全部） | 46 | 6 | 13 | 11 | 14 | 27 | 6/19 = 0.32 | 0.13 | 6/17 = 0.35 | 0.33 |
| C' LLM ≥ medium | 41 | 6 | 12 | 11 | 15 | 23 | 6/18 = 0.33 | 0.15 | 0.35 | 0.34 |
| D 聯集 | 53 | 13 | 13 | 4 | 14 | 27 | 13/26 = 0.50 | 0.25 | 13/17 = **0.76** | **0.60** |
| E 融合＋驗證 | 33 | 10 | 2 | 7 | 25 | **21** | 10/12 = 0.83 | **0.30** | 10/17 = 0.59 | 0.69（未標註算錯時 0.40） |
| F 只取已確認 | 9 | 9 | 0 | 8 | 27 | 0 | 9/9 = 1.00 | 1.00 | 9/17 = 0.53 | 0.69 |

### 2.2 原作者標籤（同一次輸出重新計分，未重跑）

| 方法 | TP | FP | FN | 未標註 | P | R | F1 |
|---|---|---|---|---|---|---|---|
| A | 1 | 0 | 17 | 0 | 1.00 | 0.06 | 0.11 |
| B | 10 | 0 | 8 | 0 | 1.00 | 0.56 | 0.71 |
| C | 7 | 12 | 11 | 27 | 0.37 | 0.39 | 0.38 |
| D | 14 | 12 | 4 | 27 | 0.54 | 0.78 | 0.64 |
| E | 11 | 1 | 7 | 21 | 0.92（未標註算錯時 0.33） | 0.61 | 0.73 |
| F | 9 | 0 | 9 | 0 | 1.00 | 0.50 | 0.67 |

### 2.3 不確定性（Wilson 95% 區間；小樣本）

| 指標 | 區間 |
|---|---|
| E Precision 10/12 | 0.55–0.95 |
| E Precision（未標註算錯）10/33 | 0.17–0.47 |
| F Precision 9/9 | 0.70–1.00 |
| E Recall 10/17 | 0.36–0.78 |
| D Recall 13/17 | 0.53–0.90 |

E 和 B 在 17 個漏洞上互有獨得（E 獨得 4、B 獨得 3），exact McNemar p = 1.0；F 對 B 同樣是 p = 1.0。**沒有任何統計顯著差異。**

### 2.4 其他已儲存的計數
- 融合狀態：Confirmed 9、Needs Review 19、Needs Review (corroborated) 4、Needs Review (conflict) 1、Candidate 5、Not Reproduced 16。
- 驗證器判定：Confirmed 9、Inconclusive 20、Not Reproduced 17、Static Only 11。
- 修補驗證：9 個 Fix Validated。修補驗證只對 Confirmed 的 9 項執行，**不是 17 個漏洞的修補全部驗證**。

---

## 3. 研究凍結查核

### 3.1 時間序（git commit 時間與檔案時間，均為本機自記，無第三方時間戳）

| 時間 (+0800) | 事件 | 證據 |
|---|---|---|
| 03:26:45 | 產生凍結紀錄 | `holdout_v2_freeze.json frozen_at` |
| 03:27:37 | 凍結 commit；`freeze` 指令在資料集已存在時會拒絕執行 | `2178e76`；`scripts/holdout_v2.py:48` |
| 03:27–03:36 | 作者產生資料集，複核者複核，自動裁決 | provenance 檔案時間 03:36:36–38 |
| 03:36:40 | 資料集、複核、裁決 commit | `da0395c` |
| 05:18:16–26 | Semgrep 等價性實測，修改凍結檔 | `results/semgrep_mount_equivalence.json`、`holdout_v2_freeze.json` |
| 05:18:28 | **Freeze Exception** commit | `5b04104`（diff：`semgrep_runner.py` +6/−3） |
| 約 05:20:58 | 正式評估開始（由完成時間推得） | — |
| 06:12:08 | 評估完成，耗時 3070 秒 | `results/holdout_v2_run.json` |
| 06:15:10 | 結果 commit | `22c9e6b` |

- 凍結（2178e76）到結果 commit（22c9e6b）之間，`src/ scripts/ rules/ sandbox/` 的變動只有：
  - `semgrep_runner.py`：即 Freeze Exception。
  - `src/integration/schema.py`：fingerprint，不在偵測路徑上。
  - 三個新的報告與示範腳本。
- 22c9e6b 之後，上述目錄沒有任何變動。目前 13 個凍結檔案以 CRLF 正規化後的 SHA-256 全部相符。
- 防重跑只靠「結果檔已存在就拒絕」，不是防竄改機制。可信度依賴 git 歷史。

### 3.2 Freeze Exception：Semgrep 掛載範圍
- 修改前後的 SHA-256：`811ea0d6…b974` → `4becb6aa…8455`，兩者都記在凍結檔的 `amendments`。修改前的檔案也另存了一份本機備份（不在 repo 內）。
- 影響分析：
  - **跨檔分析**：Semgrep OSS 只做單檔分析，規則檔也沒有 interfile 設定，所以沒有跨檔分析可受影響。
  - **規則載入**：只有一個規則檔，掛在與原本相同的容器路徑，所以規則 ID（`workspace.rules.*`）不變。規則檔沒有 `paths`、`include`、`exclude`。
  - **掃描環境**：使用 `--no-git-ignore`，所以掛載範圍內是否有 `.git` 不影響挑選目標檔。lab 根目錄沒有 `.semgrepignore`。差別在於容器內可見的檔案從整個 lab 根目錄縮小為規則檔加目標目錄。
- 等價性證據：四個開發集（dev_fastapi、dev_flask、holdout_v1、idioms_v2）的發現完全相同。**這只證明這四組輸入的結果相同，不代表所有可能的輸入都等價。**
- 這次修改應定位為 **Freeze Exception**，不可宣稱凍結管線完全未修改。修改發生在評估之前，由運作逾時觸發，並非看過 holdout 結果後才做。

---

## 4. 獨立性與資料洩漏

| 項目 | 查核結果 |
|---|---|
| 資料集作者 | OpenAI Codex（gpt-6.1-sol），在只掛載空的 `/work` 的容器中執行，沒有接觸 lab、管線或開發集。**但作者 prompt 是管線開發者（Claude）寫的**：CWE 清單、錨點格式與 policy 結構都配合管線的能力範圍設計。這是基準設計上的依賴，不算資料洩漏。 |
| 標籤複核者 | 另一個 Codex session，**與作者是同一個模型**，錯誤可能相關。只看得到程式碼、policy 和 44 個候選（不含標籤），沒有接觸管線或預期結果。候選由作者定義，可能讓複核者錨定在這 44 筆上；複核者額外提出的 2 項 CWE-862 沒有加入標籤。 |
| 裁決 | Claude Code 依沙箱證據自動裁決。**不是人類專家審查。** |
| 檔名 | 修補版檔名帶 `_fixed`。LLM 的 prompt 只含錨點與程式碼，不含檔名（`build_prompt(anchor, code)`）。PyFlow 和融合不讀檔名。`ground_truth.json` 只有評分函式讀取。驗證器透過 manifest 的 `patched` 欄位取得修補版，只用在 Confirmed 之後的修補驗證。 |
| 註解與識別字 | 作者 prompt 禁止洩漏性的命名，LLM 前也會去除註解與 docstring。 |
| policy | `protected_routes` 涵蓋所有 306/862 漏洞案例的錨點，同一錨點的修補版也在其中。它是規格提示，不是答案，但會降低驗證器「找出特權路由」的難度（C6）。 |
| 配對修補版 | 存在結構性線索（同一路由在兩個檔案中），但管線沒有做差異比對。 |
| 標籤有效性疑點 | `ledger_service_fixed.py` 的 CWE-798 module 被計為 FP，但該檔仍以字面值寫死使用者密碼（`'AprilDesk7!'`）作為登入資料，可以合理主張這是真陽性。依規定**不修改標籤**，只記錄這個疑點。 |

---

## 5. 主張稽核

**四個層次要分開寫：**
1. 可疑程式模式：靜態來源提出。
2. 可達性。
3. 漏洞存在：以標籤為準。
4. 成功重現：驗證器判 Confirmed。

**H2-02**
- 汙點匯入點缺少路徑包含檢查（屬於層次 1）。
- Starlette 的單段路徑參數無法帶入 `/`，四種編碼探測都失敗。這是基於框架語意的不可達論證，加上未能重現。
- **兩者都不是「漏洞不存在」的充分證明。** 因此兩組標籤的分數都要保留，文件也已保留。

**兩個 CSRF 未重現**（`POST /ledger/transfer`、`POST /media/layout`）
- 原因：驗證器的跨站判準重現不出 SameSite=None 的 session。
- 已記錄在 `HOLDOUT_V2_RESULTS.md` 和 V2_REPORT 的負面結果中，寫明「未重現 ≠ 不存在」。

**目前文件的狀態**
- 文件沒有宣稱以下任何一項，查核通過：
  - 100% 普遍無誤報
  - 統計顯著
  - 已證明泛化
  - 零日偵測
  - 真實企業防護成效
  - 人類驗證
- 唯一需要補的是 C1：未標註回報的揭露。

---

## 6. 可以寫進備審的主張（附條件）

1. 建立了含凍結、一次性保留集、AI 交叉複核標籤與敏感度分析的評估流程，並如實記錄一次 Freeze Exception。
2. 在一個由不同 AI 作者產生的小型合成保留集上（17 個漏洞，11 種 CWE）：
   - 只取沙箱「已確認」的結果，9 項全部正確（95% CI 0.70–1.00），Recall 0.53。
   - 融合輸出的 Precision 在有標籤分母下為 0.83；**把未標註回報算錯時為 0.30**。兩者必須並列。
3. 開發集分數無法推廣到保留集。例如 PyFlow 從 1.0/1.0 降到 0.90/0.53。這是作者自己找到的負面結果。
4. 動態驗證可以提升精確度，但會漏掉判準做不到的情境（2 個 CSRF）。「未重現」不等於沒有漏洞。
5. 本機 7B LLM 單獨使用的精確度很低（0.32；未標註算錯時 0.13），只適合當候選證據。
6. 沙箱隔離設計（無網路、唯讀、nobody、只交換 JSON）及 SARIF/STIX 結構自檢通過。屬於結構檢查，不是完整的 schema 驗證。

## 7. 不可以寫進備審的主張
- 「Precision 100%」或「零誤報」作為一般性結論（只有 9 項，單一合成樣本）。
- 不附未標註數量或嚴格算法、只寫「融合架構 Precision 0.83」。
- 「融合優於單一工具」「具統計顯著優勢」（McNemar p = 1.0）。
- 「證明泛化能力」「可偵測零日漏洞」「真實企業環境防護成效」「跨企業部署」。
- 「標籤經人類專家驗證」「獨立標註」「研究者親自驗證漏洞」。
- 「凍結管線完全未修改」。
- 「H2-02 不存在漏洞」作為確定結論。
- 「所有修補皆驗證有效」。實際上只有 9 個 Confirmed 項目做了修補驗證。
- 聯集 Recall 0.77（正確值 0.76）。

## 8. 未解決限制與方法風險
1. 樣本極小：17 個漏洞、1 個資料集、1 位 AI 作者，所有區間都很寬。
2. 未標註回報占 E 回報的 64%（21/33），真實精確度落在 0.30 到 0.83 之間，無法再縮小。
3. 作者、複核者是同一模型，裁決者又是管線開發者本身（AI），沒有人類標註。
4. 基準的 CWE 範圍與 policy 結構是配合管線設計的，結果只代表「管線設計範圍內」的表現。
5. 驗證器依賴作者提供的預期安全行為規格（C6）。
6. Freeze Exception 的等價性只在 4 組輸入上實測。
7. 時間序只有本機時間戳與 git 歷史，沒有外部時間證明。防重跑可以被刪檔繞過。
8. holdout_v2 已用掉。任何改進都需要另一位作者產生 holdout_v3；最好加入人類標註。
9. 聯防、分析、二進位、記憶體模組全部使用合成或自建資料。聯防是單機模擬，不是跨組織信任域。

## 9. 建議的最小公開發布範圍
目前**沒有 push、merge 或 Release**，也沒有 remote。若日後要公開，建議如下。

**納入**
- `lab/v2` 的以下內容：
  - `src/`、`rules/`、`sandbox/`、`scripts/`、`tests/`
  - `targets/`（合成資料；其中的密碼是刻意植入的測試字面值）
  - `results/` 的彙整 JSON、`docs/`、`audit/`
  - `holdout_v2_freeze.json`
- 先修正 C1–C4 與 C7(c) 再發布。

**排除或需決定**
- `results/llm_cache/`（289 個檔案，其中 118 個已追蹤、171 個未追蹤）：要嘛全部提交以利重現，要嘛只附雜湊清單。
- `docs/holdout_provenance/` 中提到本機路徑的說明要再檢查一次。
- **commit metadata 含作者的個人 email**：公開前決定是否改用 GitHub noreply（見 §11）。
- Dashboard（`lab/v2-dashboard`）建議以截圖或靜態匯出呈現，不要公開整個 CyberShield 前端分支。

**已查核**
- 已追蹤的檔案中沒有找到 API 金鑰、token、私鑰、`.env`，也沒有本機帳號路徑（但本報告的早期版本有，見 §11）。
- Dashboard 的 Lab 頁面沒有登入密碼或個人資訊；其資料檔與 lab 的 `results/integration_bundle.json` 雜湊相同。
- Dashboard 各頁都標示合成或模擬（5 個頁面有明確字樣，加上全站共用的頁首說明）。

## 10. 作者 AI 協作聲明（建議放進備審）
> 本研究原型由作者主導研究問題、範圍與驗收標準，主要程式實作、實驗執行與文件撰寫由 AI 程式助理（Anthropic Claude Code）完成。保留集 holdout_v2 由另一個 AI 系統（OpenAI Codex）在隔離容器中產生，標籤由另一個同模型的 Codex session 交叉複核，唯一的分歧由 Claude Code 依沙箱證據自動裁決。**所有標籤與驗證結果均為 AI 自動產生與自動驗證，未經人類專家逐案審查；作者本人亦未逐一手動重現每個漏洞。** 本稽核報告同樣由 AI 撰寫，數字可用 `audit/recompute_holdout_v2.py` 從儲存的輸出重新計算。

---

## 附錄：其他查核
- 分支：
  - V1 `d3ca0fd` 保留在 `lab/research-prototype`。
  - `lab/v2` 位於 `a3665b5`。工作區唯一未提交的是 `results/llm_cache/` 中 171 個新快取，加上本次稽核新增的檔案。
  - `lab/v2-dashboard` 位於 `10fe8f7`，工作區乾淨，相對 main 改動 13 個檔案。
- `D:\CyberSC` main 位於 `416f1d8`，工作區 0 個變更，功能凍結維持。

---

## 11. 收尾：文件修正與研究誠信結案（2026-12-03）

範圍：只修正文件、指標呈現、失效路徑與說明文字。**沒有修改偵測規則、融合邏輯、評分邏輯、Ground Truth、凍結證據或任何原始輸出，也沒有重新執行 holdout_v2。**

### 11.1 修正清單
| 項目 | 處理 | 位置 |
|---|---|---|
| C1 未標註回報 | 所有引用精確率的地方都改為同時列出：回報數、TP、FP、未標註、評估覆蓋率、有標籤精確率、保守精確率、整體精確率（有未標註時為「未知」）。適用於**每一個**有未標註回報的方法（holdout_v2 的 C、C′、D、E，各開發集的 B、C、D、E、F），不只 E。E 的 21 個未標註回報依位置拆分為：修補版 9、誘餌檔 5、其他 7。 | `HOLDOUT_V2_RESULTS.md`、`V2_REPORT.md` §6.1／§6.6／§8／§9、`README.md`、bundle 評估文字、Dashboard 表格 |
| C2 取整 | 所有比值改由整數計數計算，只在顯示時四捨五入一次（half-up）。修正內容：D Recall 0.77 → 0.76，D F1 0.61 → 0.60，family 模式 D Recall 0.77 → 0.76，dev_flask C 精確率 0.46 → 0.45。原作者標籤版的數值全部重新核對，沒有發現錯誤。 | 同上；Dashboard 的 `ratio()` 以整數運算計算 |
| C3 Freeze Exception | 全部改稱 Freeze Exception。保留時間序、修改前後雜湊、diff 位置、修改理由與 4 個開發集的回歸證據，並明寫「4 組回歸測試不等於全面等價證明」以及「正式評估並非使用未經修改的原始凍結管線」。 | `HOLDOUT_V2_RESULTS.md`、`V2_REPORT.md` §8、bundle |
| C4 等價性用語 | 文件改寫為「規則、旗標、映像檔未變；掃描環境縮小；等價性只在 4 個開發集上實測」。`holdout_v2_freeze.json` 是凍結證據，維持不動。 | 同上 |
| C5 獨立性 | 「independent label review」全部改為「AI 交叉複核（與作者同一模型）、AI 自動裁決、無人類專家」。 | `V2_REPORT.md` §3／§9／§10、bundle |
| C6 policy | 揭露驗證器讀取作者提供的 policy，屬於與標籤相鄰的資訊，有評估偏差風險。 | `HOLDOUT_V2_RESULTS.md` 限制、`V2_REPORT.md` §9 |
| C7(b) bundle 來源 | 不重建 bundle。完整重建會重新量測聯防耗時與位元組數，並更新 STIX 時間戳，等於改動證據。改為只替換 `studies.evaluation`，並加上 `evaluation_text_corrected` 欄位說明。其餘事件與研究資料逐位元組不變，SARIF 和 STIX 與修正前完全相同。 | `audit/splice_bundle_evaluation.py` |
| C7(c) 失效路徑 | 改為 `docs/holdout_provenance/v2/holdout_v2_label_review.json`。 | `V2_REPORT.md` §10 |
| 新增：H2-02、CSRF、ledger 標籤爭議 | 明確寫出 H2-02 的裁決不確定性，兩組標籤都保留；兩個 CSRF 未重現，寫明「未重現 ≠ 安全」；ledger 修補版寫死密碼的標籤爭議記錄在案，Ground Truth 不修改。 | `HOLDOUT_V2_RESULTS.md` |
| 新增：統計 | 寫出 McNemar p = 1.0；F 的 9/9 附上 Wilson 95% 區間 0.70–1.00，計算時不含未標註回報，而 F 本身沒有未標註回報。 | 同上、`V2_REPORT.md` §6.6／§9 |
| README | V2 狀態與揭露口徑，並說明快速開始段落是 V1 指令。 | `README.md` |

### 11.2 Dashboard（只在 `lab/v2-dashboard` 修改呈現方式）
- `MetricTable` 改為由 TP/FP/FN/未標註計數計算：回報數、評估覆蓋率、有標籤精確率、保守精確率、整體精確率（有未標註時為「未知」）、Recall、F1。表格下方加上口徑說明，標題不換行，並可水平捲動。
- 替換為修正後的 bundle。偵測、融合、評分邏輯都沒有改動。
- `tsc --noEmit` 結束碼 0，`eslint` 結束碼 0。
- 實際以本機 E2E 環境逐頁檢查 `/lab/evaluation` 與 `/lab/code`。holdout_v2 表格逐列與 `audit/holdout_v2_recount.json` 相符，例如 E 列為 33 | 10 | 2 | 7 | 21 | 12/33 (36.36%) | 10/12 = 0.83 | 10/33 = 0.30 | 未知 | 10/17 = 0.59 | 0.69。
- 未修改：`/lab/analytics` 的精確率與 Recall 仍顯示原本存的三位小數值。該研究不是保留集評估，也沒有未標註的概念，所以不在這次的範圍內。

### 11.3 公開前隱私查核（`audit/privacy_scan.py`）
**Git 完整歷史**：所有分支共 26 個 commit、326 個不重複 blob。

| 發現 | 判斷 |
|---|---|
| `sk-…` 命中 | 全部是誤報。`flask-corpus-hardcoded-key`、`flask-hardcoded-secret-key-holdout` 這類字串剛好含有 `sk-`，屬於刻意植入的合成 CWE-798 字面值。 |
| `SECRET_KEY =` | 開發集合成程式中的測試字面值。 |
| `127.0.0.1@evil.com` | 程式註解中的 SSRF 範例。 |
| **本報告的早期版本（commit `0a2232f`、`bbdc5f7`）含本機使用者路徑和作者 email** | 這是稽核時由 AI 自己造成的外洩。目前版本已移除。**作者批准方案 B+ 後，已在公開候選副本中改寫歷史清除**（新 SHA 為 `c8e9eaf`、`7e4726b`，見 `docs/HISTORY_REWRITE_NOTE.md`）。 |
| 作者／提交者 | 所有 commit 都使用作者的個人 email。 |

**未追蹤的 LLM 快取**：171 個檔案。
- 欄位只有 Ollama 的回應 metadata 和模型輸出（`message`、`model`、`created_at`、token 數與耗時），模型一律是 `qwen2.5:7b`。
- 沒有 token、金鑰、使用者路徑或 email。唯一的兩個命中同樣是 `flask-…` 誤報。
- 內容是模型對合成程式的回覆，沒有資料洩漏風險。
- 這些檔案依規定**保留，不刪除，也不提交**。是否提交由作者決定；提交可以讓 LLM 結果完全重現。

**Dashboard 分支**：只新增 1 個 commit，沒有新的敏感內容。其餘命中都是 CyberShield main 既有的測試 fixture（假 token、私有網段範例 IP），而且已經在公開的 GitHub repo 上。作者 email 也已經出現在公開的 CyberShield main 歷史中。

`audit/privacy_scan.json` 含遮罩後的部分個人資訊，所以**不提交**，只留在本機。

### 11.4 GitHub noreply 處理方案（待作者確認；尚未執行）
GitHub 的 noreply 格式是 `<數字ID>+<帳號>@users.noreply.github.com`，可在 GitHub Settings → Emails 查到，並可開啟「Keep my email addresses private」。

| 方案 | 做法 | 是否改寫歷史 | 影響 |
|---|---|---|---|
| A | 只對之後的 commit 生效：`git -C D:\CyberSC-Security-Lab config user.email "<noreply>"`（repo 範圍，不改全域設定）。 | 否 | 既有 26 個 commit 仍含個人 email，§11.3 的外洩也仍在。 |
| B（建議，且須批准） | 第一次公開前，用 `git filter-repo --mailmap` 把作者 email 換成 noreply，並用 `--replace-text` 清掉 `0a2232f`、`bbdc5f7` 中的路徑與 email。先完整備份 repo（`git bundle create ... --all`）。 | **是** | 所有 commit SHA 會改變；凍結檔中記錄的 commit `2178e76` 等文字引用要另外對照。這個 repo 沒有 remote，影響範圍最小。 |
| C | 不改寫現有歷史。公開時建立一個 orphan 分支，放入最新版本的單一快照，以 noreply 提交；完整歷史只保留在本機。 | 否 | 公開版看不到逐步的 commit 證據（凍結先於資料集的時間序），可信度會降低。可附上本機歷史的 `git bundle` 雜湊作為佐證。 |

CyberShield 主 repo 的公開歷史已經含有這個 email。即使 lab repo 改用 noreply，也無法撤回那邊的紀錄，只能在 GitHub 設定中隱藏之後的 email。

### 11.5 最終驗收與更新後判定
- 重算腳本：7/7 計數與項目和儲存的評分器輸出一致。沒有執行 holdout_v2 管線。
- 凍結檔 13/13 雜湊相符。`src/`、`rules/`、`sandbox/`、`targets/`、`tests/`、`docs/holdout_provenance/`，以及 `results/` 中的執行結果、敏感度分析、開發實驗、等價性證據、SARIF 和 STIX，都沒有任何改動。
- `pytest tests/test_v2.py`：7 passed。
- `D:\CyberSC` main 沒有改動；沒有 push、merge、Release 或 remote。

**更新後判定：GO（限備審與研究原型展示，必須使用本節口徑）／公開發布：CONDITIONAL**
- 研究誠信方面：數字可以追溯，負面結果與限制都已揭露，用語也已修正，可以用於研究所備審。
- 公開發布仍有兩個前提條件：
  - (1) 作者在 §11.4 選定處理方案。§11.3 的外洩就在 lab repo 的歷史中。
  - (2) 決定是否提交 LLM 快取。
- 未解決的研究限制（不影響判定，但必須隨結果一起揭露）：
  - 樣本小（17 個漏洞）。
  - Ground Truth 不完整：E 的整體精確率未知。在「既有標籤正確、評估單位一致、未標註回報可二元判定」的假設下，理論範圍是 10/33 = 30.30% 到 31/33 = 93.94%，這不是統計信賴區間。83.33% 只是有標籤部分的精確率，不是上限。（勘誤：本行舊版寫成 30.30%–83.33%，見 `docs/ERRATA.md`。）
  - 作者與複核者是同一模型，裁決由 AI 自動完成。
  - 驗證器使用作者提供的 policy。
  - 只有一次 Freeze Exception，但只在 4 組輸入上做過回歸測試。
  - 2 個 CSRF 未重現。
  - H2-02 的裁決不確定。
  - 沒有統計顯著性。
  - holdout_v2 已經用掉。

### 11.6 可直接寫入研究所備審的研究成果摘要
> 我設計並實作了一個 Python Web 應用程式漏洞分析研究原型（CyberShield Security Lab V2），整合了跨函式污點分析、本機大型語言模型候選證據，以及在隔離 Docker 沙箱中執行、依回應內容判定的動態驗證。我更重視的是評估方法本身：先凍結管線並記錄雜湊，再由另一個 AI 系統在隔離環境中產生保留測試集，由同模型的另一個 session 交叉複核標籤，最後只執行一次正式評估。正式評估前，因為掃描逾時，我修改過一次管線，這次修改已記錄為 Freeze Exception。
>
> 在這個小型合成保留集（17 個漏洞、11 種 CWE）上：
> - 只採用沙箱已確認的結果時，9 項全部正確（Wilson 95% 信賴區間 0.70–1.00），召回率 0.53。
> - 融合輸出共 33 項回報，其中 21 項不在標籤範圍內。有標籤部分的精確率為 83.33%，若把未標註回報全部視為誤報則為 30.30%，整體精確率無法確定。
> - 與單一靜態分析工具相比，沒有統計上顯著的差異（McNemar p = 1.0）。
> - 開發集上的高分沒有延續到保留集。動態驗證雖然提升了精確度，卻也把 2 個真實的 CSRF 判為「未重現」。
>
> 我把這些負面結果、標籤不完整、AI 自動標註與裁決、驗證器依賴規格文件等限制完整寫入報告，並提供腳本，讓所有數字都能從原始輸出重新計算。這個經驗讓我理解，可重現且誠實的評估設計，與偵測技術本身同樣重要。本研究的程式實作與文件主要由 AI 程式助理在我的指導下完成，標籤與驗證結果皆未經人類專家逐案審查。
