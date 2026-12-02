# Collaborative Defense Protocol & Secret Sharing Validation

## 1. 協定規格（沿用並驗證 `D:\CyberSC\backend\app\federation\`）

- **有限域**：Mersenne Prime $q = 2^{61} - 1 = 2305843009213693951$。
- **參數條件**：參與企業數 $N$、每維度上界 $B$、聚合節點數 $m \ge 2$，須滿足 $N \cdot B < q$ 以確保模運算不發生整數回繞。
- **份額生成**：使用 `secrets.randbelow(q)` 生成 $m-1$ 份均勻隨機份額，第 $m$ 份為 $(x - \sum s_j) \bmod q$。
- **重放與越界防護**：`NodeState` 對每輪 `(participant, nonce)` 去重（`NodeError 409`），`share_vector()` 拒絕超出 `[0, B]` 的負數或溢位輸入（`InputRangeError`），缺席參與者導致 `local_sum()` 拒絕輸出（fail-closed `409`）。

## 2. 實驗室實測驗證結果（`cli.py verify-federation`）

- **單元測試重跑**：`D:\CyberSC\backend\tests\unit\test_sharing.py`（14/14 passed）與 `test_federation_limits.py`（7/7 passed）。
- **三企業 × 兩聚合節點驗證**：
  - 明文總和 `[6, 3, 1, 9]` == 重建總和 `[6, 3, 1, 9]`（`exact_match: true`）。
  - 通訊成本：Secret Sharing 傳送 `493 bytes` vs 明文 `36 bytes`（`13.69×`）。
  - 邊界防護：`replay_blocked=true`、`out_of_range_blocked=true`、`dropout_fails_closed=true`。
- **三組協同偵測對照實驗（12 個時間窗，合成資料）**：
  - **Arm A（單一企業獨立偵測）**：`Precision=1.0`, `Recall=0.2`, `F1=0.3333`, `FPR=0.0`。
  - **Arm B（明文集中聚合基準）**：`Precision=1.0`, `Recall=1.0`, `F1=1.0`, `FPR=0.0`。
  - **Arm C（Additive Secret Sharing）**：`Precision=1.0`, `Recall=1.0`, `F1=1.0`, `FPR=0.0`，12/12 時間窗與 Arm B 完全一致（`arm_b_equals_arm_c=true`）。

## 3. 誠實信任假設與限制

- 單機多容器或同行程模擬僅用於驗證協定正確性與成本，**不代表真實跨企業獨立信任域**。
- 假設聚合節點**不全部串通**且參與者為 **Honest-but-curious**；未具備差分隱私（防總和推論）、惡意輸入零知識證明或 Byzantine 容錯。
