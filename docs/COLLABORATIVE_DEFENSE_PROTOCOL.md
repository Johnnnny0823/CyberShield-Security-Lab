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
- **12 個時間窗的玩具資料（僅作正確性檢查）**：秘密分享重建總和 12/12 與明文一致。
  - ~~v1 宣稱「單一企業 Recall=0.2、協同 Recall=1.0」~~ 已撤回（2026-12-03）：v1 把企業 1 的門檻寫死為 `>=3`；改成 `>=2` 時，企業 1 單獨就能 Recall=1.0、FPR=0。門檻掃描結果保留在 `results/federation_experiment.json` 的 `toy_12_windows`。
- **門檻調校後的合成偵測研究**（`run_detection_study`）：Poisson 背景（λ=1）＋活動期間每家企業額外 Poisson(r)；門檻在種子 0–9 上調，只在種子 100–109 上評估一次。r=0.5/1/2/4 時，單一企業平均 F1 為 0.426/0.490/0.635/0.826，明文合併為 0.465/0.567/0.822/0.973；秘密分享總和與明文完全相同。這只說明「各企業訊號中等時合併有幫助」這個統計性質，不代表真實跨企業環境的效果。原專案 `backend/experiments/h6_federated_detection.py` 已有類似的 Poisson 模擬。

## 3. 誠實信任假設與限制

- 單機多容器或同行程模擬僅用於驗證協定正確性與成本，**不代表真實跨企業獨立信任域**。
- 假設聚合節點**不全部串通**且參與者為 **Honest-but-curious**；未具備差分隱私（防總和推論）、惡意輸入零知識證明或 Byzantine 容錯。
