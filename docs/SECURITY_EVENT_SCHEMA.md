# Unified Security Event Schema（SECURITY_EVENT_SCHEMA）

## 1. 設計目標

讓 Module A（Sentinel）、Module B（AI Guard）、Module C（Code Lab）、Module D（Federation）與 Module E（Analytics）共用同一套事件資料模型（實作於 `src/schema/security_event.py`），避免五個模組各自為政，並強制標註**隱私分級**與**驗證狀態**。

## 2. 欄位定義

| 欄位 | 型別 | 說明 |
|---|---|---|
| `event_id` | `str` (UUID) | 唯一事件識別碼 |
| `schema_version` | `str` | 固定 `"1.0.0"` |
| `timestamp` | `str` (ISO-8601 UTC) | 事件產生時間 |
| `source_module` | `Enum` | `SENTINEL` / `AI_GUARD` / `CODE_LAB` / `FEDERATION` / `ANALYTICS` |
| `organization_scope` | `str` | 組織範圍（如 `org-local`、`federation-aggregate`） |
| `event_type` | `str` | 事件類型（如 `web_vulnerability`、`prompt_injection`、`federated_alert`） |
| `threat_category` | `str` | 威脅分類（如 `CWE-89`、`phishing_domain`、`uaf`） |
| `severity` | `Enum` | `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` / `INFO` |
| `confidence` | `float` `[0.0, 1.0]` | 偵測信心分數（不代表已確認） |
| `evidence_references` | `list[str]` | 證據索引（檔案行號、SHA-256、ASan 輸出摘要、試驗 ID） |
| `rule_version` | `str` | 規則版本 |
| `detector_version` | `str` | 偵測器版本 |
| `validation_status` | `Enum` | `Candidate` / `Needs Review` / `Confirmed` / `False Positive` / `Mitigated` / `Fix Validated` |
| `privacy_classification` | `Enum` | `LOCAL_RAW` / `LOCAL_SENSITIVE_EVIDENCE` / `SANITIZED_FEATURE` / `AGGREGATABLE_COUNT` / `SHARED_INTEL` / `DECISION` |
| `recommended_action` | `str` | 建議處置 |
| `retention_policy` | `str` | 保存原則（如 `local-30d`、`ephemeral`） |
| `integrity_metadata` | `dict` | SHA-256 雜湊或審計鏈摘要 |

## 3. SARIF 與 STIX 適用性評估

- **SARIF 2.1.0**：適合用於輸出 Module C（Semgrep + Validation）的程式碼掃描結果與 CI 整合；本原型以 Pydantic `SecurityEvent` / `SecurityFinding` 為主，可無損轉換為 SARIF `runs[].results[]`。
- **STIX 2.1**：適合跨組織交換結構化威脅情資指標（Indicator / Observed Data）；但現階段 Module D 僅聚合「整數統計計數向量」，尚未進行指標集合交換（PSI 列為後續研究），因此不強制引入完整 STIX 解析器以避免過度工程。
