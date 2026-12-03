"""Build the integration bundle from REAL lab outputs (no invented numbers):
results/v2_experiment.json, results/elf_crosscheck.json (+ rebuilt binaries), results/memory_lab_v2.json,
results/federation_study_v2.json, results/analytics_study.json.

Writes results/integration_bundle.json, results/lab_findings.sarif, results/federation_signals.stix.json.
"""
import json
import subprocess
import sys
from pathlib import Path

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB))
from src.elf_analyzer.v2 import analyze_elf_v2  # noqa: E402
from src.federation_bridge.study_v2 import EVENT_TYPES, SharedSum, _tune, gen  # noqa: E402
from src.integration.export import sarif_selfcheck, stix_selfcheck, to_sarif, to_stix  # noqa: E402
from src.integration.schema import (decide, from_analytics, from_elf, from_federation_alert,  # noqa: E402
                                    from_fused, from_memory)

R = LAB / "results"


def git_rev() -> str:
    return subprocess.run(["git", "-c", f"safe.directory={LAB.as_posix()}", "-C", str(LAB), "rev-parse", "--short",
                           "HEAD"], capture_output=True, text=True).stdout.strip()


def federation_round_events():
    """One synthetic consortium day (10 orgs, seed 200) through real secret-sharing rounds."""
    n, strength = 10, 4.0
    tune = [w for s in range(0, 10) for w in gen(s, n, 48, strength)]
    th = {t: _tune([sum(w["counts"][o][ti] for o in range(n)) for w in tune], [w["campaign"] == t for w in tune])
          for ti, t in enumerate(EVENT_TYPES)}
    day = gen(200, n, 48, strength)
    ss = SharedSum(n)
    events, timeline = [], []
    for wi, w in enumerate(day):
        total = ss.round(f"bundle-w{wi}", {f"org{o}": w["counts"][o] for o in range(n)})
        timeline.append({"window": wi, "totals": dict(zip(EVENT_TYPES, total)), "true_campaign": w["campaign"]})
        for ti, t in enumerate(EVENT_TYPES):
            if total[ti] >= th[t]:
                events.append(from_federation_alert(t, {"window": f"w{wi}", "total": total[ti], "threshold": th[t],
                                                        "true_campaign_type": w["campaign"]}))
    return events, {"timeline": timeline, "thresholds": th, "orgs": n, "strength": strength,
                    "ms_per_round": round(1000 * ss.seconds / len(day), 3), "bytes_total": ss.bytes}


def evaluation_section():
    """Holdout numbers read from the run files; narrative items mirror docs/V2_REPORT.md."""
    holdouts = []
    v1 = json.loads((R / "holdout_v1_run.json").read_text(encoding="utf-8"))
    holdouts.append({
        "name": "holdout_v1（V1 管線，2026-12-03 執行一次）",
        "note": "V1 凍結管線的一次性結果；之後已降為 V2 開發／診斷資料",
        "rows": [{"name": m["arm"], "m": {"precision": m["precision"], "recall": m["recall"], "f1": m["f1"],
                                          "tp": m["true_positives"], "fp": m["false_positives"],
                                          "fn": m["false_negatives"], "unlabeled": m["unlabeled_predictions"]}}
                 for m in v1["holdout_v1"]["metrics"]],
    })
    v2p = R / "holdout_v2_run.json"
    if v2p.exists() and json.loads(v2p.read_text(encoding="utf-8")).get("status") == "complete":
        v2 = json.loads(v2p.read_text(encoding="utf-8"))
        keys = ("precision", "recall", "f1", "tp", "fp", "fn", "unlabeled")
        holdouts.append({"name": "holdout_v2（V2 凍結管線，2026-12-03 執行一次）",
                         "note": "不同作者（隔離容器中的 Codex）產生；標籤由另一個同模型的 Codex session 交叉複核，"
                                 "44 筆中 43 筆一致，1 筆分歧由 AI 自動裁決（非人類專家）；17 個漏洞、11 種 CWE。"
                                 "凍結管線加一次已記錄的 Freeze Exception（Semgrep 掛載範圍）。",
                         "rows": [{"name": k, "m": {x: s["exact"][x] for x in keys}}
                                  for k, s in v2["result"]["arms"].items()]})
    else:
        holdouts.append({"name": "holdout_v2", "note": "尚未執行", "rows": [],
                         "empty": "V2 管線已凍結；保留集產生與標籤複核完成後只執行一次。"})
    return {
        "holdouts": holdouts,
        "v1_v2": [
            {"aspect": "動態驗證執行位置", "v1": "目標程式 import 進控制程式行程", "v2": "隔離 Docker 沙箱（無網路、唯讀根目錄、nobody、資源限制），控制程式只交換 JSON"},
            {"aspect": "驗證判準", "v1": "部分依 HTTP 狀態碼", "v2": "內容判準：canary 檔、布林差異、未跳脫標記、跨使用者內容；狀態碼只辨識錯誤；資訊不足給 Inconclusive"},
            {"aspect": "靜態分析", "v1": "Semgrep 規則＋關鍵字啟發式（並非 LLM）", "v2": "PyFlow：框架感知路由、跨函式污點、別名、守衛、授權語意"},
            {"aspect": "LLM", "v1": "關鍵字啟發式被標成 LLM，Ollama 路徑從未執行", "v2": "本機 qwen2.5:7b 實際執行，JSON schema、只當候選證據、去除註解"},
            {"aspect": "證據整合", "v1": "聯集", "v2": "多來源融合：CWE 家族、衝突紀錄、明確狀態規則"},
            {"aspect": "二進位／記憶體", "v1": "pyelftools 基本保護；2 個 ASan 案例（結束碼記錄錯誤）", "v2": "Capstone 反組譯＋readelf 交叉比對 0 不一致；7 類 ASan/UBSan 案例＋修正版"},
            {"aspect": "聯防", "v1": "12 時窗玩具資料、固定閾值", "v2": "6 類事件、多組織、調參／測試分離，含掉線、重放、惡意灌水與成本"},
            {"aspect": "分析", "v1": "無", "v2": "滾動平均／Z／EWMA 對 Isolation Forest，無資料洩漏設計"},
        ],
        "withdrawn": [
            "V1「協作讓偵測召回從 0.2 提升」：來自固定閾值 ≥3；閾值 ≥2 即全部偵測，不是協作的證據。",
            "V1「LLM 分析」：實際是關鍵字／AST 啟發式，已改名並由 V2 真正的本機 LLM 取代。",
            "V1 開發集上的高分不代表泛化：holdout_v1 的一次性結果顯示發現能力才是瓶頸。",
            "V2 開發集上的 PyFlow 1.0/1.0 與融合（有標籤精確率 0.75–0.92／Recall 0.91–1.0，且有未標註回報）："
            "holdout_v2 顯示這些數字是對開發資料的擬合，不是泛化表現。",
            "V1 ASan 案例的結束碼：wsl bash -c 讓 $? 被外層 shell 展開，記錄值一律為 0。",
        ],
        "negative": [
            "holdout_v2（V2 管線，一次性）：融合方法 33 個回報＝TP 10、FP 2、未標註 21；有標籤精確率 10/12＝83.33%，"
            "保守精確率（未標註全算錯）10/33＝30.30%，評估覆蓋率 12/33＝36.36%，未標註率 21/33＝63.64%，"
            "整體精確率未知；Recall 10/17＝0.59。只取已確認 9/9（Wilson 95% 區間 "
            "0.70–1.00），Recall 0.53。開發集上的高分是擬合結果。",
            "holdout_v2：融合方法的 21 個未標註回報中，9 個在修補版檔案、5 個在安全誘餌檔、7 個在其他位置。",
            "holdout_v2：融合對 PyFlow 的 McNemar p = 1.0，沒有統計顯著優勢。",
            "holdout_v2：PyFlow 從開發集的 1.0/1.0 降到 0.90/0.53；本機 LLM 有標籤精確率 0.32（保守 0.13）；Semgrep 只找到 17 個中的 1 個。",
            "holdout_v2：驗證器的跨站判準重現不出 SameSite=None 的 session，把 2 個真實 CSRF 判成未重現；未重現不等於安全。",
            "Freeze Exception：正式評估前修改過 semgrep_runner.py（只掛載規則與目標）；4 個開發集回歸結果相同，但這不是對所有輸入的等價證明。",
            "holdout_v1（V1 管線）：Semgrep recall 0.17、V1 啟發式 0.33；驗證去除所有誤報，但也丟掉 2 個真陽性。",
            "本機 LLM（7B）單獨使用時 precision 約 0.5，會對已修補檔案提出候選；只適合當候選證據。",
            "秘密分享不提升偵測準確度（與明文加總完全相同），且 n-of-n 在掉線時明顯較差，也無法抵抗灌水輸入。",
            "滾動基線在長時間攻擊中把攻擊吸收進基線，逐點召回很低。",
            "Flask 簽章 session 無法由驗證器提供，相關 CSRF 只能給 Inconclusive。",
        ],
    }


def main():
    exp = json.loads((R / "v2_experiment.json").read_text(encoding="utf-8"))
    events = []
    for ds in exp:
        for f in ds["fused"]:
            events.append(from_fused(f, ds["dataset"]))
    for b in sorted((LAB / "labs" / "elf" / "v2" / "build").glob("*")):
        events += from_elf(analyze_elf_v2(b))
    mem = json.loads((R / "memory_lab_v2.json").read_text(encoding="utf-8"))
    by = {m["file"]: m for m in mem}
    for m in mem:
        if m["file"].endswith("_fixed.c"):
            continue
        twin = by.get(m["file"].replace(".c", "_fixed.c"))
        ev = from_memory(m, None if twin is None else (twin.get("detected") is False))
        if ev:
            events.append(ev)
    fed_events, fed_detail = federation_round_events()
    events += fed_events
    ana = json.loads((R / "analytics_study.json").read_text(encoding="utf-8"))
    for name, d in ana["detectors"].items():
        events.append(from_analytics(d, name))
    fed_cats = {e.category for e in fed_events}
    events = [decide(e, fed_cats).to_dict() for e in events]
    events.sort(key=lambda e: -e["priority"])
    rev = git_rev()
    bundle = {
        "generated_from_commit": rev, "data_origin_note": "All events come from synthetic or fixture lab data.",
        "events": events,
        "studies": {
            "code_experiment": [{"dataset": d["dataset"], "cost": d["cost"], "fix_validation": d["fix_validation"],
                                 "arms": {k: {m: {x: v[m][x] for x in ("precision", "recall", "f1", "tp", "fp", "fn",
                                                                        "unlabeled")} for m in ("exact", "family")}
                                          for k, v in d["arms"].items()}} for d in exp],
            "elf_crosscheck": json.loads((R / "elf_crosscheck.json").read_text(encoding="utf-8")),
            "memory_lab": mem,
            "federation_study": json.loads((R / "federation_study_v2.json").read_text(encoding="utf-8")),
            "federation_round": fed_detail,
            "analytics": ana,
            "evaluation": evaluation_section(),
        },
    }
    sarif, stix = to_sarif(events, rev), to_stix(events)
    bundle["export_checks"] = {"sarif_results": len(sarif["runs"][0]["results"]), "sarif_errors": sarif_selfcheck(sarif),
                               "stix_objects": len(stix["objects"]), "stix_errors": stix_selfcheck(stix)}
    (R / "integration_bundle.json").write_text(json.dumps(bundle, indent=1), encoding="utf-8")
    (R / "lab_findings.sarif").write_text(json.dumps(sarif, indent=1), encoding="utf-8")
    (R / "federation_signals.stix.json").write_text(json.dumps(stix, indent=1), encoding="utf-8")
    from collections import Counter
    print("events:", len(events), Counter(e["source_module"] for e in events))
    print("export checks:", bundle["export_checks"])


if __name__ == "__main__":
    main()
