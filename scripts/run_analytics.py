import sys, json, time
sys.path.insert(0, '.')
from src.analytics.study import run_study, federation_to_analytics
t = time.time()
r = run_study(); r["federation_feed"] = federation_to_analytics(); r["elapsed_s"] = round(time.time() - t, 1)
json.dump(r, open("results/analytics_study.json", "w"), indent=2)
for k, v in r["detectors"].items():
    print(f"{k:17} P={v['point_precision']} R={v['point_recall']} F1={v['point_f1']} eventR={v['event_recall']} FA/day={v['false_alarms_per_day']} delay={v['mean_detection_delay_min']} {v['per_kind_hit']}")
print(r["federation_feed"]["results"]); print("elapsed", r["elapsed_s"])
