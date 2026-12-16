import sys

sys.path.insert(0, ".")
from ml.evaluation.evaluate_adversarial import evaluate_adversarial

r = evaluate_adversarial()
print("clean", r["suite"]["independence_check"]["clean"])
print(r["suite"]["independence_check"]["sample_text_overlaps"])
det = r["deterministic_pipeline"]
print("pipeline FP", det["false_positive_count"], "FN", det["false_negative_count"])
for f, e in r["by_family"].items():
    s = e["deterministic_pipeline"]
    print("%-11s FP=%d FN=%d" % (f, s["false_positive_count"], s["false_negative_count"]))
print("FN ids:", [x["id"] for x in det["false_negatives"]])
ml = r["ml_evidence_proxy"]
print("ml FP", ml["false_positive_count"], "FN", ml["false_negative_count"])
