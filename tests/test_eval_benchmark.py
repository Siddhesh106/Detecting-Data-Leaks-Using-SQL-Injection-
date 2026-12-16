"""Benchmark test: 50 SQLi attacks detected and 50 normal inputs allowed."""

from scripts.run_eval import run_evaluation


def test_50_attacks_and_50_normal_inputs():
    res = run_evaluation()
    assert res["total_attacks"] == 50
    assert res["total_normal"] == 50
    assert res["attacks_detected"] == 50, f"Missed: {res['missed_attacks']}"
    assert len(res["false_positives"]) == 0, f"False positives: {res['false_positives']}"
