from app.observability import metrics


def test_metrics_snapshot() -> None:
    metrics.reset()
    metrics.record_request(200, 12.0)
    metrics.record_request(500, 30.0)
    metrics.record_tool_call("vt_url_report", True)
    metrics.record_tool_call("vt_url_report", False, "rate_limited")
    metrics.record_run_status("partial")
    metrics.record_cost(0.01)
    snapshot = metrics.snapshot()
    assert snapshot["requests_total"] == 2
    assert snapshot["status_counts"] == {"200": 1, "500": 1}
    assert snapshot["tool_calls_total"] == 2
    assert snapshot["service_429_total"] == 1
    assert snapshot["runs_partial_total"] == 1
    assert snapshot["partial_share"] == 0.5
    assert snapshot["average_cost_usd"] == 0.01
    assert snapshot["latency_avg_ms"] == 21.0
    metrics.reset()
