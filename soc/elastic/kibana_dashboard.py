"""Tạo dashboard "SOC/UEBA – Overview" trong Kibana (Lens) trên các data view soc-*. Chạy lại an toàn
(ghi đè cùng ID). Dữ liệu LANL replay nằm ở 09/2026 → dashboard tự lưu khoảng thời gian (timeRestore),
không phụ thuộc "Last 15 minutes" mặc định của Kibana.

Chạy:  python -m soc.elastic.kibana_dashboard
"""
import json

from soc.rules.export_kibana import kibana_request

DASH_ID = "soc-ueba-overview"
TIME_FROM, TIME_TO = "2026-08-01T00:00:00.000Z", "now"


def count_col(label="Count"):
    return {"label": label, "customLabel": True, "dataType": "number", "operationType": "count",
            "isBucketed": False, "scale": "ratio", "sourceField": "___records___",
            "params": {"emptyAsNull": True}}


def terms_col(field, label, size=10, order_by="cY"):
    return {"label": label, "customLabel": True, "dataType": "string", "operationType": "terms",
            "scale": "ordinal", "sourceField": field, "isBucketed": True,
            "params": {"size": size, "orderBy": {"type": "column", "columnId": order_by},
                       "orderDirection": "desc", "otherBucket": False, "missingBucket": False}}


def lens(vid, title, data_view, vis_type, columns, visualization):
    """Một Lens saved object với 1 layer (layer1) trên data view cho trước."""
    return vid, {
        "attributes": {
            "title": title, "visualizationType": vis_type,
            "state": {
                "datasourceStates": {"formBased": {"layers": {"layer1": {
                    "columns": columns, "columnOrder": list(columns), "incompleteColumns": {}}}}},
                "visualization": visualization,
                "query": {"query": "", "language": "kuery"}, "filters": [],
            },
        },
        "references": [{"type": "index-pattern", "id": data_view,
                        "name": "indexpattern-datasource-layer-layer1"}],
    }


def metric(vid, title, data_view, label):
    return lens(vid, title, data_view, "lnsMetric", {"cY": count_col(label)},
                {"layerId": "layer1", "layerType": "data", "metricAccessor": "cY"})


def bars(vid, title, data_view, field, label, split=None, size=10):
    cols = {"cX": terms_col(field, label, size)}
    layer = {"layerId": "layer1", "layerType": "data", "seriesType": "bar_horizontal_stacked",
             "xAccessor": "cX", "accessors": ["cY"]}
    if split:
        cols["cS"] = terms_col(split[0], split[1], 5)
        layer["splitAccessor"] = "cS"
    cols["cY"] = count_col()
    return lens(vid, title, data_view, "lnsXY", cols, {
        "preferredSeriesType": "bar_horizontal_stacked", "valueLabels": "show",
        "legend": {"isVisible": bool(split), "position": "right"}, "layers": [layer]})


def donut(vid, title, data_view, field, label):
    return lens(vid, title, data_view, "lnsPie", {"cX": terms_col(field, label, 5), "cY": count_col()}, {
        "shape": "donut", "layers": [{"layerId": "layer1", "layerType": "data", "primaryGroups": ["cX"],
                                      "metrics": ["cY"], "numberDisplay": "value",
                                      "categoryDisplay": "default", "legendDisplay": "default",
                                      "nestedLegend": False}]})


def risk_table(vid, title):
    cols = {"cX": terms_col("entity", "Entity", 10, order_by="cY"),
            "cY": {"label": "Max risk", "customLabel": True, "dataType": "number", "operationType": "max",
                   "sourceField": "max_risk", "isBucketed": False, "scale": "ratio",
                   "params": {"emptyAsNull": True}}}
    return lens(vid, title, "soc-incidents", "lnsDatatable", cols, {
        "layerId": "layer1", "layerType": "data",
        "columns": [{"columnId": "cX"}, {"columnId": "cY"}]})


# (lens, x, y, w, h) – lưới dashboard rộng 48 cột
PANELS = [
    (metric("soc-ueba-m-alerts", "Detections (rules + ML)", "soc-alerts", "Detections"), 0, 0, 12, 8),
    (metric("soc-ueba-m-incidents", "Incidents", "soc-incidents", "Incidents"), 12, 0, 12, 8),
    (metric("soc-ueba-m-events", "LANL sign-in events loaded", "soc-events-lanl", "Events"), 24, 0, 12, 8),
    (metric("soc-ueba-m-audit", "Audit log entries", "soc-audit", "Audit entries"), 36, 0, 12, 8),
    (bars("soc-ueba-b-source", "Detections by source and severity", "soc-alerts", "source", "Source",
          split=("severity", "Severity")), 0, 8, 24, 12),
    (donut("soc-ueba-d-severity", "Incidents by severity", "soc-incidents", "severity", "Severity"), 24, 8, 24, 12),
    (bars("soc-ueba-b-tactic", "MITRE ATT&CK tactics seen", "soc-alerts", "mitre.tactic", "Tactic"), 0, 20, 24, 14),
    (bars("soc-ueba-b-rule", "Top detection rules", "soc-alerts", "rule_name", "Rule"), 24, 20, 24, 14),
    (risk_table("soc-ueba-t-risk", "Riskiest entities (max risk)"), 0, 34, 24, 14),
    (donut("soc-ueba-d-status", "Incident status", "soc-incidents", "status", "Status"), 24, 34, 24, 14),
]


def add_rule_name_field():
    """Runtime field rule_name trên data view soc-alerts: rule_id (UUID) → tiêu đề luật Sigma;
    cảnh báo ML không có rule_id → "Machine learning (UEBA)"."""
    from soc.risk.incidents import rule_titles
    pairs = ", ".join("'{}': '{}'".format(k, v.replace("\\", "\\\\").replace("'", "\\'"))
                      for k, v in rule_titles().items())
    script = ("def m = [" + pairs + "]; "
              "if (doc['rule_id'].size() == 0) { emit('Machine learning (UEBA)'); } "
              "else { def v = doc['rule_id'].value; emit(m.containsKey(v) ? m.get(v) : v); }")
    kibana_request("PUT", "/api/data_views/data_view/soc-alerts/runtime_field", {
        "name": "rule_name", "runtimeField": {"type": "keyword", "script": {"source": script}}})


def main():
    add_rule_name_field()
    panels, refs = [], []
    for i, ((vid, body), x, y, w, h) in enumerate(PANELS, 1):
        kibana_request("POST", f"/api/saved_objects/lens/{vid}?overwrite=true", body)
        panels.append({"type": "lens", "panelIndex": f"p{i}", "embeddableConfig": {},
                       "gridData": {"x": x, "y": y, "w": w, "h": h, "i": f"p{i}"},
                       "panelRefName": f"panel_p{i}"})
        refs.append({"name": f"panel_p{i}", "type": "lens", "id": vid})
    kibana_request("POST", f"/api/saved_objects/dashboard/{DASH_ID}?overwrite=true", {
        "attributes": {
            "title": "SOC/UEBA – Overview",
            "description": "Detections, incidents and ATT&CK coverage of the SOC/UEBA project "
                           "(LANL replay). Time range is saved with the dashboard.",
            "panelsJSON": json.dumps(panels),
            "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "hidePanelTitles": False}),
            "timeRestore": True, "timeFrom": TIME_FROM, "timeTo": TIME_TO,
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps(
                {"query": {"query": "", "language": "kuery"}, "filter": []})},
        },
        "references": refs,
    })
    print(f"Dashboard: http://127.0.0.1:5601/app/dashboards#/view/{DASH_ID}  ({len(PANELS)} panels)")


if __name__ == "__main__":
    main()
