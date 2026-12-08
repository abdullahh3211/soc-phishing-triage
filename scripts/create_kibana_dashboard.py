
"""Create or update the SOC Phishing Triage dashboard in Kibana.

Reads Elastic/Kibana connection settings from .env (with defaults for
local Docker dev), finds or creates the data view for the configured
ELASTIC_INDEX, and upserts a multi-panel Lens dashboard via Kibana's
Saved Objects API.
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import urllib.error
import urllib.request
import uuid

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

KIBANA_URL = os.getenv("KIBANA_URL", "http://localhost:5601").rstrip("/")
ELASTIC_USER = os.getenv("ELASTIC_USER", "elastic").strip()
ELASTIC_PASSWORD = os.getenv("ELASTIC_PASSWORD", "").strip()
ELASTIC_INDEX = os.getenv("ELASTIC_INDEX", "phishing-triage-alerts").strip()

DASHBOARD_ID = "soc-phishing-triage-overview"
DASHBOARD_TITLE = "SOC Phishing Triage — Overview"
EXPORT_PATH = BASE_DIR / "kibana" / "soc_phishing_triage_dashboard.ndjson"

# Bypass any local HTTP_PROXY / HTTPS_PROXY env vars when talking to localhost
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _headers(extra: dict[str, str] | None = None) -> dict[str, str]:
  headers = {
      "Content-Type": "application/json",
      "kbn-xsrf": "true",
  }
  if ELASTIC_USER and ELASTIC_PASSWORD:
    token = base64.b64encode(
        f"{ELASTIC_USER}:{ELASTIC_PASSWORD}".encode("utf-8")
    ).decode("utf-8")
    headers["Authorization"] = f"Basic {token}"
  if extra:
    headers.update(extra)
  return headers


def _request(method: str, path: str, body: dict | None = None) -> dict:
  url = f"{KIBANA_URL}{path}"
  data = json.dumps(body).encode("utf-8") if body is not None else None
  req = urllib.request.Request(url, data=data, headers=_headers(), method=method)
  try:
    with _OPENER.open(req, timeout=15) as resp:
      raw = resp.read().decode("utf-8")
      return json.loads(raw) if raw else {}
  except urllib.error.HTTPError as exc:
    detail = exc.read().decode("utf-8", errors="replace")
    raise RuntimeError(f"Kibana API {method} {path} failed ({exc.code}): {detail}") from exc


def ensure_data_view() -> str:
  """Return an existing data view ID matching ELASTIC_INDEX, or create one."""
  res = _request("GET", "/api/data_views")
  for dv in res.get("data_view", []):
    title = dv.get("title", "")
    if title in (ELASTIC_INDEX, f"{ELASTIC_INDEX}*", "p*"):
      return dv["id"]

  created = _request(
      "POST",
      "/api/data_views/data_view",
      {
          "data_view": {
              "title": f"{ELASTIC_INDEX}*",
              "name": ELASTIC_INDEX,
              "timeFieldName": "@timestamp",
          }
      },
  )
  return created["data_view"]["id"]


def _uid() -> str:
  return str(uuid.uuid4())


def _base_lens_panel(
    panel_id: str,
    title: str,
    vis_type: str,
    layer_id: str,
    data_view_id: str,
    columns: dict,
    column_order: list[str],
    visualization: dict,
    grid: dict,
    kql_filter: str = "",
) -> tuple[dict, dict]:
  ref_name = f"{panel_id}:indexpattern-datasource-layer-{layer_id}"
  panel = {
      "type": "vis",
      "panelIndex": panel_id,
      "gridData": {**grid, "i": panel_id},
      "embeddableConfig": {
          "attributes": {
              "title": title,
              "visualizationType": vis_type,
              "references": [
                  {
                      "type": "index-pattern",
                      "id": data_view_id,
                      "name": f"indexpattern-datasource-layer-{layer_id}",
                  }
              ],
              "state": {
                  "visualization": visualization,
                  "query": {"query": kql_filter, "language": "kuery"},
                  "filters": [],
                  "datasourceStates": {
                      "formBased": {
                          "layers": {
                              layer_id: {
                                  "columns": columns,
                                  "columnOrder": column_order,
                                  "incompleteColumns": {},
                                  "sampling": 1,
                                  "indexPatternId": data_view_id,
                              }
                          },
                          "currentIndexPatternId": data_view_id,
                      },
                      "indexpattern": {"layers": {}},
                      "textBased": {"layers": {}},
                  },
                  "internalReferences": [],
                  "adHocDataViews": {},
              },
              "version": 2,
          },
          "enhancements": {},
      },
  }
  ref = {"type": "index-pattern", "id": data_view_id, "name": ref_name}
  return panel, ref


def build_metric_panel(
    title: str,
    label: str,
    op: str,
    source_field: str,
    data_view_id: str,
    grid: dict,
    kql_filter: str = "",
    number_format: dict | None = None,
) -> tuple[dict, dict]:
  panel_id = _uid()
  layer_id = _uid()
  col_id = _uid()
  col = {
      "label": label,
      "dataType": "number",
      "operationType": op,
      "isBucketed": False,
      "sourceField": source_field,
      "params": {"emptyAsNull": True},
  }
  if number_format:
    col["params"]["format"] = number_format

  vis = {
      "layerId": layer_id,
      "layerType": "data",
      "metricAccessor": col_id,
  }
  return _base_lens_panel(
      panel_id=panel_id,
      title=title,
      vis_type="lnsMetric",
      layer_id=layer_id,
      data_view_id=data_view_id,
      columns={col_id: col},
      column_order=[col_id],
      visualization=vis,
      grid=grid,
      kql_filter=kql_filter,
  )


def build_pie_panel(
    title: str,
    field: str,
    label: str,
    data_view_id: str,
    grid: dict,
    shape: str = "donut",
    size: int = 10,
) -> tuple[dict, dict]:
  panel_id = _uid()
  layer_id = _uid()
  group_id = _uid()
  metric_id = _uid()
  columns = {
      group_id: {
          "label": label,
          "dataType": "string",
          "operationType": "terms",
          "sourceField": field,
          "isBucketed": True,
          "params": {
              "size": size,
              "orderBy": {"type": "column", "columnId": metric_id},
              "orderDirection": "desc",
              "otherBucket": True,
              "missingBucket": False,
              "parentFormat": {"id": "terms"},
              "include": [],
              "exclude": [],
              "includeIsRegex": False,
              "excludeIsRegex": False,
          },
      },
      metric_id: {
          "label": "Emails",
          "dataType": "number",
          "operationType": "count",
          "isBucketed": False,
          "sourceField": "___records___",
          "params": {"emptyAsNull": True},
      },
  }
  vis = {
      "shape": shape,
      "layers": [
          {
              "layerId": layer_id,
              "primaryGroups": [group_id],
              "metrics": [metric_id],
              "numberDisplay": "percent",
              "categoryDisplay": "default",
              "legendDisplay": "default",
              "nestedLegend": False,
              "layerType": "data",
              "colorMapping": {
                  "assignments": [],
                  "specialAssignments": [
                      {"rules": [{"type": "other"}], "color": {"type": "loop"}}
                  ],
                  "paletteId": "default",
                  "colorMode": {"type": "categorical"},
              },
          }
      ],
  }
  return _base_lens_panel(
      panel_id=panel_id,
      title=title,
      vis_type="lnsPie",
      layer_id=layer_id,
      data_view_id=data_view_id,
      columns=columns,
      column_order=[group_id, metric_id],
      visualization=vis,
      grid=grid,
  )


def build_bar_panel(
    title: str,
    x_field: str,
    x_label: str,
    data_view_id: str,
    grid: dict,
    split_field: str | None = None,
    split_label: str | None = None,
    series_type: str = "bar_stacked",
    size: int = 10,
) -> tuple[dict, dict]:
  panel_id = _uid()
  layer_id = _uid()
  x_id = _uid()
  y_id = _uid()
  columns = {
      x_id: {
          "label": x_label,
          "dataType": "string",
          "operationType": "terms",
          "sourceField": x_field,
          "isBucketed": True,
          "params": {
              "size": size,
              "orderBy": {"type": "column", "columnId": y_id},
              "orderDirection": "desc",
              "otherBucket": False,
              "missingBucket": False,
              "parentFormat": {"id": "terms"},
              "include": [],
              "exclude": [],
              "includeIsRegex": False,
              "excludeIsRegex": False,
          },
      },
      y_id: {
          "label": "Email Count",
          "dataType": "number",
          "operationType": "count",
          "isBucketed": False,
          "sourceField": "___records___",
          "params": {"emptyAsNull": True},
      },
  }
  col_order = [x_id]
  layer_cfg: dict = {
      "layerId": layer_id,
      "accessors": [y_id],
      "position": "top",
      "seriesType": series_type,
      "showGridlines": False,
      "layerType": "data",
      "xAccessor": x_id,
      "colorMapping": {
          "assignments": [],
          "specialAssignments": [
              {"rules": [{"type": "other"}], "color": {"type": "loop"}}
          ],
          "paletteId": "default",
          "colorMode": {"type": "categorical"},
      },
  }
  if split_field:
    split_id = _uid()
    columns[split_id] = {
        "label": split_label or split_field,
        "dataType": "string",
        "operationType": "terms",
        "sourceField": split_field,
        "isBucketed": True,
        "params": {
            "size": 5,
            "orderBy": {"type": "column", "columnId": y_id},
            "orderDirection": "desc",
            "otherBucket": True,
            "missingBucket": False,
            "parentFormat": {"id": "terms"},
            "include": [],
            "exclude": [],
            "includeIsRegex": False,
            "excludeIsRegex": False,
        },
    }
    col_order.append(split_id)
    layer_cfg["splitAccessor"] = split_id

  col_order.append(y_id)
  vis = {
      "legend": {"isVisible": True, "position": "bottom", "layout": "list"},
      "valueLabels": "hide",
      "preferredSeriesType": series_type,
      "layers": [layer_cfg],
  }
  return _base_lens_panel(
      panel_id=panel_id,
      title=title,
      vis_type="lnsXY",
      layer_id=layer_id,
      data_view_id=data_view_id,
      columns=columns,
      column_order=col_order,
      visualization=vis,
      grid=grid,
  )


def build_histogram_panel(
    title: str,
    field: str,
    label: str,
    interval: float,
    data_view_id: str,
    grid: dict,
    split_field: str | None = None,
) -> tuple[dict, dict]:
  panel_id = _uid()
  layer_id = _uid()
  x_id = _uid()
  y_id = _uid()
  columns = {
      x_id: {
          "label": label,
          "dataType": "number",
          "operationType": "range",
          "sourceField": field,
          "isBucketed": True,
          "params": {
              "type": "histogram",
              "ranges": [{"from": 0, "to": 1, "label": ""}],
              "maxBars": "auto",
              "interval": interval,
          },
      },
      y_id: {
          "label": "Email Count",
          "dataType": "number",
          "operationType": "count",
          "isBucketed": False,
          "sourceField": "___records___",
          "params": {"emptyAsNull": True},
      },
  }
  col_order = [x_id]
  layer_cfg: dict = {
      "layerId": layer_id,
      "accessors": [y_id],
      "position": "top",
      "seriesType": "bar_stacked",
      "showGridlines": False,
      "layerType": "data",
      "xAccessor": x_id,
      "colorMapping": {
          "assignments": [],
          "specialAssignments": [
              {"rules": [{"type": "other"}], "color": {"type": "loop"}}
          ],
          "paletteId": "default",
          "colorMode": {"type": "categorical"},
      },
  }
  if split_field:
    split_id = _uid()
    columns[split_id] = {
        "label": "Disposition",
        "dataType": "string",
        "operationType": "terms",
        "sourceField": split_field,
        "isBucketed": True,
        "params": {
            "size": 5,
            "orderBy": {"type": "column", "columnId": y_id},
            "orderDirection": "desc",
            "otherBucket": True,
            "missingBucket": False,
            "parentFormat": {"id": "terms"},
            "include": [],
            "exclude": [],
            "includeIsRegex": False,
            "excludeIsRegex": False,
        },
    }
    col_order.append(split_id)
    layer_cfg["splitAccessor"] = split_id

  col_order.append(y_id)
  vis = {
      "legend": {"isVisible": True, "position": "bottom", "layout": "list"},
      "valueLabels": "hide",
      "preferredSeriesType": "bar_stacked",
      "layers": [layer_cfg],
  }
  return _base_lens_panel(
      panel_id=panel_id,
      title=title,
      vis_type="lnsXY",
      layer_id=layer_id,
      data_view_id=data_view_id,
      columns=columns,
      column_order=col_order,
      visualization=vis,
      grid=grid,
  )


def build_table_panel(
    title: str,
    data_view_id: str,
    grid: dict,
) -> tuple[dict, dict]:
  panel_id = _uid()
  layer_id = _uid()

  file_id = _uid()
  disp_id = _uid()
  prio_id = _uid()
  verdict_id = _uid()
  subj_id = _uid()
  risk_id = _uid()
  ml_id = _uid()

  def _terms_col(lbl: str, fld: str, sz: int = 100) -> dict:
    return {
        "label": lbl,
        "dataType": "string",
        "operationType": "terms",
        "sourceField": fld,
        "isBucketed": True,
        "params": {
            "size": sz,
            "orderBy": {"type": "column", "columnId": risk_id},
            "orderDirection": "desc",
            "otherBucket": False,
            "missingBucket": True,
            "parentFormat": {"id": "terms"},
            "include": [],
            "exclude": [],
            "includeIsRegex": False,
            "excludeIsRegex": False,
        },
    }

  columns = {
      file_id: _terms_col("Email File", "file.keyword", 120),
      disp_id: _terms_col("Disposition", "triage.disposition.keyword", 5),
      prio_id: _terms_col("Priority", "triage.priority.keyword", 5),
      verdict_id: _terms_col("LLM Verdict", "llm_triage.verdict.keyword", 10),
      subj_id: _terms_col("Subject", "subject.keyword", 1),
      risk_id: {
          "label": "Risk Score",
          "dataType": "number",
          "operationType": "max",
          "sourceField": "triage.risk_score",
          "isBucketed": False,
          "params": {"emptyAsNull": True},
      },
      ml_id: {
          "label": "ML Phishing Prob",
          "dataType": "number",
          "operationType": "max",
          "sourceField": "ml_scoring.phishing_probability",
          "isBucketed": False,
          "params": {
              "emptyAsNull": True,
              "format": {"id": "percent", "params": {"decimals": 1}},
          },
      },
  }
  col_order = [file_id, disp_id, prio_id, verdict_id, subj_id, risk_id, ml_id]
  vis = {
      "layerId": layer_id,
      "layerType": "data",
      "columns": [
          {"columnId": c, "isTransposed": False} for c in col_order
      ],
      "sorting": {"columnId": risk_id, "direction": "desc"},
      "pagination": {"size": 15},
  }
  return _base_lens_panel(
      panel_id=panel_id,
      title=title,
      vis_type="lnsDatatable",
      layer_id=layer_id,
      data_view_id=data_view_id,
      columns=columns,
      column_order=col_order,
      visualization=vis,
      grid=grid,
  )


def build_dashboard_payload(data_view_id: str) -> dict:
  items = [
      # Row 1: KPI Metrics (y=0, h=6)
      build_metric_panel(
          "Total Emails Triaged",
          "Total Emails",
          "count",
          "___records___",
          data_view_id,
          {"x": 0, "y": 0, "w": 12, "h": 6},
      ),
      build_metric_panel(
          "Confirmed Threats",
          "Confirmed Threats",
          "count",
          "___records___",
          data_view_id,
          {"x": 12, "y": 0, "w": 12, "h": 6},
          kql_filter='triage.disposition.keyword : "Confirmed threat"',
      ),
      build_metric_panel(
          "Needs Analyst Review",
          "Needs Review",
          "count",
          "___records___",
          data_view_id,
          {"x": 24, "y": 0, "w": 12, "h": 6},
          kql_filter='triage.disposition.keyword : "Needs analyst review"',
      ),
      build_metric_panel(
          "Average Risk Score",
          "Avg Risk Score",
          "average",
          "triage.risk_score",
          data_view_id,
          {"x": 36, "y": 0, "w": 12, "h": 6},
          number_format={"id": "number", "params": {"decimals": 1}},
      ),
      # Row 2: Disposition, LLM Verdicts, Rule Priority by Dataset (y=6, h=14)
      build_pie_panel(
          "Analyst Disposition",
          "triage.disposition.keyword",
          "Disposition",
          data_view_id,
          {"x": 0, "y": 6, "w": 16, "h": 14},
      ),
      build_pie_panel(
          "LLM Triage Verdicts",
          "llm_triage.verdict.keyword",
          "LLM Verdict",
          data_view_id,
          {"x": 16, "y": 6, "w": 16, "h": 14},
      ),
      build_bar_panel(
          "Rule Priority by Dataset",
          "triage.priority.keyword",
          "Priority",
          data_view_id,
          {"x": 32, "y": 6, "w": 16, "h": 14},
          split_field="dataset.keyword",
          split_label="Dataset",
      ),
      # Row 3: Rule Hits & Top Root Domains (y=20, h=15)
      build_bar_panel(
          "Top Triggered Detection Rules",
          "triage.rule_hits.keyword",
          "Rule Hit",
          data_view_id,
          {"x": 0, "y": 20, "w": 24, "h": 15},
          split_field="triage.priority.keyword",
          split_label="Priority",
          series_type="bar_horizontal_stacked",
          size=12,
      ),
      build_bar_panel(
          "Top Root Domains by Disposition",
          "root_domains.keyword",
          "Root Domain",
          data_view_id,
          {"x": 24, "y": 20, "w": 24, "h": 15},
          split_field="triage.disposition.keyword",
          split_label="Disposition",
          series_type="bar_horizontal_stacked",
          size=12,
      ),
      # Row 4: ML Probability Histogram & LLM Agreement (y=35, h=14)
      build_histogram_panel(
          "ML Phishing Probability Distribution",
          "ml_scoring.phishing_probability",
          "ML Phishing Probability",
          0.1,
          data_view_id,
          {"x": 0, "y": 35, "w": 24, "h": 14},
          split_field="triage.disposition.keyword",
      ),
      build_pie_panel(
          "LLM Triage Status",
          "llm_triage.status.keyword",
          "LLM Status",
          data_view_id,
          {"x": 24, "y": 35, "w": 24, "h": 14},
      ),
      # Row 5: Triage Queue Table (y=49, h=18)
      build_table_panel(
          "Phishing Triage Alert Queue (Sorted by Risk Score)",
          data_view_id,
          {"x": 0, "y": 49, "w": 48, "h": 18},
      ),
  ]

  panels = [p for p, _ in items]
  references = [r for _, r in items]

  return {
      "attributes": {
          "title": DASHBOARD_TITLE,
          "description": (
              "Automated SOC Phishing Triage dashboard covering rule risk scores, "
              "ML phishing probability, LLM verdicts, and analyst dispositions."
          ),
          "panelsJSON": json.dumps(panels),
          "optionsJSON": json.dumps(
              {
                  "useMargins": True,
                  "syncColors": False,
                  "syncCursor": True,
                  "syncTooltips": False,
                  "hidePanelTitles": False,
              }
          ),
          "timeRestore": False,
          "kibanaSavedObjectMeta": {
              "searchSourceJSON": json.dumps(
                  {"query": {"query": "", "language": "kuery"}, "filter": []}
              )
          },
      },
      "references": references,
  }


def main() -> None:
  data_view_id = ensure_data_view()
  print(f"Using Kibana data view ID: {data_view_id}")

  payload = build_dashboard_payload(data_view_id)
  saved = _request(
      "POST",
      f"/api/saved_objects/dashboard/{DASHBOARD_ID}?overwrite=true",
      payload,
  )
  dash_url = f"{KIBANA_URL}/app/dashboards#/view/{saved['id']}"
  print(f"Dashboard upserted: {saved['attributes']['title']}")
  print(f"Open in Kibana: {dash_url}")

  # Export NDJSON for version control / portability
  EXPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
  req = urllib.request.Request(
      f"{KIBANA_URL}/api/saved_objects/_export",
      data=json.dumps(
          {
              "objects": [{"type": "dashboard", "id": DASHBOARD_ID}],
              "includeReferencesDeep": True,
          }
      ).encode("utf-8"),
      headers=_headers(),
      method="POST",
  )
  with _OPENER.open(req, timeout=15) as resp:
    EXPORT_PATH.write_bytes(resp.read())
  print(f"Exported NDJSON to: {EXPORT_PATH}")


if __name__ == "__main__":
  main()
