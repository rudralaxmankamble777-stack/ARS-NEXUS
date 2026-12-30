import json
from datetime import datetime, timezone

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

import api_client
from api_client import API_BASE_URL, BackendError

st.set_page_config(
    page_title="Ars Nexus | LotL Correlator",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown("""
<style>
    .stApp, [data-testid="stAppViewContainer"] {background: #0b1220;}
    [data-testid="stSidebar"] {background: #0f172a; border-right: 1px solid #1e293b;}
    [data-testid="stMetric"] {
        background: #111c2f; border: 1px solid #263750;
        padding: 16px; border-radius: 12px;
    }
    .hero {
        padding: 24px 28px; border-radius: 16px;
        background: linear-gradient(125deg, #0f2544, #0d3a4a 60%, #114b54);
        border: 1px solid #2d5c73; margin-bottom: 18px;
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.28);
    }
    .hero h1 {margin: 0 0 4px 0; letter-spacing: 0.04em; color: #f1f5f9;}
    .hero h3 {margin: 0 0 8px 0; color: #38bdf8; font-weight: 500;}
    .muted {color: #a9b8ca; margin: 0;}
    div[data-testid="stExpander"] {
        background: #111c2f; border: 1px solid #263750; border-radius: 10px;
    }
    .badge {
        display: inline-block; padding: 3px 10px; border-radius: 999px;
        font-size: 0.78rem; font-weight: 600; letter-spacing: 0.03em;
        margin-bottom: 8px; background: rgba(56, 189, 248, 0.14);
        color: #7dd3fc; border: 1px solid rgba(56, 189, 248, 0.35);
    }
    .status-pill {
        display: inline-block; padding: 4px 10px; border-radius: 999px;
        font-size: 0.8rem; font-weight: 600; margin-bottom: 6px;
    }
    .status-online {
        background: rgba(34, 197, 94, 0.16); color: #86efac;
        border: 1px solid rgba(34, 197, 94, 0.4);
    }
    .status-offline {
        background: rgba(239, 68, 68, 0.16); color: #fca5a5;
        border: 1px solid rgba(239, 68, 68, 0.4);
    }
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="hero">
  <span class="badge">PS-11 · DIGITAL FORENSICS</span>
  <h1>🛡️ ARS NEXUS</h1>
  <h3>LotL Memory–Disk Correlator</h3>
  <p class="muted">Explainable correlation across volatile memory and persistent disk evidence</p>
</div>
""", unsafe_allow_html=True)

st.info(
    "Safe prototype: this application analyzes normalized JSON evidence via the FastAPI backend. "
    "It does not execute commands, launch samples, or modify evidence files."
)

# Check live backend health before loading workspace data.
health = None
backend_error = None
try:
    health = api_client.check_health()
except BackendError as exc:
    backend_error = str(exc)

with st.sidebar:
    st.header("Backend connection")
    if health:
        st.markdown(
            f'<span class="status-pill status-online">● Connected · {health["database"].upper()}</span>',
            unsafe_allow_html=True,
        )
        st.caption(f"API: `{API_BASE_URL}` · Saved cases: **{health['saved_cases']}**")
        st.markdown(f"[Open interactive API docs (`/docs`)]({API_BASE_URL}/docs)")
    else:
        st.markdown(
            '<span class="status-pill status-offline">● Backend Offline</span>',
            unsafe_allow_html=True,
        )
        st.caption(f"Tried `{API_BASE_URL}`")

    st.divider()
    st.header("Evidence workspace")
    source = st.radio(
        "Choose evidence source",
        ["Built-in demo", "Upload JSON", "Saved cases (DB)"],
    )

    evidence = None
    result = None
    evidence_hash = None
    source_label = "Built-in demo"
    active_case_id = None

    if health is not None:
        if source == "Built-in demo":
            try:
                scenarios = api_client.list_scenarios()
                label_to_id = {s["label"]: s["id"] for s in scenarios}
                selected_label = st.selectbox("Scenario", list(label_to_id.keys()))
                scenario_data = api_client.get_scenario(label_to_id[selected_label])
                evidence = scenario_data["evidence"]
                result = scenario_data["result"]
                evidence_hash = scenario_data["evidence_sha256"]
                source_label = f"Demo: {selected_label}"
            except BackendError as exc:
                st.error(f"Could not load scenario from backend: {exc}")

        elif source == "Upload JSON":
            upload = st.file_uploader("Upload normalized evidence", type=["json"])
            if upload is not None:
                try:
                    analyzed = api_client.upload_and_analyze(upload.name, upload.getvalue())
                    evidence = analyzed["evidence"]
                    result = analyzed["result"]
                    evidence_hash = analyzed["evidence_sha256"]
                    source_label = f"Upload: {analyzed['filename']}"
                except BackendError as exc:
                    st.error(f"Backend rejected evidence file: {exc}")

        else:
            try:
                saved_cases = api_client.list_cases()
            except BackendError as exc:
                saved_cases = []
                st.error(f"Could not list saved cases: {exc}")

            if saved_cases:
                case_options = {
                    f"#{c['id']} · {c['case_name']} ({c['score']}/100 {c['severity']})": c["id"]
                    for c in saved_cases
                }
                chosen = st.selectbox("Saved investigation", list(case_options.keys()))
                try:
                    case_detail = api_client.get_case(case_options[chosen])
                    evidence = case_detail["evidence"]
                    result = case_detail["result"]
                    evidence_hash = case_detail["evidence_sha256"]
                    source_label = case_detail["source_label"]
                    active_case_id = case_detail["id"]
                except BackendError as exc:
                    st.error(f"Could not load saved case: {exc}")
            else:
                st.info("No saved cases in the database yet. Save one from the Timeline & report tab.")

    st.divider()
    st.caption("Prototype thresholds")
    st.write("HIGH: 70–100")
    st.write("MEDIUM: 40–69")
    st.write("LOW: 0–39")
    st.caption("Scoring weights are experimental and require validation.")

if health is None:
    st.error(
        f"Cannot connect to the Ars Nexus backend API at `{API_BASE_URL}`.\n\n"
        f"**Details:** {backend_error}\n\n"
        "Start the backend server in PowerShell:\n"
        "```powershell\n"
        ".\\.venv\\Scripts\\uvicorn.exe backend:app --host 127.0.0.1 --port 8000\n"
        "```"
    )
    st.stop()

if evidence is None or result is None:
    st.warning("Select a built-in scenario, upload a valid JSON evidence file, or pick a saved case.")
    st.stop()

score = result["score"]
severity = result["severity"]

m1, m2, m3, m4 = st.columns(4)
m1.metric("Threat score", f"{score}/100")
m2.metric("Severity", severity)
m3.metric("Processes", result["process_count"])
m4.metric("Disk artifacts", result["disk_artifact_count"])

tabs = st.tabs([
    "Overview", "Memory analysis", "Disk analysis",
    "Correlation alerts", "Timeline & report", "Case history (DB)", "Input format"
])

with tabs[0]:
    st.subheader("Investigation overview")
    col_a, col_b = st.columns([1.35, 1])
    with col_a:
        if result["alerts"]:
            chart_data = pd.DataFrame([
                {
                    "Detection": f"{a['rule_id']} · {a['title']}",
                    "Points": a["points"],
                    "Rule": a["rule_id"],
                }
                for a in result["alerts"]
            ])
            fig = px.bar(
                chart_data,
                x="Points",
                y="Detection",
                orientation="h",
                color="Rule",
                title="Explainable risk contribution",
                text="Points",
                color_discrete_map={
                    "R1": "#f97316",
                    "R2": "#ef4444",
                    "R3": "#38bdf8",
                    "R4": "#a855f7",
                    "R5": "#eab308",
                },
            )
            fig.update_traces(textposition="outside", cliponaxis=False)
            fig.update_layout(
                paper_bgcolor="rgba(0,0,0,0)",
                plot_bgcolor="rgba(0,0,0,0)",
                font_color="#e5edf7",
                yaxis={"categoryorder": "total ascending", "title": ""},
                xaxis={"title": "Risk points", "gridcolor": "rgba(148,163,184,0.18)"},
                showlegend=False,
                margin=dict(l=10, r=36, t=48, b=24),
                height=max(260, 72 * len(result["alerts"]) + 90),
            )
            st.plotly_chart(fig, width="stretch")
        else:
            st.success("No configured correlation rules matched.")
    with col_b:
        st.markdown("#### Analyst assessment")
        gauge_color = "#ef4444" if severity == "HIGH" else "#f59e0b" if severity == "MEDIUM" else "#22c55e"
        gauge = go.Figure(go.Indicator(
            mode="gauge+number",
            value=score,
            number={"suffix": "/100", "font": {"color": "#f1f5f9", "size": 34}},
            gauge={
                "axis": {"range": [0, 100], "tickcolor": "#94a3b8"},
                "bar": {"color": gauge_color},
                "bgcolor": "#111c2f",
                "bordercolor": "#263750",
                "steps": [
                    {"range": [0, 40], "color": "rgba(34, 197, 94, 0.16)"},
                    {"range": [40, 70], "color": "rgba(245, 158, 11, 0.16)"},
                    {"range": [70, 100], "color": "rgba(239, 68, 68, 0.18)"},
                ],
            },
        ))
        gauge.update_layout(
            paper_bgcolor="rgba(0,0,0,0)",
            font_color="#e5edf7",
            height=210,
            margin=dict(l=20, r=20, t=20, b=10),
        )
        st.plotly_chart(gauge, width="stretch")
        if severity == "HIGH":
            st.error("HIGH — prioritize analyst review.")
        elif severity == "MEDIUM":
            st.warning("MEDIUM — investigate linked evidence.")
        else:
            st.success("LOW — no high-scoring combination detected.")
        st.write(f"Raw score before cap: **{result['raw_score']}**")
        st.write(f"Displayed score: **{score}**")
        st.write(f"Correlation rules triggered: **{len(result['alerts'])}**")
        if active_case_id is not None:
            st.caption(f"Loaded from DB · Case **#{active_case_id}**")
        st.caption(f"Evidence SHA-256: `{evidence_hash}`")
    st.markdown("#### How to interpret")
    st.write(
        "A score is a triage aid, not proof of compromise. Review each linked memory "
        "and disk artifact before making containment or attribution decisions."
    )

with tabs[1]:
    st.subheader("Volatile memory evidence")
    processes = evidence["memory"]["processes"]
    if processes:
        df = pd.DataFrame(processes)
        cols = [c for c in ["pid", "ppid", "name", "path", "command_line", "user", "timestamp"] if c in df.columns]
        st.dataframe(df[cols], width="stretch", hide_index=True)
    else:
        st.info("No process records in this evidence set.")
    st.markdown("#### Network connections")
    network = evidence["memory"]["network"]
    if network:
        st.dataframe(pd.DataFrame(network), width="stretch", hide_index=True)
    else:
        st.info("No network records supplied.")
    st.markdown("#### Unbacked / injected-region findings")
    regions = evidence["memory"]["injected_regions"]
    if regions:
        st.dataframe(pd.DataFrame(regions), width="stretch", hide_index=True)
    else:
        st.info("No explicit unbacked-memory findings supplied.")

with tabs[2]:
    st.subheader("Persistent disk evidence")
    for key, label in [
        ("prefetch", "Prefetch"), ("scheduled_tasks", "Scheduled tasks"),
        ("registry_run_keys", "Registry Run keys"), ("amcache", "Amcache"),
        ("event_logs", "Event logs"),
    ]:
        st.markdown(f"#### {label}")
        records = evidence["disk"][key]
        if records:
            st.dataframe(pd.DataFrame(records), width="stretch", hide_index=True)
        else:
            st.caption("No records supplied.")

with tabs[3]:
    st.subheader("Correlation findings")
    if not result["alerts"]:
        st.success("No alerts generated by the current rules.")
    for idx, alert in enumerate(result["alerts"], start=1):
        title = f"{idx}. {alert['rule_id']} · {alert['title']} · +{alert['points']} points"
        with st.expander(title, expanded=True):
            st.write(alert["reason"])
            st.markdown("**Supporting evidence**")
            for item in alert["evidence"]:
                st.markdown(f"- {item}")
            st.caption("Analyst review required; this rule is heuristic.")

with tabs[4]:
    st.subheader("Correlated forensic timeline")
    rows = []
    for p in evidence["memory"]["processes"]:
        rows.append({
            "timestamp": p.get("timestamp"), "source": "Memory process",
            "event": f"{p.get('name', 'process')} · PID {p.get('pid', '?')}",
        })
    for n in evidence["memory"]["network"]:
        rows.append({
            "timestamp": n.get("timestamp"), "source": "Memory network",
            "event": f"{n.get('remote_ip', '?')}:{n.get('remote_port', '?')} · PID {n.get('pid', '?')}",
        })
    for key in ["prefetch", "scheduled_tasks", "registry_run_keys", "amcache", "event_logs"]:
        for item in evidence["disk"][key]:
            label = (
                item.get("name")
                or item.get("task_name")
                or item.get("key")
                or item.get("executable")
                or item.get("command")
                or str(item)
            )
            rows.append({
                "timestamp": item.get("timestamp"), "source": key.replace("_", " ").title(),
                "event": str(label),
            })
    if rows:
        timeline = pd.DataFrame(rows)
        timeline["timestamp"] = pd.to_datetime(timeline["timestamp"], errors="coerce", utc=True)
        timeline = timeline.sort_values("timestamp", na_position="last")
        st.dataframe(timeline, width="stretch", hide_index=True)
    else:
        st.info("No timeline events available.")

    st.divider()
    st.markdown("#### Save investigation to backend database")
    with st.form("save_case_form", clear_on_submit=False):
        default_name = str(evidence.get("case_name", "unnamed"))
        case_name = st.text_input("Case name", value=default_name)
        notes = st.text_area("Analyst notes (optional)", placeholder="Initial triage notes...")
        submitted = st.form_submit_button("💾 Save case to SQLite backend")
        if submitted:
            try:
                saved = api_client.save_case(
                    case_name=case_name,
                    source_label=source_label,
                    evidence_sha256=evidence_hash,
                    notes=notes,
                    evidence=evidence,
                )
                st.success(f"Saved case **#{saved['id']}** (`{saved['case_name']}`) to the backend database.")
                st.rerun()
            except BackendError as exc:
                st.error(f"Could not save case: {exc}")

    report = {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "case_name": evidence.get("case_name", "unnamed"),
        "evidence_sha256": evidence_hash,
        "summary": {
            "score": result["score"], "raw_score": result["raw_score"],
            "severity": result["severity"], "process_count": result["process_count"],
            "disk_artifact_count": result["disk_artifact_count"],
        },
        "alerts": result["alerts"],
    }
    st.download_button(
        "⬇ Download investigation report (JSON)",
        data=json.dumps(report, indent=2),
        file_name="ars_nexus_investigation_report.json",
        mime="application/json",
    )

with tabs[5]:
    st.subheader("Saved investigation history (SQLite)")
    try:
        all_cases = api_client.list_cases()
    except BackendError as exc:
        all_cases = []
        st.error(f"Could not fetch cases from backend: {exc}")

    if not all_cases:
        st.info("No investigations saved yet. Use the **Timeline & report** tab to save the current case.")
    else:
        history_df = pd.DataFrame(all_cases)[[
            "id", "case_name", "score", "severity",
            "alert_count", "source_label", "created_at_utc", "notes"
        ]]
        st.dataframe(history_df, width="stretch", hide_index=True)

        st.markdown("#### Manage saved case")
        manage_options = {
            f"#{c['id']} · {c['case_name']} ({c['score']}/100 {c['severity']})": c["id"]
            for c in all_cases
        }
        selected_manage = st.selectbox("Select case", list(manage_options.keys()), key="manage_case_select")
        selected_id = manage_options[selected_manage]
        c1, c2 = st.columns(2)
        with c1:
            try:
                backend_report = api_client.get_case_report(selected_id)
                st.download_button(
                    "⬇ Download report from backend API",
                    data=json.dumps(backend_report, indent=2),
                    file_name=f"ars_nexus_case_{selected_id}_report.json",
                    mime="application/json",
                    key=f"dl_case_{selected_id}",
                )
            except BackendError as exc:
                st.error(f"Could not fetch report: {exc}")
        with c2:
            if st.button("🗑 Delete selected case", key=f"del_case_{selected_id}"):
                try:
                    api_client.delete_case(selected_id)
                    st.success(f"Deleted case #{selected_id}.")
                    st.rerun()
                except BackendError as exc:
                    st.error(f"Could not delete case: {exc}")

with tabs[6]:
    st.subheader("Normalized JSON input format")
    st.write("Upload one JSON object with `memory` and `disk` sections.")
    st.code(json.dumps({
        "case_name": "example",
        "memory": {
            "processes": [{
                "pid": 123, "ppid": 100, "name": "powershell.exe",
                "path": "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe",
                "command_line": "powershell.exe -NoProfile",
                "user": "analyst", "timestamp": "2026-10-09T10:00:00Z"
            }],
            "network": [{"pid": 123, "remote_ip": "203.0.113.5",
                         "remote_port": 443, "timestamp": "2026-10-09T10:01:00Z"}],
            "injected_regions": []
        },
        "disk": {
            "prefetch": [], "scheduled_tasks": [],
            "registry_run_keys": [], "amcache": [], "event_logs": []
        }
    }, indent=2), language="json")

st.divider()
st.caption(f"Ars Nexus · INCODE IMPULSE 2026 · Connected to FastAPI backend ({API_BASE_URL})")
