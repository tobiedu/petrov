# Alert Sorter: file contract (paste into the team chat)

All files are CSV in the same folder as app.py. Times are ISO format, e.g. 2026-12-12 02:13:00.

| File | Written by | Columns |
|---|---|---|
| alerts.csv | make_data.py | alert_id, time, host, user, alert_type, severity (low/medium/high) |
| alerts_grouped.csv | group.py | same as alerts.csv **plus group_id** |
| groups.csv | group.py | group_id, host, start, end, n_alerts, alert_types (joined with `;`) |
| scores.csv | score.py | group_id, score, reasons (joined with `\|`, each like `+10: new admin account`) |
| decisions.csv | app.py | decided_at, group_id, alert_type, decision (real_threat / false_alarm), note |

Notes
- Alert Maker: use about 7 hosts over a 6-hour evening window, then put the attack at around 02:00 on one laptop. With 60 hosts over 24 hours, 1,000 alerts only collapse to about 590 groups and the "40 stories" line fails.
- Grouper: alerts_grouped.csv is required. Without group_id on each alert the dashboard can't show the evidence.
- Scorer: score.py must run with no arguments (`python score.py`) and overwrite scores.csv. The dashboard re-runs it after every click. Never let the false-alarm penalty cancel the admin-account rule, or one careless click will bury the real attack.
