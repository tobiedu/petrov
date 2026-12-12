from pathlib import Path

import pandas as pd

HERE = Path(__file__).parent
INPUT_FILE = HERE / "alerts.csv"    # made by make_data.py
OUTPUT_FILE = HERE / "groups.csv"   # used by scorer.py and the dashboard

# An hour or more with no alerts from a host starts a new entry for that host
GAP = pd.Timedelta(hours=1)


def group_alerts():
    """Turn alerts.csv into one 'story' per burst of activity on a host and save groups.csv."""
    alerts = pd.read_csv(INPUT_FILE, parse_dates=["time"])
    alerts = alerts.sort_values("time", kind="stable")

    machine_dict = {}
    # host -> key of that host's current entry in machine_dict
    current_key = {}
    # host -> how many entries that host has so far
    entry_count = {}

    for _, row in alerts.iterrows():
        host = row["host"]

        if host in current_key:
            key = current_key[host]
            last_time = machine_dict[key][-1]["time"]
            if row["time"] - last_time < GAP:
                machine_dict[key].append(row)
                continue

        # first alert from this host, or an hour or more since its last one
        entry_count[host] = entry_count.get(host, 0) + 1
        key = f"{host}_{entry_count[host]}"
        current_key[host] = key
        machine_dict[key] = [row]

    # one summary row per story
    summary_rows = []
    for group_id, rows in enumerate(machine_dict.values(), start=1):
        story = pd.DataFrame(rows)
        summary_rows.append({
            "group_id": group_id,
            "host": story["host"].iloc[0],
            "start_time": story["time"].min(),
            "end_time": story["time"].max(),
            "duration_min": (story["time"].max() - story["time"].min()).total_seconds() / 60,
            "alert_count": len(story),
            "alert_types": " -> ".join(story["alert_type"]),
            "mitre_tactics": " -> ".join(dict.fromkeys(story["mitre_tactic"])),
            "users": ", ".join(story["user"].unique()),
            "max_severity": story["severity"].max(),
        })

    groups = pd.DataFrame(summary_rows)
    groups.to_csv(OUTPUT_FILE, index=False)
    print(f"Grouped {len(alerts)} alerts into {len(groups)} stories -> {OUTPUT_FILE.name}")
    return groups


if __name__ == "__main__":
    group_alerts()
