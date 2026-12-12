from pathlib import Path

import pandas as pd

#  Files
HERE = Path(__file__).parent
INPUT_FILE = HERE / "groups.csv"         # made by group.py
OUTPUT_FILE = HERE / "scored.csv"        # used by the dashboard
DECISIONS_FILE = HERE / "decisions.csv"  # made by the dashboard (may not exist yet)

#  Points (change these to tune the ranking)
severity_points = {1: 0, 2: 1, 3: 3, 4: 4, 5: 5}
# Alert types that make_data.py only uses for attacks (or for decoys that look like attacks)
dangerous_alerts = {
    # getting in
    "phishing_link_clicked": 5, "malicious_attachment_opened": 5,
    "vpn_login_impossible_travel": 6, "rdp_bruteforce_success": 8,
    # getting in from the internet (only with --dshield: a real attacker's guess or exploit works)
    "ssh_login_success": 8, "web_exploit_succeeded": 8,
    # running code
    "office_spawned_shell": 6, "unsigned_binary_executed": 5, "encoded_powershell": 6,
    # staying in
    "new_admin_account": 10, "run_key_added": 6, "new_service_installed": 6,
    # gaining power
    "uac_bypass": 7, "token_impersonation": 7,
    # stealing passwords
    "lsass_memory_read": 8, "kerberoast_burst": 8,
    # looking around
    "ad_enumeration": 4, "share_enumeration": 4,
    # moving to other machines
    "admin_share_login": 8, "remote_service_exec": 8, "internal_rdp_login": 6,
    # talking to the attacker
    "beaconing_detected": 7, "dns_tunnelling": 7,
    # stealing data / damage
    "large_upload": 10, "cloud_sync_unusual": 6, "encrypted_archive_created": 5,
    "shadow_copies_deleted": 10, "mass_file_encryption": 10,
    # everyday alert, but sometimes used to hide an attack step
    "suspicious_powershell": 2,
}
chain_points = 10         # 3 or more different dangerous alert types in one story
night_points = 5          # between 10 PM and 6 AM
busy_points = 3           # 5 or more alerts
false_alarm_penalty = 5   # analysts said false alarm 3+ times


def load_false_alarm_counts():
    """How many times analysts called each alert type a false alarm."""
    if not DECISIONS_FILE.exists():
        return {}
    decisions = pd.read_csv(DECISIONS_FILE)
    if decisions.empty or "verdict" not in decisions:
        return {}
    false_alarms = decisions[decisions["verdict"] == "false_alarm"]
    return false_alarms["alert_type"].value_counts().to_dict()


def score_row(row, fa_counts):
    score = 0
    reasons = []
    types = str(row["alert_types"]).split(" -> ")
    unique_types = list(dict.fromkeys(types))

    # 1. How severe is the worst alert?
    sev = int(row["max_severity"])
    points = severity_points.get(sev, 0)
    if points > 0:
        score += points
        reasons.append(f"+{points} severity {sev}")

    # 2. Any dangerous alert types? (each type counts once per story)
    dangerous_seen = [t for t in unique_types if t in dangerous_alerts]
    for t in dangerous_seen:
        score += dangerous_alerts[t]
        reasons.append(f"+{dangerous_alerts[t]} {t}")

    # 3. Several different dangerous steps looks like an attack chain
    if len(dangerous_seen) >= 3:
        score += chain_points
        reasons.append(f"+{chain_points} several different attack steps")

    # 4. Did it happen at night?
    hour = pd.to_datetime(row["start_time"]).hour
    if hour >= 22 or hour < 6:
        score += night_points
        reasons.append(f"+{night_points} happened at night")

    # 5. Lots of alerts in one group?
    if row["alert_count"] >= 5:
        score += busy_points
        reasons.append(f"+{busy_points} lots of alerts")

    # 6. Learn from analysts
    for t in unique_types:
        if fa_counts.get(t, 0) >= 3:
            score -= false_alarm_penalty
            reasons.append(f"-{false_alarm_penalty} analysts often call {t} a false alarm")

    return score, " | ".join(reasons)


def score_groups(verbose=True):
    """Score every story in groups.csv and save scored.csv, highest score first."""
    fa_counts = load_false_alarm_counts()
    groups = pd.read_csv(INPUT_FILE)

    results = [score_row(row, fa_counts) for _, row in groups.iterrows()]
    groups["score"] = [score for score, _ in results]
    groups["reasons"] = [reasons for _, reasons in results]
    groups = groups.sort_values("score", ascending=False, kind="stable")
    groups.to_csv(OUTPUT_FILE, index=False)

    if verbose:
        print(f"Scored {len(groups)} stories -> {OUTPUT_FILE.name}. Top 5:")
        print(groups[["group_id", "host", "score"]].head(5).to_string(index=False))
    return groups


if __name__ == "__main__":
    score_groups()
