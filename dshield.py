"""Fetches real attack data from the SANS Internet Storm Center (DShield).

Data: SANS Technology Institute, Internet Storm Center, https://isc.sans.edu

  * SSH honeypot daily file: real attacker IPs, and the usernames and
    passwords they tried
  * Web honeypot URL summary: real paths attackers requested

Rules we follow from the ISC: credit them, don't resell the data, and don't
download the same file more than once an hour (downloads are cached in
dshield_cache/ and reused for an hour).

If a download fails (no internet, blocked network), save the file from your
browser and pass it with --ssh-file / --url-file, or the script falls back to
a small built-in SAMPLE that is clearly marked as not real.

    python dshield.py      # check the download and see what was loaded
"""
import ipaddress
import re
import time
import urllib.request
from urllib.parse import unquote
from datetime import date, timedelta
from pathlib import Path

HERE = Path(__file__).parent
CACHE = HERE / "dshield_cache"
SSH_URL = "https://feeds.dshield.org/feeds/ssh_daily_{day}"
URLS_URL = "https://isc.sans.edu/feeds/urlsummary.txt"
USER_AGENT = "PETROV-hackathon-project/1.0 (student project; uses ISC feeds with attribution)"
ONE_HOUR = 3600
CREDIT = "SANS Technology Institute, Internet Storm Center, https://isc.sans.edu"

# Fallback only: common, widely published honeypot patterns, NOT downloaded data
SAMPLE_SSH = [("203.0.113.45", "root", "123456"), ("203.0.113.45", "root", "admin"), ("198.51.100.17", "admin", "admin"),
              ("198.51.100.17", "pi", "raspberry"), ("192.0.2.88", "ubuntu", "ubuntu"), ("192.0.2.88", "oracle", "oracle"),
              ("203.0.113.9", "test", "test123"), ("203.0.113.9", "user", "password"), ("198.51.100.200", "root", "toor")]
SAMPLE_URLS = ["/wp-login.php", "/.env", "/cgi-bin/luci/;stok=/locale", "/boaform/admin/formLogin",
               "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/.git/config", "/actuator/health", "/HNAP1/",
               "/owa/auth/logon.aspx"]


SSH_MAX_BYTES = 25 * 1024 * 1024    # the daily SSH file is ~100 MB; the first 25 MB is ~400k attempts


def _download(url, name, max_bytes, refresh_after=ONE_HOUR):
    """Download at most max_bytes (cut at the last full line), and no more than once an hour.
    refresh_after=None keeps a cached copy forever (a finished day's file doesn't change)."""
    CACHE.mkdir(exist_ok=True)
    _prune_cache()
    path = CACHE / name
    if path.exists() and (refresh_after is None or time.time() - path.stat().st_mtime < refresh_after):
        return path
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=15) as response:
        data = response.read(max_bytes)
    if len(data) >= max_bytes:
        data = data[:data.rfind(b"\n") + 1]   # drop the half line at the cut
    partial = path.with_suffix(".part")      # so an interrupted write is never mistaken for a full file
    partial.write_bytes(data)
    partial.replace(path)
    return path


def _prune_cache(keep_days=3):
    """The daily SSH files are ~100 MB each: delete ones older than a few days."""
    cutoff = time.time() - keep_days * 86400
    for old in CACHE.glob("ssh_daily_*.txt"):
        if old.stat().st_mtime < cutoff:
            old.unlink(missing_ok=True)


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _is_public(ip):
    a = ipaddress.ip_address(ip)
    return not (a.is_private or a.is_loopback or a.is_reserved or a.is_multicast)


MAX_SSH_ROWS = 30000   # plenty for one simulated day; the full daily file has millions of rows


def parse_ssh(path, max_rows=MAX_SSH_ROWS):
    """Read (ip, username, password) rows.

    The DShield daily file is tab separated: date, time, source IP as a 32-bit number
    (e.g. 2898024745), URL-encoded username, URL-encoded password. Rather than read all of
    it, we keep every attempt from a sample of attacker IPs (picked by IP number, so each
    attacker's full run of guesses stays together) until max_rows is reached.
    Lines in other layouts (a file you saved yourself) go through a slower generic parser."""
    est_lines = max(1, Path(path).stat().st_size // 60)
    every = max(1, est_lines // max_rows)    # keep IPs whose number % every == 0
    rows = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if len(rows) >= max_rows:
                break
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) == 5 and parts[2].isdigit():           # the real DShield layout
                number = int(parts[2])
                if number % every or number > 0xFFFFFFFF:
                    continue
                ip = str(ipaddress.IPv4Address(number))
                user, password = unquote(parts[3])[:32], unquote(parts[4])[:32]
                if user and _is_public(ip):
                    rows.append((ip, user, password))
                continue
            row = _parse_generic_ssh_line(line.strip())
            if row:
                rows.append(row)
    return rows


def _parse_generic_ssh_line(line):
    """Any other layout: tab, comma or space separated, any column order, dotted IPs."""
    fields = [x.strip().strip('"') for x in re.split(r"\t|,", line)]
    if len(fields) < 3:
        fields = line.split()
    ips = [x for x in fields if _is_ip(x)]
    words = [unquote(x) for x in fields if x and not _is_ip(x) and not re.fullmatch(r"\d{4}-\d\d-\d\d.*|\d+", x)]
    if ips and len(words) >= 2 and _is_public(ips[0]):
        return ips[0], words[0][:32], words[1][:32]
    return None


URL_SLICES, URL_SLICE_BYTES = 8, 256 * 1024
ONE_DAY = 24 * ONE_HOUR


def _download_slices(url, name, refresh_after=ONE_DAY):
    """urlsummary.txt is ~1.8 GB, sorted alphabetically, starting with years of binary junk.
    Instead of downloading it, fetch a few small byte ranges spread across the file
    (8 x 256 KB) and keep only the whole lines from each. Cached for a day: the ISC
    rebuilds this file once a day."""
    CACHE.mkdir(exist_ok=True)
    path = CACHE / name
    if path.exists() and time.time() - path.stat().st_mtime < refresh_after:
        return path

    def get_range(start, end, tries=3):
        """The server sometimes ignores Range and starts sending the whole 1.8 GB: we never read
        that response, just close it and try again."""
        headers = {"User-Agent": USER_AGENT, "Range": f"bytes={start}-{end}"}
        for _ in range(tries):
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=15) as response:
                if response.status == 206:
                    return response.read(end - start + 1), response.headers.get("Content-Range", "")
            time.sleep(1)
        return None, None

    _, content_range = get_range(0, 0)      # "bytes 0-0/1829927851" tells us the file size
    if not content_range or "/" not in content_range:
        raise OSError("URL feed server doesn't support partial downloads")
    size = int(content_range.rsplit("/", 1)[1])
    lines = []
    for i in range(1, URL_SLICES + 1):
        start = size * i // (URL_SLICES + 1)
        try:
            data, _ = get_range(start, start + URL_SLICE_BYTES - 1)
        except OSError:
            continue
        if data:
            lines.extend(data.split(b"\n")[1:-1])     # first and last lines are cut in half
    if not lines:
        raise OSError("no part of the URL feed could be downloaded")
    partial = path.with_suffix(".part")
    partial.write_bytes(b"\n".join(lines) + b"\n")
    partial.replace(path)
    return path


def parse_urls(path, min_count=20, limit=500):
    """Read URL paths attackers requested, most-requested first.

    The DShield urlsummary layout is: url, first seen, last seen, count (tab separated). We keep
    clean, printable paths seen at least min_count times; one-off hits are mostly junk.
    Lines in other layouts (a file you saved yourself) are read by any field that looks like a path."""
    counted, others = {}, []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line.strip() or line.startswith("#"):
                continue
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) == 4 and parts[3].isdigit():          # the real DShield layout
                url, count = parts[0], int(parts[3])
                if count >= min_count and re.fullmatch(r"/[!-~]{1,119}", url) and "%%" not in url:
                    counted[url] = max(count, counted.get(url, 0))
                continue
            line = line.strip()
            for field in re.split(r"\t|\s{2,}", line):
                field = field.strip()
                if field.startswith("/") or field.startswith("http"):
                    path_only = re.sub(r"^https?://[^/]+", "", field) or "/"
                    if 1 < len(path_only) <= 120 and "\x00" not in path_only:
                        others.append(path_only)
                    break
    ranked = sorted(counted, key=counted.get, reverse=True)
    return list(dict.fromkeys(ranked + others))[:limit]


def load(ssh_file=None, url_file=None, quiet=False):
    """Returns {"ssh": [(ip, user, password)], "urls": [path], "source": text}."""
    notes, ssh, urls = [], [], []
    try:
        if not ssh_file:
            for back in (1, 2, 3):        # yesterday's file may not be published yet
                day = (date.today() - timedelta(days=back)).isoformat()
                try:
                    ssh_file = _download(SSH_URL.format(day=day), f"ssh_daily_{day}.txt", SSH_MAX_BYTES,
                                         refresh_after=None)
                    break
                except Exception:
                    ssh_file = None
        if ssh_file:
            ssh = parse_ssh(ssh_file)
            notes.append(f"{len(ssh)} SSH attempts from {len({r[0] for r in ssh})} real attacker IPs ({Path(ssh_file).name})")
    except Exception as error:
        notes.append(f"SSH feed failed: {error}")
    try:
        url_file = url_file or _download_slices(URLS_URL, "urlsummary_slices.txt")
        urls = parse_urls(url_file)
        notes.append(f"{len(urls)} real web-attack paths ({Path(url_file).name})")
    except Exception as error:
        notes.append(f"URL feed failed: {error}")

    source = f"DShield (real data). Credit: {CREDIT}"
    if len(ssh) < 5:
        ssh = SAMPLE_SSH
        source = "SAMPLE data (DShield download failed or empty): not real attacks"
        notes.append("using built-in SAMPLE SSH data")
    if len(urls) < 5:
        urls = SAMPLE_URLS
        notes.append("using built-in SAMPLE web paths")
    if not quiet:
        print("DShield:", "; ".join(notes))
    return {"ssh": ssh, "urls": urls, "source": source}


MIN_REAL_SCORE = 15


def prune_weak_real_stories(min_score=MIN_REAL_SCORE):
    
    import json
    import pandas as pd

    files = {name: HERE / name for name in ("alerts.csv", "groups.csv", "scored.csv", "answer_key.json")}
    if not all(f.exists() for f in files.values()):
        return 0
    # read as text so the files are written back exactly as the other scripts wrote them
    alerts = pd.read_csv(files["alerts.csv"], dtype=str, keep_default_na=False)
    groups = pd.read_csv(files["groups.csv"], dtype=str, keep_default_na=False)
    scored = pd.read_csv(files["scored.csv"], dtype=str, keep_default_na=False)
    attack_ids = {a for attack in json.loads(files["answer_key.json"].read_text()).get("attacks", [])
                  for a in attack["alert_ids"]}
    times = pd.to_datetime(alerts["time"])
    real = ~alerts["src_ip"].str.startswith("10.") & (alerts["src_ip"] != "")

    drop_groups, drop_alerts = set(), pd.Series(False, index=alerts.index)
    for row in scored.itertuples():
        if int(row.score) >= min_score:
            continue
        # group.py doesn't record membership: same host inside the story's window (exact, windows don't overlap)
        mask = (alerts["host"] == row.host) & times.between(pd.Timestamp(row.start_time), pd.Timestamp(row.end_time))
        if mask.any() and real[mask].any() and not set(alerts.loc[mask, "alert_id"]) & attack_ids:
            drop_groups.add(row.group_id)
            drop_alerts |= mask
    if drop_groups:
        alerts[~drop_alerts].to_csv(files["alerts.csv"], index=False)
        groups[~groups["group_id"].isin(drop_groups)].to_csv(files["groups.csv"], index=False)
        scored[~scored["group_id"].isin(drop_groups)].to_csv(files["scored.csv"], index=False)
    return len(drop_groups)


if __name__ == "__main__":
    import sys
    if "--prune" in sys.argv:    # used by the dashboard after a DShield run
        prune_weak_real_stories()
        sys.exit()
    data = load()
    print(data["source"])
    print("Example SSH attempts:", data["ssh"][:5])
    print("Example web paths:", data["urls"][:5])
