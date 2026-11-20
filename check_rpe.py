import json
import os
import re
import urllib.request
from datetime import datetime, timezone, timedelta

JST = timezone(timedelta(hours=9))
NOW = datetime.now(JST)
YEAR_MONTH = NOW.strftime("%Y-%m")
POSTS_DIR = "content/posts"
ALERT_FILE = f"{POSTS_DIR}/alert-{YEAR_MONTH}.md"
STATE_FILE = "seen_cves.txt"

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
CVE_JSON_BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/refs/heads/main/cves/"

KEYWORDS = [
    (r"\b(rce|remote code execution)\b", "🔥 **RCE**"),
    (r"\b(unauthenticated|without authentication|pre-auth)\b", "🔓 **Unauthenticated**"),
    (r"\b(root|system|administrator|admin)\b", "👑 **Root/Admin**"),
    (r"\b(zero-click|0-click)\b", "⚡ **Zero-Click**"),
]

def fetch_json(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=20) as res:
        return json.loads(res.read().decode("utf-8"))

def get_cvss_vectors(cve_id):
    parts = cve_id.split("-")
    if len(parts) != 3:
        return []
    year, num = parts[1], parts[2]
    folder = f"{num[:-3]}xxx" if len(num) > 3 else "0xxx"
    url = f"{CVE_JSON_BASE}/{year}/{folder}/{cve_id}.json"
    
    try:
        data = fetch_json(url)
    except Exception:
        return []

    vectors = []
    containers = data.get("containers", {})
    sources = [containers.get("cna", {})] + containers.get("adp", [])
    for src in sources:
        for metric in src.get("metrics", []):
            for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
                if key in metric and "vectorString" in metric[key]:
                    vectors.append((metric[key]["vectorString"], metric[key].get("baseScore", "N/A")))
    return vectors

def is_rpe_grade(vector):
    has_av_n = "AV:N" in vector
    has_pr_n = "PR:N" in vector
    has_full_impact = ("C:H/I:H/A:H" in vector) or ("VC:H/VI:H/VA:H" in vector)
    return has_av_n and has_pr_n and has_full_impact

def get_epss(cve_id):
    try:
        data = fetch_json(f"{EPSS_API}?cve={cve_id}")
        if data.get("data"):
            score = float(data["data"][0]["epss"]) * 100
            return f"{score:.2f}%"
    except Exception:
        pass
    return "N/A"

def extract_badges(text):
    badges = []
    for pattern, label in KEYWORDS:
        if re.search(pattern, text, re.IGNORECASE):
            badges.append(label)
    return " ".join(badges)

def main():
    os.makedirs(POSTS_DIR, exist_ok=True)
    seen = set()
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            seen = {line.strip() for line in f if line.strip()}

    kev_data = fetch_json(KEV_URL)
    vulnerabilities = kev_data.get("vulnerabilities", [])

    new_hits = []
    current_seen = set(seen)

    for vuln in vulnerabilities:
        cve_id = vuln.get("cveID")
        if not cve_id or cve_id in seen:
            continue

        # 初回実行時（seenが空）は直近14日以内のKEV追加分のみ対象にする
        if not seen:
            date_added = vuln.get("dateAdded", "")
            try:
                added_dt = datetime.strptime(date_added, "%Y-%m-%d").replace(tzinfo=JST)
                if (NOW - added_dt).days > 14:
                    current_seen.add(cve_id)
                    continue
            except ValueError:
                pass

        current_seen.add(cve_id)
        vectors = get_cvss_vectors(cve_id)
        matched_vectors = [(v, s) for v, s in vectors if is_rpe_grade(v)]

        if not matched_vectors:
            continue

        vec_str, score = matched_vectors[0]
        desc = vuln.get("shortDescription", "")
        name = vuln.get("vulnerabilityName", "")
        vendor = vuln.get("vendorProject", "")
        product = vuln.get("product", "")
        badges = extract_badges(f"{name} {desc}")
        epss = get_epss(cve_id)

        entry = [
            f"### 🚨 {cve_id} - {vendor} {product}",
            f"- **判定タグ**: {badges if badges else '💥 Full Compromise (AV:N/PR:N)'}",
            f"- **CVSS**: `{score}` (`{vec_str}`)",
            f"- **EPSS (30日悪用確率)**: **{epss}**",
            f"- **KEV追加日**: {vuln.get('dateAdded')} (対策期限: {vuln.get('dueDate')})",
            f"- **概要**: {desc}",
            f"- **一次情報**: [NVD](https://nvd.nist.gov/vuln/detail/{cve_id}) / [CVE.org](https://cve.org/CVERecord?id={cve_id})",
            ""
        ]
        new_hits.append("\n".join(entry))

    with open(STATE_FILE, "w", encoding="utf-8") as f:
        for cve in sorted(current_seen):
            f.write(f"{cve}\n")

    if new_hits:
        file_exists = os.path.exists(ALERT_FILE)
        with open(ALERT_FILE, "a", encoding="utf-8") as f:
            if not file_exists:
                f.write(f"---\ntitle: \"💀 {YEAR_MONTH} のRPE級・実悪用アラート\"\ndate: {NOW.strftime('%Y-%m-%dT%H:%M:%S+09:00')}\ndraft: false\n---\n\n")
            f.write(f"## 検知日時: {NOW.strftime('%Y-%m-%d %H:%M JST')}\n\n")
            f.write("\n".join(new_hits))
            f.write("---\n\n")
        print(f"Found {len(new_hits)} critical vulnerabilities!")
    else:
        print("No new RPE-grade vulnerabilities.")

if __name__ == "__main__":
    main()
