import json
import os
import re
import time
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta

JST = timezone(timedelta(hours=9))
NOW = datetime.now(JST)

DATA_DIR = "static/data"
POSTS_DIR = "content/posts"
LOOKBACK_DAYS = 30  # 過去何日分のKEVを追跡・情報更新するか

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
CVE_JSON_BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/refs/heads/main/cves"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
JVN_API = "https://jvndb.jvn.jp/myjvn"

KEYWORDS = [
    (r"\b(rce|remote code execution)\b", "🔥 **RCE**"),
    (r"\b(unauthenticated|without authentication|pre-auth)\b", "🔓 **Unauthenticated**"),
    (r"\b(root|system|administrator|admin)\b", "👑 **Root/Admin**"),
    (r"\b(zero-click|0-click)\b", "⚡ **Zero-Click**"),
]


def fetch_bytes(url, timeout=20):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=timeout) as res:
        return res.read()


def fetch_json(url, timeout=20):
    return json.loads(fetch_bytes(url, timeout=timeout).decode("utf-8"))


def get_nvd_cpes(cve_id):
    """cvelistV5にCPEが無い場合のNVD API 2.0フォールバック"""
    try:
        data = fetch_json(f"{NVD_API}?cveId={cve_id}", timeout=20)
        time.sleep(1.5)
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            return []

        cpe_results = []
        configs = vulns[0].get("cve", {}).get("configurations", [])
        for conf in configs:
            for node in conf.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if not match.get("vulnerable", False):
                        continue
                    crit = match.get("criteria", "")
                    if not crit:
                        continue

                    bounds = []
                    if "versionStartIncluding" in match:
                        bounds.append(f">= {match['versionStartIncluding']}")
                    if "versionStartExcluding" in match:
                        bounds.append(f"> {match['versionStartExcluding']}")
                    if "versionEndExcluding" in match:
                        bounds.append(f"< {match['versionEndExcluding']}")
                    if "versionEndIncluding" in match:
                        bounds.append(f"<= {match['versionEndIncluding']}")

                    entry = f"`{crit}`"
                    if bounds:
                        entry += f" ({', '.join(bounds)})"
                    if entry not in cpe_results:
                        cpe_results.append(entry)
        return cpe_results
    except Exception:
        return []


def get_cve_details(cve_id):
    parts = cve_id.split("-")
    if len(parts) != 3:
        return [], [], [], None
    year, num = parts[1], parts[2]
    folder = f"{num[:-3]}xxx" if len(num) > 3 else "0xxx"
    url = f"{CVE_JSON_BASE}/{year}/{folder}/{cve_id}.json"

    try:
        data = fetch_json(url)
    except Exception:
        return [], [], [], None

    vectors = []
    affected_list = []
    cpes_found = []
    ssvc_info = None

    containers = data.get("containers", {})
    sources = [containers.get("cna", {})] + containers.get("adp", [])

    for src in sources:
        for metric in src.get("metrics", []):
            for key in ("cvssV3_1", "cvssV3_0", "cvssV4_0"):
                if key in metric and "vectorString" in metric[key]:
                    vectors.append((metric[key]["vectorString"], metric[key].get("baseScore", "N/A")))

            other = metric.get("other", {})
            if other.get("type") == "ssvc":
                options = other.get("content", {}).get("options", [])
                parsed_ssvc = {}
                for opt in options:
                    for k, v in opt.items():
                        parsed_ssvc[k] = v
                if parsed_ssvc:
                    ssvc_info = parsed_ssvc

        for item in src.get("affected", []):
            vendor = item.get("vendor", "")
            product = item.get("product", "")
            for c in item.get("cpes", []):
                c_fmt = f"`{c}`"
                if c_fmt not in cpes_found:
                    cpes_found.append(c_fmt)

            ver_ranges = []
            for v in item.get("versions", []):
                if v.get("status") != "affected":
                    continue
                ver = v.get("version", "")
                less_than = v.get("lessThan")
                less_than_eq = v.get("lessThanOrEqual")

                if less_than:
                    ver_ranges.append(f"{ver} 〜 < {less_than}")
                elif less_than_eq:
                    ver_ranges.append(f"{ver} 〜 <= {less_than_eq}")
                elif ver and ver != "0":
                    ver_ranges.append(ver)

            label = f"{vendor} {product}".strip()
            if ver_ranges:
                label += f" (`{', '.join(ver_ranges)}`)"
            if label and label not in affected_list:
                affected_list.append(label)

    if not cpes_found:
        cpes_found = get_nvd_cpes(cve_id)

    return vectors, affected_list, cpes_found, ssvc_info


def is_rpe_grade(vector):
    has_av_n = "AV:N" in vector
    has_pr_n = "PR:N" in vector
    has_full_impact = ("C:H/I:H/A:H" in vector) or ("VC:H/VI:H/VA:H" in vector)
    return has_av_n and has_pr_n and has_full_impact


def get_epss_score(cve_id):
    try:
        data = fetch_json(f"{EPSS_API}?cve={cve_id}")
        if data.get("data"):
            return round(float(data["data"][0]["epss"]) * 100, 2)
    except Exception:
        pass
    return None


def get_jvn_info(cve_id):
    url = f"{JVN_API}?method=getVulnOverviewList&feed=hnd&cveId={cve_id}"
    try:
        xml_data = fetch_bytes(url, timeout=15)
        root = ET.fromstring(xml_data)
        ns = {
            "rss": "http://purl.org/rss/1.0/",
            "sec": "http://jvn.jp/rss/mod_sec/3.0/"
        }
        item = root.find("rss:item", ns)
        if item is None:
            return None

        title_el = item.find("rss:title", ns)
        link_el = item.find("rss:link", ns)
        desc_el = item.find("rss:description", ns)
        id_el = item.find("sec:identifier", ns)

        title = title_el.text.strip() if title_el is not None and title_el.text else ""
        if not title:
            return None

        return {
            "id": id_el.text.strip() if id_el is not None and id_el.text else "JVNDB",
            "title": title,
            "link": link_el.text.strip() if link_el is not None and link_el.text else "",
            "desc": desc_el.text.strip() if desc_el is not None and desc_el.text else "",
        }
    except Exception:
        return None


def extract_badges(text):
    badges = []
    for pattern, label in KEYWORDS:
        if re.search(pattern, text, re.IGNORECASE):
            badges.append(label)
    return " ".join(badges)


def load_month_data(ym):
    path = os.path.join(DATA_DIR, f"{ym}.json")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_month_data(ym, data):
    os.makedirs(DATA_DIR, exist_ok=True)
    path = os.path.join(DATA_DIR, f"{ym}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)


def render_markdown(ym, month_data):
    os.makedirs(POSTS_DIR, exist_ok=True)
    md_path = os.path.join(POSTS_DIR, f"alert-{ym}.md")

    # KEV追加日の新しい順 -> CVE番号降順でソート
    items = sorted(
        month_data.values(),
        key=lambda x: (x.get("date_added", ""), x.get("cve_id", "")),
        reverse=True
    )

    lines = [
        "---",
        f'title: "💀 {ym} のRPE級・実悪用アラート（全{len(items)}件）"',
        f"date: {items[0]['first_seen'] if items else NOW.strftime('%Y-%m-%dT%H:%M:%S+09:00')}",
        f"lastmod: {NOW.strftime('%Y-%m-%dT%H:%M:%S+09:00')}",
        "draft: false",
        "---",
        "",
        f"最終巡回チェック: `{NOW.strftime('%Y-%m-%d %H:%M JST')}`（過去{LOOKBACK_DAYS}日以内のKEV追加分を追跡・自動リライト中）",
        "",
        "---",
        ""
    ]

    for item in items:
        cve_id = item["cve_id"]
        title_badges = []
        if item.get("ransomware") == "Known":
            title_badges.append("🦠 ランサムウェア悪用")
        if item.get("epss_up_diff", 0) >= 5.0:
            title_badges.append(f"🔺 UP! (+{item['epss_up_diff']:.1f}%)")
        if item.get("jvn_just_added"):
            title_badges.append("🆕 日本語補完")

        header_suffix = f" {' '.join(title_badges)}" if title_badges else ""
        lines.append(f"## 🚨 {cve_id} - {item['vendor']} {item['product']}{header_suffix}")
        lines.append(f"- **判定タグ**: {item['badges']}")
        lines.append(f"- **CVSS**: `{item['cvss_score']}` (`{item['cvss_vector']}`)")

        # CISA SSVC表示
        ssvc = item.get("ssvc")
        if ssvc:
            exp = ssvc.get("Exploitation", "N/A")
            auto = ssvc.get("Automatable", "N/A")
            imp = ssvc.get("Technical Impact", "N/A")
            lines.append(f"- **CISA SSVC**: Exploitation: `{exp}` / Automatable: `{auto}` / Technical Impact: `{imp}`")
        else:
            lines.append("- **CISA SSVC**: *(未評価)*")

        # ランサムウェア悪用フラグ表示
        rw = item.get("ransomware", "Unknown")
        rw_text = "🚨 **Known（悪用確認済み）**" if rw == "Known" else "Unknown（未確認）"
        lines.append(f"- **ランサムウェア悪用**: {rw_text}")

        # EPSS表示（変動＆MAX記録）
        epss_cur = item.get("epss")
        epss_max = item.get("epss_max")
        if epss_cur is not None:
            epss_text = f"**{epss_cur:.2f}%**"
            if item.get("epss_up_diff", 0) >= 5.0:
                epss_text += f" 🔥 **🔺 UP! (前回比 +{item['epss_up_diff']:.2f}%)**"
            if epss_max is not None and epss_max > epss_cur:
                epss_text += f" *(最高到達: {epss_max:.2f}%)*"
        else:
            epss_text = "N/A"
        lines.append(f"- **EPSS (30日悪用確率)**: {epss_text}")

        # 影響製品
        aff = item.get("affected", [])
        if aff:
            aff_md = "\n  - " + "\n  - ".join(aff[:5])
            if len(aff) > 5:
                aff_md += f"\n  - *(他 {len(aff)-5} 件)*"
        else:
            aff_md = " *(詳細未記載・一次情報を確認)*"
        lines.append(f"- **影響製品 / バージョン**:{aff_md}")

        # CPE
        cpes = item.get("cpes", [])
        if cpes:
            cpe_md = "\n  - " + "\n  - ".join(cpes[:5])
            if len(cpes) > 5:
                cpe_md += f"\n  - *(他 {len(cpes)-5} 件のCPEあり)*"
        else:
            cpe_md = " *(CPE未採番・待機中)*"
        lines.append(f"- **CPE**:{cpe_md}")

        lines.append(f"- **KEV追加日**: {item['date_added']} (対策期限: {item['due_date']})")

        # JVN日本語 or 英語概要
        jvn = item.get("jvn")
        if jvn and jvn.get("title"):
            lines.append(f"- **🇯🇵 JVN日本語タイトル**: **{jvn['title']}** ([{jvn['id']}]({jvn['link']}))")
            lines.append(f"- **🇯🇵 日本語概要**: {jvn['desc']}")
            lines.append(f"- **🇺🇸 英語概要 (KEV)**: {item['desc']}")
        else:
            lines.append(f"- **概要 (KEV)**: {item['desc']} *(※JVN日本語未登録・自動監視中)*")

        links = [
            f"[NVD](https://nvd.nist.gov/vuln/detail/{cve_id})",
            f"[CVE.org](https://www.cve.org/CVERecord?id={cve_id})"
        ]
        if jvn and jvn.get("link"):
            links.insert(0, f"[JVN iPedia]({jvn['link']})")
        lines.append(f"- **一次情報**: {' / '.join(links)}")
        lines.append("")
        lines.append("---")
        lines.append("")

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))


def main():
    kev_data = fetch_json(KEV_URL)
    vulnerabilities = kev_data.get("vulnerabilities", [])

    # 過去 LOOKBACK_DAYS 日以内にKEV追加されたものを対象にする
    target_vulns = []
    for vuln in vulnerabilities:
        date_added = vuln.get("dateAdded", "")
        try:
            added_dt = datetime.strptime(date_added, "%Y-%m-%d").replace(tzinfo=JST)
            if (NOW - added_dt).days <= LOOKBACK_DAYS:
                target_vulns.append(vuln)
        except ValueError:
            continue

    # 月ごとにグループ化して処理
    months_cache = {}
    dirty_months = set()       # JSON保存が必要な月
    notify_months = set()      # コミット＆通知を飛ばすべき重要な変化があった月

    for vuln in target_vulns:
        cve_id = vuln.get("cveID")
        date_added = vuln.get("dateAdded", "")
        if not cve_id or len(date_added) < 7:
            continue

        ym = date_added[:7]  # "YYYY-MM"
        if ym not in months_cache:
            months_cache[ym] = load_month_data(ym)
        month_data = months_cache[ym]

        existing = month_data.get(cve_id)

        # 新規CVEの場合：まずRPE級かどうか判定
        if existing is None:
            vectors, affected_list, cpes_found, ssvc_info = get_cve_details(cve_id)
            matched_vectors = [(v, s) for v, s in vectors if is_rpe_grade(v)]
            if not matched_vectors:
                continue  # RPE級でなければスキップ

            vec_str, score = matched_vectors[0]
            epss_cur = get_epss_score(cve_id)
            jvn_info = get_jvn_info(cve_id)

            desc = vuln.get("shortDescription", "")
            name = vuln.get("vulnerabilityName", "")
            badges = extract_badges(f"{name} {desc}")
            ransomware_use = vuln.get("knownRansomwareCampaignUse", "Unknown")

            month_data[cve_id] = {
                "cve_id": cve_id,
                "vendor": vuln.get("vendorProject", ""),
                "product": vuln.get("product", ""),
                "date_added": date_added,
                "due_date": vuln.get("dueDate", ""),
                "desc": desc,
                "badges": badges if badges else "💥 Full Compromise (AV:N/PR:N)",
                "cvss_score": score,
                "cvss_vector": vec_str,
                "ransomware": ransomware_use,
                "ssvc": ssvc_info,
                "epss": epss_cur,
                "epss_max": epss_cur,
                "epss_up_diff": 0.0,
                "affected": affected_list,
                "cpes": cpes_found,
                "jvn": jvn_info,
                "jvn_just_added": bool(jvn_info),
                "first_seen": NOW.strftime("%Y-%m-%dT%H:%M:%S+09:00"),
                "last_updated": NOW.strftime("%Y-%m-%dT%H:%M:%S+09:00"),
            }
            dirty_months.add(ym)
            notify_months.add(ym)
            print(f"[NEW] {cve_id} added to {ym}")

        # 既存CVEの場合：EPSS変動・ランサムウェアフラグ・CPE/SSVC補完・JVN日本語補完を追跡
        else:
            updated = False
            important_update = False
            existing["jvn_just_added"] = False  # フラグをリセット

            # 1. EPSSの再取得とUP判定
            epss_cur = get_epss_score(cve_id)
            old_epss = existing.get("epss")
            if epss_cur is not None:
                if old_epss is not None:
                    diff = round(epss_cur - old_epss, 2)
                    existing["epss_up_diff"] = diff if diff >= 5.0 else 0.0
                    if diff >= 10.0:
                        important_update = True
                        print(f"[EPSS SURGE] {cve_id}: {old_epss}% -> {epss_cur}%")

                if epss_cur != old_epss:
                    existing["epss"] = epss_cur
                    old_max = existing.get("epss_max") or 0.0
                    existing["epss_max"] = max(old_max, epss_cur)
                    updated = True

            # 1.5 KEV ランサムウェア悪用フラグの更新確認
            cur_ransomware = vuln.get("knownRansomwareCampaignUse", "Unknown")
            if existing.get("ransomware") != cur_ransomware:
                existing["ransomware"] = cur_ransomware
                updated = True
                if cur_ransomware == "Known":
                    important_update = True
                    print(f"[RANSOMWARE KNOWN] {cve_id}")

            # 2. CPE・影響製品・SSVCが未取得なら再取得
            if not existing.get("cpes") or not existing.get("affected") or not existing.get("ssvc"):
                _, affected_list, cpes_found, ssvc_info = get_cve_details(cve_id)
                if cpes_found and not existing.get("cpes"):
                    existing["cpes"] = cpes_found
                    updated = True
                    important_update = True
                    print(f"[CPE ADDED] {cve_id}")
                if affected_list and not existing.get("affected"):
                    existing["affected"] = affected_list
                    updated = True
                if ssvc_info and not existing.get("ssvc"):
                    existing["ssvc"] = ssvc_info
                    updated = True
                    print(f"[SSVC ADDED] {cve_id}")

            # 3. JVN日本語情報が未取得なら再取得
            if not existing.get("jvn"):
                jvn_info = get_jvn_info(cve_id)
                if jvn_info:
                    existing["jvn"] = jvn_info
                    existing["jvn_just_added"] = True
                    updated = True
                    important_update = True
                    print(f"[JVN ADDED] {cve_id}")

            if updated:
                existing["last_updated"] = NOW.strftime("%Y-%m-%dT%H:%M:%S+09:00")
                dirty_months.add(ym)
                if important_update:
                    notify_months.add(ym)

    # 変更があった月のみJSON保存＆Markdown再レンダリング
    for ym in sorted(dirty_months):
        save_month_data(ym, months_cache[ym])
        render_markdown(ym, months_cache[ym])

    if notify_months:
        print(f"Significant updates in: {', '.join(sorted(notify_months))}")
    else:
        print("No significant updates.")


if __name__ == "__main__":
    main()
