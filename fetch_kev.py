import json
import os
import re
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone, timedelta

import requests
import requests_cache

JST = timezone(timedelta(hours=9))
NOW = datetime.now(JST)

DATA_DIR = "static/data"
DIRTY_LIST_PATH = os.path.join(DATA_DIR, "_dirty_months.json")
CACHE_DIR = ".cache"
CWE_DICT_FILE = os.path.join(DATA_DIR, "cwe_dict.json")

# キャッシュ設定（12時間有効）
CACHE_PATH = os.path.join(CACHE_DIR, "http_cache")
LOOKBACK_DAYS = 30  # 過去何日分のKEVを追跡・情報更新するか

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_API = "https://api.first.org/data/v1/epss"
CVE_JSON_BASE = "https://raw.githubusercontent.com/CVEProject/cvelistV5/refs/heads/main/cves"
POC_JSON_BASE = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/refs/heads/master"
NVD_JSON_BASE = "https://raw.githubusercontent.com/nomi-sec/NVD-Database/refs/heads/master"
JVN_API = "https://jvndb.jvn.jp/myjvn"

KEYWORDS = [
    (r"\b(rce|remote code execution)\b", "🔥 **リモートコード実行 (RCE)**"),
    (r"\b(unauthenticated|without authentication|pre-auth)\b", "🔓 **認証不要**"),
    (r"\b(root|system|administrator|admin)\b", "👑 **管理者権限奪取**"),
    (r"\b(zero-click|0-click)\b", "⚡ **ゼロクリック**"),
]

FALLBACK_BADGE = "💥 **リモートからの高権限悪用 (AV:N/PR:N)**"
TRIAGE_BADGE = "🔬 **証拠保全・侵害調査が必要 (BOD 26-04)**"
RANSOMWARE_BADGE = "🦠 **ランサムウェア悪用確認**"

def create_cached_session():
    """URLパターンごとに有効期限を分けたHTTPキャッシュセッションを作成"""
    os.makedirs(CACHE_DIR, exist_ok=True)
    session = requests_cache.CachedSession(
        cache_name=CACHE_PATH,
        backend="sqlite",
        cache_control=False,
        urls_expire_after={
            # CISA KEV全体フィードは実行ごとに最新を取りつつETag等で条件付きリクエスト
            "www.cisa.gov/*": 60 * 30,                     # 30分
            # EPSSは1日1回更新されるため6時間キャッシュ
            "api.first.org/*": 60 * 60 * 6,                # 6時間
            # CVE/NVD/JVNはCPEや日本語情報の補完があるため12時間キャッシュ
            "raw.githubusercontent.com/*": 60 * 60 * 12,   # 12時間
            "services.nvd.nist.gov/*": 60 * 60 * 12,       # 12時間
            "jvndb.jvn.jp/*": 60 * 60 * 12,                # 12時間
            "*": 60 * 60 * 6,                              # デフォルト6時間
        },
        allowable_codes=(200,404,),
        stale_if_error=True,  # APIダウン・レート制限時は期限切れキャッシュをフォールバック利用
    )
    session.headers.update({"User-Agent": "Mozilla/5.0"})
    return session


SESSION = create_cached_session()


def fetch_bytes(url, timeout=20):
    res = SESSION.get(url, timeout=timeout)
    res.raise_for_status()
    return res.content, getattr(res, "from_cache", False)


def fetch_json(url, timeout=20):
    raw, from_cache = fetch_bytes(url, timeout=timeout)
    return json.loads(raw.decode("utf-8")), from_cache


def load_cwe_dict():
    if os.path.exists(CWE_DICT_FILE):
        with open(CWE_DICT_FILE, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_cwe_dict(cwe_dict):
    os.makedirs(DATA_DIR, exist_ok=True)
    sorted_dict = dict(
        sorted(
            cwe_dict.items(),
            key=lambda x: int(x[0].split("-")[1]) if len(x[0].split("-")) == 2 and x[0].split("-")[1].isdigit() else 999999,
        )
    )
    with open(CWE_DICT_FILE, "w", encoding="utf-8") as f:
        json.dump(sorted_dict, f, ensure_ascii=False, indent=2)


def get_nvd_cpes(cve_id):
    """cvelistV5にCPEが無い場合のNVD API 2.0フォールバック"""
    parts = cve_id.split("-")
    if len(parts) != 3:
        return []
    cve_year = parts[1]
    url = f"{NVD_JSON_BASE}/{cve_year}/{cve_id}.json"
    try:
        data, _ = fetch_json(url)
        
        cpe_results = []
        configs = data.get("configurations", [])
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
        return [], [], [], None, {}, {}, [], {}
    year, num = parts[1], parts[2]
    folder = f"{num[:-3]}xxx" if len(num) > 3 else "0xxx"
    url = f"{CVE_JSON_BASE}/{year}/{folder}/{cve_id}.json"

    try:
        data, _ = fetch_json(url)
    except Exception:
        return [], [], [], None, {}, {}, [], {}

    meta = data.get("cveMetadata", {})
    extra_meta = {
        "assigner": meta.get("assignerShortName", ""),
        "date_published": meta.get("datePublished", ""),
        "date_updated": meta.get("dateUpdated", ""),
    }

    vectors = []
    affected_list = []
    cpes_found = []
    ssvc_info = None
    cwes_map = {}
    references = []
    seen_urls = set()
    en_descs = []
    ja_descs = []

    containers = data.get("containers", {})
    sources = [containers.get("cna", {})] + containers.get("adp", [])

    for src in sources:
        # 追加: descriptions から英語と日本語をそれぞれ抽出
        for d in src.get("descriptions", []):
            lang = d.get("lang", "").lower()
            val = d.get("value", "").strip()
            if not val:
                continue
            if lang.startswith("en") and val not in en_descs:
                en_descs.append(val)
            elif lang.startswith("ja") and val not in ja_descs:
                ja_descs.append(val)

        for pt in src.get("problemTypes", []):
            for desc in pt.get("descriptions", []):
                raw_desc = desc.get("description", "").strip()
                cwe_id = desc.get("cweId", "").strip()
                if not cwe_id:
                    m = re.search(r"\bCWE-\d+\b", raw_desc)
                    if m:
                        cwe_id = m.group(0)
                if cwe_id and cwe_id not in cwes_map:
                    clean_desc = re.sub(rf"^{re.escape(cwe_id)}[:\s\-]*", "", raw_desc).strip()
                    cwes_map[cwe_id] = clean_desc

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

        for ref in src.get("references", []):
            ref_url = ref.get("url", "").strip()
            if ref_url and ref_url not in seen_urls:
                seen_urls.add(ref_url)
                references.append({
                    "url": ref_url,
                    "tags": ref.get("tags", []),
                })

    cve_desc = {}
    if en_descs:
        cve_desc["en"] = "\n".join(en_descs)
    if ja_descs:
        cve_desc["ja"] = "\n".join(ja_descs)

    if not cpes_found:
        cpes_found = get_nvd_cpes(cve_id)

    return vectors, affected_list, cpes_found, ssvc_info, cwes_map, extra_meta, references, cve_desc


def get_github_pocs(cve_id):
    """PoC-in-GitHub から該当CVEのPoCを取得し、偽PoCの簡易フィルタリングを行う"""
    parts = cve_id.split("-")
    if len(parts) != 3:
        return []
    cve_year = parts[1]
    url = f"{POC_JSON_BASE}/{cve_year}/{cve_id}.json"

    # 偽PoCによく見られるスパム的キーワード
    spam_keywords = ("download here", "free download", "crack", "keygen", "bit.ly/", "://tinyurl.com")

    try:
        data, _ = fetch_json(url, timeout=15)
        if not isinstance(data, list):
            return []

        valid_pocs = []
        fallback_pocs = []

        for p in data:
            html_url = p.get("html_url", "")
            if not html_url:
                continue

            stars = p.get("stargazers_count", 0)
            forks = p.get("forks_count", 0)
            desc = (p.get("description") or "").strip()
            created_at = p.get("created_at", "")  # 例: "2026-05-12T10:00:00Z"

            # 1. 作成日チェック（CVEの年より前に作られた古いリポジトリの使い回しを除外）
            if created_at and created_at[:4].isdigit():
                if int(created_at[:4]) < int(cve_year):
                    continue

            # 2. スパムキーワードチェック
            desc_lower = desc.lower()
            if any(kw in desc_lower for kw in spam_keywords):
                continue

            item = {
                "name": p.get("full_name", ""),
                "url": html_url,
                "stars": stars,
                "forks": forks,
                "created_at": created_at[:10] if created_at else "",
                "desc": desc,
            }

            # 3. スターまたはフォークが1以上あるものを優先採用
            if stars >= 1 or forks >= 1:
                valid_pocs.append(item)
            else:
                fallback_pocs.append(item)

        # 信頼できるPoCがあればスター順で返す。1つもなければ⭐0の中から最新3件だけ返す
        target = valid_pocs if valid_pocs else fallback_pocs
        sorted_pocs = sorted(
            target,
            key=lambda x: (x["stars"], x["forks"], x["created_at"]),
            reverse=True
        )
        return sorted_pocs if valid_pocs else sorted_pocs[:3]

    except Exception:
        return []


def is_rpe_grade(vector):
    has_av_n = "AV:N" in vector
    has_pr_n = "PR:N" in vector
    has_full_impact = ("C:H/I:H/A:H" in vector) or ("VC:H/VI:H/VA:H" in vector)
    return has_av_n and has_pr_n and has_full_impact


def needs_bod_triage(ssvc_info):
    """BOD 26-04に基づくフォレンジックトリアージ要否判定（KEV掲載前提）"""
    if not ssvc_info:
        return False
    impact = str(ssvc_info.get("Technical Impact", "")).lower()
    auto = str(ssvc_info.get("Automatable", "")).lower()
    return impact == "total" and auto == "yes"


def get_epss_score(cve_id):
    try:
        data, _ = fetch_json(f"{EPSS_API}?cve={cve_id}")
        if data.get("data"):
            row = data["data"][0]
            epss_val = round(float(row["epss"]) * 100, 2)
            pct_val = round(float(row["percentile"]) * 100, 1)
            return epss_val, pct_val
    except Exception:
        pass
    return None, None



def get_jvn_info(cve_id):
    url = f"{JVN_API}?method=getVulnOverviewList&feed=hnd&cveId={cve_id}"
    try:
        xml_data, _ = fetch_bytes(url, timeout=15)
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
    return badges

def update_badge(badges: list, new_badge: str) -> bool:
    """重複を防ぎつつバッジを追加し、フォールバックバッジがあれば外す"""
    if new_badge in badges:
        return False
    if FALLBACK_BADGE in badges and new_badge != FALLBACK_BADGE:
        badges.remove(FALLBACK_BADGE)
    badges.append(new_badge)
    return True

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


def main():
    # 期限切れの古いキャッシュを自動掃除
    SESSION.cache.delete(expired=True)

    kev_data, kev_cached = fetch_json(KEV_URL)
    print(f"[KEV FEED] loaded (from_cache={kev_cached})")
    vulnerabilities = kev_data.get("vulnerabilities", [])

    target_vulns = []
    for vuln in vulnerabilities:
        date_added = vuln.get("dateAdded", "")
        try:
            added_dt = datetime.strptime(date_added, "%Y-%m-%d").replace(tzinfo=JST)
            if (NOW - added_dt).days <= LOOKBACK_DAYS:
                target_vulns.append(vuln)
        except ValueError:
            continue

    months_cache = {}
    dirty_months = set()
    notify_months = set()
    cwe_dict = load_cwe_dict()
    cwe_dict_updated = False

    for vuln in target_vulns:
        cve_id = vuln.get("cveID")
        date_added = vuln.get("dateAdded", "")
        if not cve_id or len(date_added) < 7:
            continue

        ym = date_added[:7]
        if ym not in months_cache:
            months_cache[ym] = load_month_data(ym)
        month_data = months_cache[ym]

        existing = month_data.get(cve_id)

        # 新規CVEの場合
        if existing is None:
            vectors, affected_list, cpes_found, ssvc_info, cwes_map, extra_meta, references, cve_desc = get_cve_details(cve_id)
            triage_required = needs_bod_triage(ssvc_info)
            matched_vectors = [(v, s) for v, s in vectors if is_rpe_grade(v)]

            ransomware_use = vuln.get("knownRansomwareCampaignUse", "Unknown")

            # 要トリアージでもなく、ランサム悪用済でもなく、従来のRPE級条件も満たさない場合はスキップ
            if not matched_vectors and not triage_required and ransomware_use == "Unknown":
                continue

            for cwe_id, eng_desc in cwes_map.items():
                if cwe_id not in cwe_dict and eng_desc:
                    cwe_dict[cwe_id] = eng_desc
                    cwe_dict_updated = True
            merged_cwes = list(dict.fromkeys(vuln.get("cwes", []) + list(cwes_map.keys())))

            # matched_vectorsが空（要トリアージ枠で通過）の場合は先頭のCVSSを採用
            if matched_vectors:
                vec_str, score = matched_vectors[0]
            elif vectors:
                vec_str, score = vectors[0]
            else:
                vec_str, score = "N/A", "N/A"

            epss_cur, epss_pct  = get_epss_score(cve_id)
            # 変更: CVE側から日本語が取れなかった場合のみ JVN を取得
            jvn_info = None if cve_desc.get("ja") else get_jvn_info(cve_id)
            pocs = get_github_pocs(cve_id)

            desc = vuln.get("shortDescription", "")
            name = vuln.get("vulnerabilityName", "")

            # バッジ組み立て処理
            badges = extract_badges(f"{name} {desc}")
 
            # トリアージフラグが立っていたらトリアージバッジを追加
            if triage_required:
                badges.append(TRIAGE_BADGE)

            # ランサムウェアバッジ追加
            if ransomware_use == "Known":
                badges.append(RANSOMWARE_BADGE)

            # 何も該当しなければフォールバックバッジを追加
            if not len(badges):
                badges.append(FALLBACK_BADGE)

            month_data[cve_id] = {
                "cve_id": cve_id,
                "vendor": vuln.get("vendorProject", ""),
                "product": vuln.get("product", ""),
                "vulnerability_name": name,
                "date_added": date_added,
                "due_date": vuln.get("dueDate", ""),
                "desc": desc,
                "required_action": vuln.get("requiredAction", ""),
                "notes": vuln.get("notes", ""),
                "assigner": extra_meta.get("assigner", ""),
                "date_published": extra_meta.get("date_published", ""),
                "date_updated": extra_meta.get("date_updated", ""),
                "badges": badges,
                "cvss_score": score,
                "cvss_vector": vec_str,
                "all_vectors": [{"vector": v, "score": s} for v, s in vectors],
                "ransomware": ransomware_use,
                "ssvc": ssvc_info,
                "bod_triage": triage_required,
                "epss": epss_cur,
                "epss_max": epss_cur,
                "epss_up_diff": 0.0,
                "percentile": epss_pct,
                "affected": affected_list,
                "cpes": cpes_found,
                "cwes": merged_cwes,
                "references": references,
                "cve_desc": cve_desc,
                "jvn": jvn_info,
                "jvn_just_added": bool(jvn_info),
                "pocs": pocs,
                "first_seen": NOW.strftime("%Y-%m-%dT%H:%M:%S+09:00"),
                "last_updated": NOW.strftime("%Y-%m-%dT%H:%M:%S+09:00"),
            }
            dirty_months.add(ym)
            notify_months.add(ym)
            print(f"[NEW] {cve_id} added to {ym}")

        # 既存CVEの場合（後追い補完・情報同期）
        else:
            updated = False
            important_update = False
            existing["jvn_just_added"] = False

            epss_cur, epss_pct = get_epss_score(cve_id)
            old_epss = existing.get("epss")
            if epss_cur is not None:
                if old_epss is not None:
                    diff = round(epss_cur - old_epss, 2)
                    existing["epss_up_diff"] = diff if diff >= 5.0 else 0.0
                    if diff >= 10.0:
                        important_update = True
                        print(f"[EPSS SURGE] {cve_id}: {old_epss}% -> {epss_cur}%")

                if epss_cur != old_epss or existing.get("percentile") != epss_pct:
                    existing["epss"] = epss_cur
                    old_max = existing.get("epss_max") or 0.0
                    existing["epss_max"] = max(old_max, epss_cur)
                    existing["percentile"] = epss_pct
                    updated = True

            cur_ransomware = vuln.get("knownRansomwareCampaignUse", "Unknown")
            if existing.get("ransomware") != cur_ransomware:
                existing["ransomware"] = cur_ransomware
                updated = True
                if cur_ransomware == "Known":
                    update_badge(existing["badges"], RANSOMWARE_BADGE)
                    important_update = True
                    print(f"[RANSOMWARE KNOWN] {cve_id}")

            ex_cve_desc = existing.get("cve_desc", {})
            has_unregistered_cwe = any(c not in cwe_dict for c in existing.get("cwes", []))
            if (
                not existing.get("cpes")
                or not existing.get("affected")
                or not existing.get("ssvc")
                or not existing.get("cwes")
                or not ex_cve_desc.get("en")  # 追加: 英語詳細未取得時も再チェック
                or (not ex_cve_desc.get("ja") and not existing.get("jvn"))  # 追加: 日本語未取得時も再チェック
                or has_unregistered_cwe
            ):
                _, affected_list, cpes_found, ssvc_info, cwes_map, extra_meta, references, cve_desc = get_cve_details(cve_id)

                for cwe_id, eng_desc in cwes_map.items():
                    if cwe_id not in cwe_dict and eng_desc:
                        cwe_dict[cwe_id] = eng_desc
                        cwe_dict_updated = True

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
                    existing["bod_triage"] = needs_bod_triage(ssvc_info)  # ← 追加
                    if existing["bod_triage"]:
                        update_badge(existing["badges"], TRIAGE_BADGE)
                        important_update = True
                    updated = True
                    print(f"[SSVC ADDED] {cve_id}")

                if not existing.get("cwes"):
                    merged_cwes = list(dict.fromkeys(vuln.get("cwes", []) + list(cwes_map.keys())))
                    if merged_cwes:
                        existing["cwes"] = merged_cwes
                        updated = True
                        print(f"[CWE ADDED] {cve_id}")

                if references and not existing.get("references"):
                    existing["references"] = references
                    updated = True

                # 追加: cve_desc の補完（en / ja）
                if cve_desc:
                    cur_desc = existing.setdefault("cve_desc", {})
                    if cve_desc.get("en") and not cur_desc.get("en"):
                        cur_desc["en"] = cve_desc["en"]
                        updated = True
                    if cve_desc.get("ja") and not cur_desc.get("ja"):
                        cur_desc["ja"] = cve_desc["ja"]
                        existing["jvn_just_added"] = True
                        updated = True
                        important_update = True
                        print(f"[CVE JA ADDED] {cve_id}")

                if extra_meta.get("date_updated") and existing.get("date_updated") != extra_meta["date_updated"]:
                    existing["date_updated"] = extra_meta["date_updated"]
                    updated = True

            if not existing.get("cve_desc", {}).get("ja") and not existing.get("jvn"):
                jvn_info = get_jvn_info(cve_id)
                if jvn_info:
                    existing["jvn"] = jvn_info
                    existing["jvn_just_added"] = True
                    updated = True
                    important_update = True
                    print(f"[JVN ADDED] {cve_id}")

            # PoCの後追いチェック（未取得、または件数が増えた場合に更新）
            new_pocs = get_github_pocs(cve_id)
            old_pocs = existing.get("pocs", [])
            if len(new_pocs) > len(old_pocs):
                existing["pocs"] = new_pocs
                updated = True
                if not old_pocs:  # 初めてPoCが公開された場合は重要更新扱い
                    important_update = True
                print(f"[POC ADDED] {cve_id} ({len(new_pocs)} repos)")

            if updated:
                existing["last_updated"] = NOW.strftime("%Y-%m-%dT%H:%M:%S+09:00")
                dirty_months.add(ym)
                if important_update:
                    notify_months.add(ym)

    sorted_dirty = sorted(dirty_months)
    for ym in sorted_dirty:
        save_month_data(ym, months_cache[ym])

    os.makedirs(DATA_DIR, exist_ok=True)
    with open(DIRTY_LIST_PATH, "w", encoding="utf-8") as f:
        json.dump(sorted_dirty, f, ensure_ascii=False, indent=2)

    if cwe_dict_updated:
        save_cwe_dict(cwe_dict)
        print(f"[SAVED] cwe_dict.json ({len(cwe_dict)} entries)")

    if notify_months:
        print(f"Significant updates in: {', '.join(sorted(notify_months))}")
    else:
        print("No significant updates.")


if __name__ == "__main__":
    main()
