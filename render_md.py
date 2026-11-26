import argparse
import glob
import json
import os
import re
from collections import defaultdict
from datetime import datetime, timezone, timedelta

import nh3
from markdown_it import MarkdownIt

JST = timezone(timedelta(hours=9))
NOW = datetime.now(JST)

DATA_DIR = "static/data"
POSTS_DIR = "content/posts"
DIRTY_LIST_PATH = os.path.join(DATA_DIR, "_dirty_months.json")
CWE_DICT_PATH = os.path.join(DATA_DIR, "cwe_dict.json")
LOOKBACK_DAYS = 30

KEYWORDS = [
    (r"\b(rce|remote code execution)\b", "🔥 **リモートコード実行 (RCE)**"),
    (r"\b(unauthenticated|without authentication|pre-auth)\b", "🔓 **認証不要**"),
    (r"\b(root|system|administrator|admin)\b", "👑 **管理者権限奪取**"),
    (r"\b(zero-click|0-click)\b", "⚡ **ゼロクリック**"),
]

FALLBACK_BADGE = "💥 **リモートからの高権限悪用 (AV:N/PR:N)**"
TRIAGE_BADGE = "🔬 **証拠保全・侵害調査が必要 (BOD 26-04)**"
RANSOMWARE_BADGE = "🦠 **ランサムウェア悪用確認**"

# 1. 優先度判定マッピング: (Exploitation, Automatable, Technical Impact) -> (判定ラベル, バッジ・要約)
SSVC_DECISION_MAP = {
    ("active", "yes", "total"):   ("Act",    "🔴 **最優先（Act）**: 極めて危険な状態です。即座にパッチ適用やネットワーク遮断を行ってください。"),
    ("active", "yes", "partial"): ("Act",    "🔴 **最優先（Act）**: 自動化された攻撃が確認されています。早急な対処が必要です。"),
    ("active", "no", "total"):    ("Act",    "🔴 **最優先（Act）**: 実際の悪用が確認されており、システムが完全に制御される恐れがあります。"),
    ("active", "no", "partial"):  ("Attend", "🟠 **高優先（Attend）**: 悪用が確認されています。通常のパッチサイクルを早めて対応してください。"),
    ("poc", "yes", "total"):      ("Attend", "🟠 **高優先（Attend）**: 実証コードがあり自動化も可能です。攻撃が本格化する前に対応してください。"),
    ("poc", "yes", "partial"):    ("Track*", "🟡 **中優先（Track*）**: 状況の監視を強化し、計画的にパッチを適用してください。"),
    ("poc", "no", "total"):       ("Track*", "🟡 **中優先（Track*）**: 重要な資産に関わる場合は優先度を上げて対応してください。"),
    ("none", "yes", "total"):     ("Track*", "🟡 **中優先（Track*）**: 現時点で悪用はありませんが、影響が大きいため計画的な対応が必要です。"),
}

# 2. 各評価軸の日本語解説マッピング
SSVC_DETAILS = {
    "Exploitation": {
        "active":  ("悪用状況：確認済み", "攻撃者による実際の悪用（イン・ザ・ワイルドでの攻撃）がすでに確認されており、実被害が発生しています。"),
        "poc":     ("悪用状況：実証コードあり", "攻撃手法（PoC）が公開されており、今後実際の攻撃に転用されるリスクが高い状態です。"),
        "none":    ("悪用状況：未確認", "現時点では実際の悪用や実証コードの公開は確認されていません。")
    },
    "Automatable": {
        "yes":     ("自動化可能性：あり", "スクリプトやボットを用いて、スキャンから侵入・悪用までを大規模かつ自動的に実行できる状態です。"),
        "no":      ("自動化可能性：なし", "攻撃の実行には手動操作や複雑な事前条件が必要で、大規模な自動攻撃には向きません。")
    },
    "Technical Impact": {
        "total":   ("技術的影響：完全", "悪用が成功した場合、攻撃者が対象システムの完全な制御権（管理者権限の奪取など）を掌握できます。"),
        "partial": ("技術的影響：部分的", "限定的な情報漏洩や一部機能の停止など、システム全体の制御奪取には至らない影響です。")
    }
}

# markdonwnパーサーの初期化(CVEの内容にmarkdownが入っていたらmdに事前描画してから出力)
# CVEがアタックサーフェスになったらシャレにならんがな笑
_md = MarkdownIt("commonmark", {"html": False, "breaks": True, "linkify": True})
_md.enable(["table", "strikethrough"])
_md.disable(["emphasis", "code"])

# パース時に許可するHTMLタグ（最小限のホワイトリスト）
_ALLOWED_TAGS = {
    "p", "br", "h1", "h2", "h3", "h4", "h5", "h6",
    "ul", "ol", "li", "blockquote", "pre", "code",
    "del", "a", "table", "thead", "tbody", "tr", "th", "td", "hr"
}


def load_json(path: str, default=None):
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {} if default is None else default


def is_rpe_grade(vector: str) -> bool:
    has_av_n = "AV:N" in vector
    has_pr_n = "PR:N" in vector
    has_full_impact = ("C:H/I:H/A:H" in vector) or ("VC:H/VI:H/VA:H" in vector)
    return has_av_n and has_pr_n and has_full_impact


def needs_bod_triage(ssvc_info: dict | None) -> bool:
    """BOD 26-04に基づくフォレンジックトリアージ要否判定（KEV掲載前提）"""
    if not ssvc_info:
        return False
    impact = str(ssvc_info.get("Technical Impact", "")).lower()
    auto = str(ssvc_info.get("Automatable", "")).lower()
    return impact == "total" and auto == "yes"


def evaluate_triage(item: dict) -> tuple[bool, bool, list[str]]:
    """
    描画時に動的トリアージを実行する。
    戻り値: (アラート対象か, BODトリアージ要否, 付与バッジリスト)
    """
    details = item.get("cve_details", {})
    vectors = details.get("vectors", [])
    ssvc = details.get("ssvc")

    triage_required = needs_bod_triage(ssvc)
    has_rpe = any(is_rpe_grade(v.get("vector", "")) for v in vectors) or is_rpe_grade(item.get("cvss_vector", ""))
    is_ransomware = (item.get("ransomware") == "Known")

    is_target = has_rpe or triage_required or is_ransomware
    if not is_target:
        return False, False, []

    text = f"{item.get('vulnerability_name', '')} {item.get('desc', '')}"
    badges = [label for pattern, label in KEYWORDS if re.search(pattern, text, re.IGNORECASE)]
    if triage_required:
        badges.append(TRIAGE_BADGE)
    if is_ransomware:
        badges.append(RANSOMWARE_BADGE)
    if not badges:
        badges.append(FALLBACK_BADGE)

    return True, triage_required, badges


def format_cve_text(text: str | None) -> str:
    """JSONから取得したCVEテキストをHugo向けの安全なHTMLに変換する"""
    if not text:
        return ""

    # Markdown -> HTML（生HTMLはエスケープされる）
    raw_html = _md.render(text)

    # サニタイズ（class属性も削除し、aタグのhref/titleとhttp/httpsのみ許可）
    safe_html = nh3.clean(
        raw_html,
        tags=_ALLOWED_TAGS,
        attributes={"a": {"href", "title"}},
        url_schemes={"http", "https"},
    )
    
    # Hugoのショートコード誤認によるビルドエラー防止
    return safe_html.replace("{{", "&#123;&#123;").replace("}}", "&#125;&#125;")


def format_cwe_inline(cwes: list[str] | dict[str, str], cwe_dict: dict[str, str]) -> str:
    """CWE / CAPECをリンク＋辞書解説付きのインライン文字列に整形する"""
    if not cwes:
        return "未分類"
    parts = []
    for cwe in cwes:
        cwe_parts = cwe.split("-", 1)
        domain = cwe_parts[0].lower()
        num = cwe_parts[1] if len(cwe_parts) == 2 else ""

        fallback = cwes.get(cwe, "") if isinstance(cwes, dict) else ""
        label = (cwe_dict.get(cwe) or fallback).strip()

        if domain in ("cwe", "capec") and num.isdigit():
            link = f"[{cwe}](https://{domain}.mitre.org/data/definitions/{num}.html)"
        else:
            link = f"`{cwe}`"
        parts.append(f"{link}（{label}）" if label else link)
    return " / ".join(parts)


def format_epss_inline(item: dict) -> str:
    """EPSS（30日悪用確率）をバッジ付きインライン文字列に整形する"""
    epss_cur = item.get("epss")
    if epss_cur is None:
        return "N/A"

    epss_max = item.get("epss_max")
    epss_pct = item.get("percentile")
    diff = item.get("epss_up_diff", 0)

    text = f"**{epss_cur:.2f}%**"
    if epss_pct is not None:
        top_pct = max(0.1, round(100.0 - epss_pct, 1))
        text += f"（CVE全体の上位 **{top_pct:.1f}%** のヤバさ）"
    if diff >= 5.0:
        text += f" 🔥 **🔺 UP! (+{diff:.2f}%)**"
    if epss_max is not None and epss_max > epss_cur:
        text += f" *(最高: {epss_max:.2f}%)*"

    # パーセンタイルがNoneの場合の安全策
    pct = epss_pct if epss_pct is not None else 0.0

    # スコア（確率）とパーセンタイル（相対順位）のハイブリッド判定
    if epss_cur >= 90.0 or pct >= 99.5:
        text += " — **☣ 侵入前提で調査。徹夜だぞ**"
    elif epss_cur >= 70.0 or pct >= 98.0:
        text += " — **💣 即時パッチ適用。すぐ起きろ**"
    else:
        text += " — **⚠ ここに載ってる時点でヤバいぞ。起きろ**"

    return text


def format_cvss_inline(item: dict, vectors: list) -> str:
    """代表CVSSと取得元(CNA/ADP)を表示し、複数ある場合は折り畳みで全件出力する"""
    primary_score = item.get("cvss_score", "N/A")
    primary_vec = item.get("cvss_vector", "")

    if not primary_vec or primary_vec == "N/A":
        return "`N/A`"

    # 代表ベクターに一致する取得元タグを特定
    primary_src = ""
    for v in vectors:
        if v.get("vector") == primary_vec:
            src = v.get("source", "").upper()
            if src:
                primary_src = f" **[{src}]**"
            break

    main_str = f"`{primary_score}` (`{primary_vec}`){primary_src}"

    # 他にもベクター（別ソースや別バージョン）がある場合は折り畳みで表示
    others = []
    seen = {primary_vec}
    for v in vectors:
        vec = v.get("vector", "")
        if not vec or vec in seen:
            continue
        seen.add(vec)
        src = v.get("source", "").upper()
        src_tag = f"[{src}] " if src else ""
        others.append(f"{src_tag}`{v.get('score', 'N/A')}` (`{vec}`)")

    if not others:
        return main_str

    others_html = "<br>".join(others)
    return f"{main_str}<br><details><summary>他の評価 ({len(others)}件)</summary>{others_html}</details>"


def format_zeroday_note(date_published: str, date_added: str) -> str:
    """CVE公開日とKEV追加日からゼロデイ判定の補足ラベルを返す"""
    if not date_published or not date_added:
        return ""
    try:
        pub_dt = datetime.fromisoformat(date_published.replace("Z", "+00:00")).astimezone(JST).date()
        add_dt = datetime.strptime(date_added, "%Y-%m-%d").date()
        delta = (add_dt - pub_dt).days
        if delta <= 0:
            return " ⚡ **ゼロデイ（公開前・即日KEV入り）**"
        elif delta <= 7:
            return f" ⏱️ **公開から{delta}日でKEV入り**"
    except Exception:
        pass
    return ""


def format_ssvc_section(ssvc: dict | None) -> str:
    """SSVC評価を折りたたみなし・視認性の高いブロックで整形する"""
    if not ssvc:
        return ""

    exp = ssvc.get("Exploitation", "N/A").lower()
    auto = ssvc.get("Automatable", "N/A").lower()
    imp = ssvc.get("Technical Impact", "N/A").lower()

    _, summary = SSVC_DECISION_MAP.get(
        (exp, auto, imp),
        ("Track", "🟢 **通常対応（Track）**: 通常の定期メンテナンスやパッチサイクルの中で対応してください。")
    )
    exp_title, exp_desc = SSVC_DETAILS["Exploitation"].get(exp, ("悪用状況：不明", "情報なし"))
    auto_title, auto_desc = SSVC_DETAILS["Automatable"].get(auto, ("自動化可能性：不明", "情報なし"))
    imp_title, imp_desc = SSVC_DETAILS["Technical Impact"].get(imp, ("技術的影響：不明", "情報なし"))

    return (
        "### 🛡️ CISA SSVC 優先度評価\n"
        f"> {summary}\n\n"
        f"- **Exploitation `{exp}`**（{exp_title}）: {exp_desc}\n"
        f"- **Automatable `{auto}`**（{auto_title}）: {auto_desc}\n"
        f"- **Technical Impact `{imp}`**（{imp_title}）: {imp_desc}"
    )


def format_affected_and_cpe_section(affected: list[str], cpes: list[str], max_cpe_rows: int = 8) -> str:
    """影響製品(affected)とCPEテーブルをコンパクトに統合して表示する"""
    blocks = ["### 📦 影響製品・バージョン"]

    if affected:
        shown = affected[:5]
        blocks.extend(f"- {a}" for a in shown)
        if len(affected) > 5:
            rest = affected[5:]
            blocks.append("")
            blocks.append("<details>")
            blocks.append(f"<summary>他の影響製品を表示（+{len(rest)} 件）</summary>\n")
            blocks.extend(f"- {x}" for x in rest)
            blocks.append("</details>")
    else:
        blocks.append("- *(詳細バージョン未記載・一次情報を確認)*")

    if cpes:
        grouped = defaultdict(list)
        part_map = {"a": "App", "o": "OS", "h": "HW"}

        for raw_cpe in cpes:
            raw_cpe = raw_cpe.strip()
            if not raw_cpe:
                continue
            m = re.match(r"^(.+?)(?:\s+\((.+)\))?$", raw_cpe)
            cpe_uri = m.group(1)
            range_str = m.group(2)
            parts = re.split(r"(?<!\\):", cpe_uri)
            if len(parts) >= 6:
                part = part_map.get(parts[2], parts[2])
                vendor = parts[3].replace("\\:", ":")
                product = parts[4].replace("\\:", ":")
                base_ver = parts[5].replace("\\:", ":")
            else:
                part, vendor, product, base_ver = "-", "unknown", cpe_uri, "*"

            if range_str:
                ver_display = f"`{range_str}`"
            elif base_ver == "*":
                ver_display = "全バージョン"
            else:
                ver_display = f"`{base_ver}`"

            if product not in grouped[(part, vendor, ver_display)]:
                grouped[(part, vendor, ver_display)].append(product)

        blocks.append("")
        blocks.append("| 種別 | ベンダー | 対象製品 (CPE) | 対象バージョン |")
        blocks.append("| :---: | :--- | :--- | :--- |")

        items = list(grouped.items())
        for (part, vendor, ver_display), products in items[:max_cpe_rows]:
            prod_str = ", ".join(f"`{p}`" for p in products)
            blocks.append(f"| `{part}` | **{vendor}** | {prod_str} | {ver_display} |")

        if len(items) > max_cpe_rows:
            blocks.append("")
            blocks.append("<details>")
            blocks.append(f"<summary>生のCPE一覧をすべて表示（全 {len(cpes)} 件）</summary>\n")
            blocks.append("```text")
            blocks.extend(c.strip() for c in cpes if c.strip())
            blocks.append("```")
            blocks.append("</details>")

    return "\n".join(blocks)


def format_references_section(cve_id: str, jvn: dict | None, references: list[dict], notes: str) -> str:
    """一次情報・パッチ・アドバイザリリンクを整理して出力する"""
    links = []
    if jvn and jvn.get("link"):
        links.append(f"- **🇯🇵 JVN iPedia**: [{jvn.get('id', '詳細ページ')}]({jvn['link']})")
    links.append(f"- **🇺🇸 NVD**: [{cve_id}](https://nvd.nist.gov/vuln/detail/{cve_id})")
    links.append(f"- **🌐 CVE.org**: [{cve_id}](https://www.cve.org/CVERecord?id={cve_id})")

    # ベンダーアドバイザリやパッチ関連の重要リンクを優先抽出（最大5件）
    priority_tags = {"Vendor Advisory", "Patch", "Mitigation", "Exploit", "US Government Resource"}
    advisory_links = []
    other_links = []

    for ref in references or []:
        url = ref.get("url", "").strip()
        tags = ref.get("tags", [])
        if not url:
            continue
        tag_str = f" `[{', '.join(tags)}]`" if tags else ""
        entry = f"- [{url}]({url}){tag_str}"
        if any(t in priority_tags for t in tags):
            advisory_links.append(entry)
        else:
            other_links.append(entry)

    # KEV の notes に含まれるURLも補完
    if notes:
        for u in re.findall(r"https?://[^\s;]+", notes):
            if not any(u in x for x in advisory_links + other_links):
                advisory_links.append(f"- [{u}]({u}) `[KEV Note]`")

    links.extend(advisory_links[:5])

    lines = ["### 🔗 一次情報・アドバイザリ", *links]
    if other_links:
        lines.append("")
        lines.append("<details>")
        lines.append(f"<summary>その他の参考リンクを表示（+{len(other_links)} 件）</summary>\n")
        lines.extend(other_links[:15])
        lines.append("</details>")

    return "\n".join(lines)


def format_poc_section(pocs: list[dict]) -> str:
    """公開されているGitHub PoCを独立したセクションとして出力する"""
    if not pocs:
        return ""

    lines = ["### 🧨 公開PoC（GitHub）"]
    for p in pocs[:5]:
        stars = f" (⭐{p['stars']})" if p.get("stars") else ""
        desc = f" — {p['desc']}" if p.get("desc") else ""
        lines.append(f"- [{p['name']}]({p['url']}){stars}{desc}")

    if len(pocs) > 5:
        rest = pocs[5:]
        lines.append("")
        lines.append("<details>")
        lines.append(f"<summary>その他のPoCリポジトリを表示（+{len(rest)} 件）</summary>\n")
        for p in rest[:15]:
            stars = f" (⭐{p['stars']})" if p.get("stars") else ""
            lines.append(f"- [{p['name']}]({p['url']}){stars}")
        lines.append("</details>")

    lines.append("")
    lines.append("> ⚠️ *GitHub上のPoCにはマルウェアを含む偽物（Fake PoC）が紛れている場合があるため、検証時は必ずコード内容を確認し隔離環境で扱ってください。*")

    return "\n".join(lines)


def render_markdown(ym: str, month_data: dict, cwe_dict: dict[str, str]):
    os.makedirs(POSTS_DIR, exist_ok=True)
    md_path = os.path.join(POSTS_DIR, f"alert-{ym}.md")

    evaluated_items = []
    for v in sorted(
        month_data.values(),
        key=lambda x: (x.get("date_added", ""), x.get("cve_id", "")),
        reverse=True,
    ):
        is_target, triage_required, badges = evaluate_triage(v)
        if is_target:
            evaluated_items.append((v, triage_required, badges))

    rw_count = sum(1 for item, _, _ in evaluated_items if item.get("ransomware") == "Known")
    triage_count = sum(1 for _, triage_required, _ in evaluated_items if triage_required)

    lines = [
        "---",
        f'title: "💀 {ym} のRPE級・実悪用アラート（全{len(evaluated_items)}件）"',
        f"date: {evaluated_items[0][0]['first_seen'] if evaluated_items else NOW.strftime('%Y-%m-%dT%H:%M:%S+09:00')}",
        f"lastmod: {NOW.strftime('%Y-%m-%dT%H:%M:%S+09:00')}",
        "draft: false",
        "---",
        "",
        f"最終巡回チェック: `{NOW.strftime('%Y-%m-%d %H:%M JST')}` ｜ 対象: **全 {len(evaluated_items)} 件**（うち要トリアージ: **{triage_count} 件** / ランサムウェア悪用: **{rw_count} 件**）",
        "",
        "---",
        ""
    ]

    for item, triage_required, badges_list in evaluated_items:
        cve_id = item["cve_id"]
        vendor = item.get("vendor", "")
        product = item.get("product", "")
        vuln_name = item.get("vulnerability_name", "")
        details = item.get("cve_details", {})

        # 見出しバッジ
        title_badges = []
        if triage_required:
            title_badges.append("🔬 要フォレンジック")
        if item.get("ransomware") == "Known":
            title_badges.append("🦠 ランサム繁殖")
        if item.get("epss_up_diff", 0) >= 5.0:
            title_badges.append(f"🔺 UP! (+{item['epss_up_diff']:.1f}%)")
        if item.get("jvn_just_added"):
            title_badges.append("🆕 日本語補完")

        header_suffix = f" {' '.join(title_badges)}" if title_badges else ""
        lines.append(f"## [🚨](#{cve_id.lower()}) {cve_id} — {vendor} {product}{header_suffix}　{{#{cve_id.lower()}}}")
        if vuln_name:
            lines.append(f"**{vuln_name}**")
        lines.append("")

        # 1. サマリーテーブル
        badges_display = " / ".join(badges_list) if badges_list else "-"
        triage_str = (
            "🔬 **必要（BOD 26-04: パッチ前にログ保全・侵害調査を実施）**"
            if triage_required
            else "不要（通常の期限内パッチ適用で対応）"
        )
        cvss_str = format_cvss_inline(item, details.get("vectors", []))
        epss_str = format_epss_inline(item)
        cwe_str = format_cwe_inline(item.get("cwes", []), cwe_dict)
        capec_str = format_cwe_inline(details.get("capec", []), cwe_dict)
        zd_note = format_zeroday_note(details.get("date_published", ""), item.get("date_added", ""))
        kev_str = f"`{item.get('date_added', '-')}`（対策期限: **`{item.get('due_date', '-')}`**）{zd_note}"
        rw_str = "🦠 **Known（悪用確認済み）**" if item.get("ransomware") == "Known" else "Unknown"

        lines.extend([
            "| 項目 | 内容 |",
            "| :--- | :--- |",
            f"| **判定タグ** | {badges_display} |",
            f"| **BOD 26-04 トリアージ** | {triage_str} |",
            f"| **CVSS** | {cvss_str} |",
            f"| **EPSS (30日悪用確率)** | {epss_str} |",
            f"| **弱点タイプ (CWE)** | {cwe_str} |",
            f"| **攻撃パターン (CAPEC)** | {capec_str} |",
            f"| **ランサムウェア悪用** | {rw_str} |",
            f"| **KEV追加 / 期限** | {kev_str} |",
            ""
        ])

        # 2. 概要・推奨アクション
        lines.append("### 📝 脆弱性の概要と推奨対応")
        kev_desc = item.get("desc", "").strip()
        cve_desc = details.get("cve_desc", {})
        cve_en_desc = cve_desc.get("en", "").strip()
        cve_ja_desc = cve_desc.get("ja", "").strip()
        jvn = item.get("jvn")

        if cve_ja_desc:
            lines.append("#### 🇯🇵 日本語概要 (CNA)")
            lines.append(format_cve_text(cve_ja_desc))
            lines.append("")
        if jvn and jvn.get("title"):
            jvn_desc = jvn["desc"]
            if cve_ja_desc != jvn_desc:
                lines.append(f"#### 🇯🇵 日本語概要 (JVN)")
                lines.append(f"**{jvn['title']}** ([{jvn['id']}]({jvn['link']}))")
                lines.append("")
                lines.append(format_cve_text(jvn_desc))
                lines.append("")

        lines.append("#### 🇺🇸 英語要約 (KEV)")
        lines.append(format_cve_text(kev_desc))
        lines.append("")

        if cve_en_desc and cve_en_desc != kev_desc:
            lines.append("#### 📄 英語詳細 (CNA)")
            lines.append(format_cve_text(cve_en_desc))
            lines.append("")

        req_action = item.get("required_action", "").strip()
        if req_action:
            lines.append("#### 🛠️ CISA推奨アクション")
            lines.append(format_cve_text(req_action))
            lines.append("")

        for sol in details.get("solutions", []):
            lines.append("#### ✅ 公式の修正・対策情報 (Solutions)")
            lines.append(format_cve_text(sol))
            lines.append("")

        for wa in details.get("workarounds", []):
            lines.append("#### 🛡️ 一時回避策・緩和策 (Workarounds)")
            lines.append(format_cve_text(wa))
            lines.append("")

        # 3. CISA SSVC 評価
        ssvc_md = format_ssvc_section(details.get("ssvc"))
        if ssvc_md:
            lines.append(ssvc_md)
            lines.append("")

        # 4. 影響製品・CPE
        lines.append(format_affected_and_cpe_section(details.get("affected", []), details.get("cpes", [])))
        lines.append("")

        # 5. 公式の悪用観測情報 & 公開PoC
        if details.get("exploits"):
            lines.append("### ⚠️ 公式の悪用観測情報 (CNA / ADP)")
            for exp in details["exploits"]:
                lines.append(format_cve_text(exp))
                lines.append("")

        poc_md = format_poc_section(item.get("pocs", []))
        if poc_md:
            lines.append(poc_md)
            lines.append("")

        # 6. 一次情報・アドバイザリ
        lines.append(format_references_section(cve_id, jvn, details.get("references", []), item.get("notes", "")))
        lines.append("")
        lines.append("---")
        lines.append("")

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    print(f"[RENDERED] {md_path}")


def main():
    parser = argparse.ArgumentParser(description="JSONデータからアラートMarkdownを生成")
    parser.add_argument("--all", action="store_true", help="保存されているすべての月のJSONを再レンダリングする")
    parser.add_argument("--ym", type=str, help="指定した月（例: 2026-11）のみレンダリングする")
    args = parser.parse_args()

    target_months = []

    if args.ym:
        target_months = [args.ym]
    elif args.all:
        for path in sorted(glob.glob(os.path.join(DATA_DIR, "????-??.json"))):
            ym = os.path.splitext(os.path.basename(path))[0]
            target_months.append(ym)
    else:
        target_months = load_json(DIRTY_LIST_PATH, default=[])

    if not target_months:
        print("No months to render.")
        return

    cwe_dict = load_json(CWE_DICT_PATH, default={})

    for ym in target_months:
        month_data = load_json(os.path.join(DATA_DIR, f"{ym}.json"), default={})
        if month_data:
            render_markdown(ym, month_data, cwe_dict)


if __name__ == "__main__":
    main()
