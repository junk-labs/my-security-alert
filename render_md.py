import argparse
import glob
import json
import os
import re
from collections import defaultdict
from datetime import datetime, timezone, timedelta

JST = timezone(timedelta(hours=9))
NOW = datetime.now(JST)

DATA_DIR = "static/data"
POSTS_DIR = "content/posts"
DIRTY_LIST_PATH = os.path.join(DATA_DIR, "_dirty_months.json")
LOOKBACK_DAYS = 30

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


def format_ssvc_markdown(exp: str, auto: str, imp: str) -> str:
    """小文字化された exp, auto, imp から解説用のMarkdown文字列を生成する"""
    _, summary = SSVC_DECISION_MAP.get(
        (exp, auto, imp),
        ("Track", "🟢 **通常対応（Track）**: 通常の定期メンテナンスやパッチサイクルの中で対応してください。")
    )

    exp_title, exp_desc = SSVC_DETAILS["Exploitation"].get(exp, ("悪用状況：不明", "情報なし"))
    auto_title, auto_desc = SSVC_DETAILS["Automatable"].get(auto, ("自動化可能性：不明", "情報なし"))
    imp_title, imp_desc = SSVC_DETAILS["Technical Impact"].get(imp, ("技術的影響：不明", "情報なし"))

    md = f"""### SSVC 評価結果
{summary}

* **Exploitation: `{exp}`（{exp_title}）**
  * {exp_desc}
* **Automatable: `{auto}`（{auto_title}）**
  * {auto_desc}
* **Technical Impact: `{imp}`（{imp_title}）**
  * {imp_desc}
"""
    return md


def format_cpe_section(cpes: list[str], max_rows: int = 10) -> str:
    """'cpe:2.3:... (< 1.2.3)' 形式のリストを綺麗にまとめてMarkdown化する"""
    if not cpes:
        return "### 影響製品 (CPE)> *(CPE未採番・待機中)*"

    grouped = defaultdict(list)
    part_map = {"a": "📱 App", "o": "💻 OS", "h": "🔌 HW"}

    for raw_cpe in cpes:
        raw_cpe = raw_cpe.strip()
        if not raw_cpe:
            continue

        m = re.match(r'^(.+?)(?:\s+\((.+)\))?$', raw_cpe)
        cpe_uri = m.group(1)
        range_str = m.group(2)

        parts = re.split(r'(?<!\\):', cpe_uri)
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

    lines = [
        "### 影響製品 (CPE)",
        "| 種別 | ベンダー | 対象製品 | 対象バージョン |",
        "| :---: | :--- | :--- | :--- |"
    ]

    items = list(grouped.items())
    for (part, vendor, ver_display), products in items[:max_rows]:
        prod_str = ", ".join(f"`{p}`" for p in products)
        lines.append(f"| `{part}` | **{vendor}** | {prod_str} | {ver_display} |")

    if len(items) > max_rows:
        lines.append("")
        lines.append("<details>")
        lines.append(f"<summary>🔽 生のCPE一覧をすべて表示（全 {len(cpes)} 件）</summary>\n")
        lines.append("```text")
        lines.extend(c.strip() for c in cpes if c.strip())
        lines.append("```")
        lines.append("</details>")

    return "\n".join(lines)


def load_month_data(ym):
    path = os.path.join(DATA_DIR, f"{ym}.json")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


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

        # EPSS表示（変動＆MAX記録）
        epss_cur = item.get("epss")
        epss_max = item.get("epss_max")
        if epss_cur is not None:
            epss_text = f"**{epss_cur:.2f}%**"
            if item.get("epss_up_diff", 0) >= 5.0:
                epss_text += f" 🔥 **🔺 UP! (前回比 +{item['epss_up_diff']:.2f}%)**"
            if epss_max is not None and epss_max > epss_cur:
                epss_text += f" *(最高到達: {epss_max:.2f}%)*"
            if epss_cur >= 90:
                epss_text += " **☣ 侵入前提で調査。徹夜だぞ**"
            elif epss_cur >= 70:
                epss_text += " **💣 即時パッチ適用。すぐ起きろ**"
            elif epss_cur >= 40:
                epss_text += " **😡 翌朝に対応。二度寝する**"
            else:
                epss_text += " **⚠ ここに載ってる時点でヤバいぞ。起きろ**"
        else:
            epss_text = "N/A"
        lines.append(f"- **EPSS (30日悪用確率)**: {epss_text}")

        # ランサムウェア悪用フラグ表示
        rw = item.get("ransomware", "Unknown")
        if rw == "Known":
            lines.append("- **ランサムウェア悪用**: 🦠 **Known（悪用確認済み）**　🦠")

        lines.append(f"- **KEV追加日**: {item['date_added']} (対策期限: {item['due_date']})")

        # 影響製品
        aff = item.get("affected", [])
        if aff:
            aff_md = "\n- " + "\n- ".join(aff[:5])
            if len(aff) > 5:
                rest = aff[5:]
                rest_md = "\n".join(f"- {x}" for x in rest)
                aff_md += (
                    f"\n<details>\n<summary>他 {len(rest)} 件を表示</summary>\n\n"
                    f"{rest_md}\n\n</details>"
                )
        else:
            aff_md = " *(詳細未記載・一次情報を確認)*"
        lines.append(f"### **影響製品 / バージョン**\n{aff_md}\n")

        # CPE
        lines.append(format_cpe_section(item.get("cpes", [])))
        lines.append("")

        # JVN日本語 or 英語概要
        jvn = item.get("jvn")
        if jvn and jvn.get("title"):
            lines.append(f"- **🇯🇵 JVN日本語タイトル**: **{jvn['title']}** ([{jvn['id']}]({jvn['link']}))")
            lines.append(f"- **🇯🇵 日本語概要**: {jvn['desc']}")
            lines.append(f"- **🇺🇸 英語概要 (KEV)**: {item['desc']}")
        else:
            lines.append(f"- **概要 (KEV)**: {item['desc']} *(※JVN日本語未登録・自動監視中)*")

        # CISA SSVC表示
        ssvc = item.get("ssvc")
        if ssvc:
            exp = ssvc.get("Exploitation", "N/A").lower()
            auto = ssvc.get("Automatable", "N/A").lower()
            imp = ssvc.get("Technical Impact", "N/A").lower()

            ssvc_md = format_ssvc_markdown(exp, auto, imp)
            lines.append(ssvc_md)

        # リンク表示
        links = [
            f"- [NVD](https://nvd.nist.gov/vuln/detail/{cve_id})",
            f"- [CVE.org](https://www.cve.org/CVERecord?id={cve_id})"
        ]
        if jvn and jvn.get("link"):
            links.insert(0, f"- [JVN iPedia]({jvn['link']})")
        joined_links = "\n".join(links)
        lines.append(f"### 一次情報\n{joined_links}")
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
        if os.path.exists(DIRTY_LIST_PATH):
            with open(DIRTY_LIST_PATH, "r", encoding="utf-8") as f:
                target_months = json.load(f)

    if not target_months:
        print("No months to render.")
        return

    for ym in target_months:
        month_data = load_month_data(ym)
        if month_data:
            render_markdown(ym, month_data)


if __name__ == "__main__":
    main()
