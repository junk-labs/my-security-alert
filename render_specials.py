from collections import Counter
import glob
import math
import os
from datetime import datetime, timezone, timedelta

from render_md import (
    DATA_DIR,
    CWE_DICT_PATH,
    load_json,
    evaluate_triage,
    format_cve_text,
    format_cwe_inline,
    format_epss_inline,
    format_cvss_inline,
    format_zeroday_note,
    format_ssvc_section,
    format_affected_and_cpe_section,
    format_references_section,
    format_poc_section,
)

JST = timezone(timedelta(hours=9))
NOW = datetime.now(JST)
CHUNK_SIZE = 50


def get_peak_epss(item: dict) -> float:
    cur = item.get("epss") or 0.0
    peak = item.get("epss_max") or 0.0
    return max(float(cur), float(peak))


def load_all_cves() -> list[dict]:
    """全月のJSONから重複排除して最新状態のCVEリストを取得"""
    merged = {}
    for path in sorted(glob.glob(os.path.join(DATA_DIR, "????-??.json"))):
        month_data = load_json(path, default={})
        for cve_id, item in month_data.items():
            if cve_id not in merged or get_peak_epss(item) >= get_peak_epss(merged[cve_id]):
                merged[cve_id] = item
    return list(merged.values())


def build_vendor_ranking_line(items: list[dict], top_n: int = 5) -> str:
    """常連ベンダーTOP5の集計テキストを生成"""
    counts = Counter(
        (x.get("vendor") or "Unknown").strip()
        for x in items
        if (x.get("vendor") or "").strip()
    )
    if not counts:
        return ""
    top_str = " / ".join(f"**{vendor}**（{cnt}件）" for vendor, cnt in counts.most_common(top_n))
    return f"📊 **常連ベンダー TOP{top_n}**: {top_str}"


SPECIAL_FEATURES = [
    {
        "slug": "deep-holes",
        "title": "🕳️ 底なしセキュリティホール番付（EPSS 98%超え特級危険CVE）",
        "description": "CISA KEV掲載かつEPSS悪用予測スコアが98%以上に到達した、穴が深すぎる特級危険脆弱性ランキング",
        "lead": "KEV掲載かつ **EPSS最高値 98.0% 以上** を記録した「穴が深すぎる」特級危険脆弱性の番付です。",
        "badge_mode": "rank",
        "filter_fn": lambda x: get_peak_epss(x) >= 98.0,
        "sort_fn": lambda x: (get_peak_epss(x), x.get("date_added", ""), x.get("cve_id", "")),
    },
    {
        "slug": "ransomware",
        "title": "🦠 ランサムウェア悪用 特級警戒リスト（Known Ransomware）",
        "description": "CISA KEVでランサムウェア攻撃への悪用が確認（Known）された脆弱性の全件アーカイブ",
        "lead": "CISAにより **ランサムウェアキャンペーンでの悪用が確認済み（Known）** と認定された脆弱性リストです（新着順）。",
        "badge_mode": "num",
        "filter_fn": lambda x: x.get("ransomware") == "Known",
        "sort_fn": lambda x: (x.get("date_added", ""), get_peak_epss(x), x.get("cve_id", "")),
    },
]


def get_badge(idx: int, mode: str) -> str:
    if mode == "rank":
        return {1: "🥇 1位", 2: "🥈 2位", 3: "🥉 3位"}.get(idx, f"🕳️ #{idx}")
    return f"🦠 #{idx}"


def render_feature(spec: dict, all_items: list[dict], cwe_dict: dict):
    out_dir = os.path.join("content", spec["slug"])
    os.makedirs(out_dir, exist_ok=True)

    matched = sorted(
        [x for x in all_items if spec["filter_fn"](x)],
        key=spec["sort_fn"],
        reverse=True,
    )
    total_count = len(matched)
    if total_count == 0:
        print(f"[SKIP] {spec['slug']}: 0 items matched.")
        return

    vendor_line = build_vendor_ranking_line(matched, top_n=5)

    # _index.md を最新集計付きで更新
    index_path = os.path.join(out_dir, "_index.md")
    index_lines = [
        "---",
        f'title: "{spec["title"]}"',
        f'description: "{spec["description"]}"',
        "---",
        "",
        f"{spec['lead']}（現在 **全 {total_count} 件** 掲載 / 最終更新: {NOW.strftime('%Y-%m-%d')}）",
        "",
    ]
    if vendor_line:
        index_lines.extend([vendor_line, ""])

    with open(index_path, "w", encoding="utf-8") as f:
        f.write("\n".join(index_lines))

    # 古い vol-*.md を削除
    for old_file in glob.glob(os.path.join(out_dir, "vol-*.md")):
        os.remove(old_file)

    total_vols = math.ceil(total_count / CHUNK_SIZE)
    for v in range(total_vols):
        vol_num = v + 1
        chunk = matched[v * CHUNK_SIZE : (v + 1) * CHUNK_SIZE]
        start_idx = v * CHUNK_SIZE + 1
        end_idx = start_idx + len(chunk) - 1
        md_path = os.path.join(out_dir, f"vol-{vol_num:02d}.md")

        lines = [
            "---",
            f'title: "{spec["title"]} Vol.{vol_num}（{start_idx}〜{end_idx}件目 / 全{total_count}件）"',
            f"date: {NOW.strftime('%Y-%m-%dT%H:%M:%S+09:00')}",
            f"lastmod: {NOW.strftime('%Y-%m-%dT%H:%M:%S+09:00')}",
            f"weight: {vol_num}",
            "draft: false",
            "---",
            "",
            f"{spec['lead']}（全 **{total_count} 件** 中 **{start_idx}〜{end_idx} 件目** / 更新: {NOW.strftime('%Y-%m-%d')}）",
            "",
        ]
        if vendor_line:
            lines.extend([vendor_line, ""])

        lines.extend([
            "### 📋 一覧早見表（クリックで詳細へジャンプ）",
            "",
            "| No. | CVE ID | ベンダー / 製品 | 最高EPSS | ランサム | KEV登録日 |",
            "| :---: | :--- | :--- | :---: | :---: | :---: |",
        ])

        for idx, item in enumerate(chunk, start=start_idx):
            badge = get_badge(idx, spec["badge_mode"])
            cve_id = item["cve_id"]
            prod = f"{item.get('vendor', '')} {item.get('product', '')}".strip()
            peak = get_peak_epss(item)
            rw_icon = "🦠 Known" if item.get("ransomware") == "Known" else "-"
            added = item.get("date_added", "-")
            lines.append(f"| {badge} | [{cve_id}](#{cve_id.lower()}) | {prod} | **{peak:.2f}%** | {rw_icon} | `{added}` |")

        lines.extend(["", "---", ""])

        for idx, item in enumerate(chunk, start=start_idx):
            _, triage_required, badges_list = evaluate_triage(item)
            cve_id = item["cve_id"]
            vendor = item.get("vendor", "")
            product = item.get("product", "")
            vuln_name = item.get("vulnerability_name", "")
            details = item.get("cve_details", {})
            peak_epss = get_peak_epss(item)
            badge = get_badge(idx, spec["badge_mode"])

            lines.append(f"## [{badge}](#{cve_id.lower()}) {cve_id} — {vendor} {product}（最高EPSS: {peak_epss:.2f}%）　{{#{cve_id.lower()}}}")
            if vuln_name:
                lines.append(f"**{vuln_name}**")
            lines.append("")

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
                "",
            ])

            kev_desc = item.get("desc", "").strip()
            if kev_desc:
                lines.append("### 📝 脆弱性の概要")
                lines.append(format_cve_text(kev_desc))
                lines.append("")

            ssvc_md = format_ssvc_section(details.get("ssvc"))
            if ssvc_md:
                lines.append(ssvc_md)
                lines.append("")

            lines.append(format_affected_and_cpe_section(details.get("affected", []), details.get("cpes", [])))
            lines.append("")

            poc_md = format_poc_section(item.get("pocs", []))
            if poc_md:
                lines.append(poc_md)
                lines.append("")

            lines.append(format_references_section(cve_id, item.get("jvn"), details.get("references", []), item.get("notes", "")))
            lines.append("")
            lines.append("---")
            lines.append("")

        with open(md_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        print(f"[RENDERED] {md_path} ({len(chunk)} items)")


def main():
    cwe_dict = load_json(CWE_DICT_PATH, default={})
    all_items = load_all_cves()
    for spec in SPECIAL_FEATURES:
        render_feature(spec, all_items, cwe_dict)


if __name__ == "__main__":
    main()
