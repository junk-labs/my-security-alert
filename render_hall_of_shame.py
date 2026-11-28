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

OUT_DIR = "content/hall-of-shame"
CHUNK_SIZE = 50
EPSS_THRESHOLD = 98.0


def get_peak_epss(item: dict) -> float:
    """現在値と過去最高値のうち大きい方のEPSS（%）を返す"""
    cur = item.get("epss") or 0.0
    peak = item.get("epss_max") or 0.0
    return max(float(cur), float(peak))


def get_rank_badge(rank: int) -> str:
    """順位に応じたメダル・バッジを返す"""
    return {
        1: "🥇 1位",
        2: "🥈 2位",
        3: "🥉 3位",
    }.get(rank, f"🏆 #{rank}")


def collect_shame_items() -> list[dict]:
    """全月のJSONを走査して殿堂入り条件（EPSS 98%以上）を抽出し、ランキング順に並べる"""
    matched = {}
    for path in sorted(glob.glob(os.path.join(DATA_DIR, "????-??.json"))):
        month_data = load_json(path, default={})
        for cve_id, item in month_data.items():
            if get_peak_epss(item) >= EPSS_THRESHOLD:
                # 複数月に重複データがある場合はEPSS最高値が高い方（同率なら最新データ）を採用
                if cve_id not in matched or get_peak_epss(item) >= get_peak_epss(matched[cve_id]):
                    matched[cve_id] = item

    # EPSS最高値が高い順 ＞ ランサムウェア悪用Known優先 ＞ KEV追加日が新しい順
    return sorted(
        matched.values(),
        key=lambda x: (
            get_peak_epss(x),
            1 if x.get("ransomware") == "Known" else 0,
            x.get("date_added", ""),
            x.get("cve_id", ""),
        ),
        reverse=True,
    )


def ensure_section_index():
    """セクションの _index.md が無ければ初期作成する"""
    os.makedirs(OUT_DIR, exist_ok=True)
    index_path = os.path.join(OUT_DIR, "_index.md")
    if not os.path.exists(index_path):
        content = "\n".join([
            "---",
            'title: "🏛️ セキュリティ恥の殿堂（EPSS 98%超え特級危険CVE番付）"',
            'description: "CISA KEV掲載かつEPSS悪用予測スコアが98%以上を記録した、悪名高き脆弱性の殿堂入りランキング"',
            "---",
            "",
            "CISA KEV（悪用が確認された脆弱性カタログ）に登録され、かつ **EPSS（30日以内の悪用予測確率）が 98.0% 以上** に到達した特級危険脆弱性の殿堂入りランキングです。",
            "",
            "「パッチを当てずに放置すると高確率で踏み抜かれる常連株」を、EPSS最高値順の番付形式でアーカイブしています。",
            "",
        ])
        with open(index_path, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"[CREATED] {index_path}")


def render_volume(vol_num: int, total_vols: int, items: list[dict], total_count: int, cwe_dict: dict):
    md_path = os.path.join(OUT_DIR, f"vol-{vol_num:02d}.md")
    start_rank = (vol_num - 1) * CHUNK_SIZE + 1
    end_rank = start_rank + len(items) - 1

    lines = [
        "---",
        f'title: "🏛️ セキュリティ恥の殿堂 Vol.{vol_num}（{start_rank}位〜{end_rank}位 / 全{total_count}件）"',
        f"date: {NOW.strftime('%Y-%m-%dT%H:%M:%S+09:00')}",
        f"lastmod: {NOW.strftime('%Y-%m-%dT%H:%M:%S+09:00')}",
        f"weight: {vol_num}",
        "draft: false",
        "---",
        "",
        f"KEV掲載かつ **EPSS最高値 {EPSS_THRESHOLD:.1f}% 以上** を記録した殿堂入り脆弱性ランキングです（全 **{total_count} 件** 中 **{start_rank}〜{end_rank} 位** / 最終更新: {NOW.strftime('%Y-%m-%d')}）。",
        "",
        "### 📊 ランキング早見表（クリックで詳細へジャンプ）",
        "",
        "| 順位 | CVE ID | ベンダー / 製品 | 最高EPSS | ランサム | KEV登録日 |",
        "| :---: | :--- | :--- | :---: | :---: | :---: |",
    ]

    # 冒頭のランキング早見表
    for idx, item in enumerate(items, start=start_rank):
        badge = get_rank_badge(idx)
        cve_id = item["cve_id"]
        prod = f"{item.get('vendor', '')} {item.get('product', '')}".strip()
        peak = get_peak_epss(item)
        rw_icon = "🦠 Known" if item.get("ransomware") == "Known" else "-"
        added = item.get("date_added", "-")
        lines.append(f"| {badge} | [{cve_id}](#{cve_id.lower()}) | {prod} | **{peak:.2f}%** | {rw_icon} | `{added}` |")

    lines.extend(["", "---", ""])

    # 各CVEの詳細カード
    for idx, item in enumerate(items, start=start_rank):
        _, triage_required, badges_list = evaluate_triage(item)
        cve_id = item["cve_id"]
        vendor = item.get("vendor", "")
        product = item.get("product", "")
        vuln_name = item.get("vulnerability_name", "")
        details = item.get("cve_details", {})
        peak_epss = get_peak_epss(item)
        badge = get_rank_badge(idx)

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
    print(f"[RENDERED] {md_path} ({len(items)} items)")


def main():
    ensure_section_index()
    cwe_dict = load_json(CWE_DICT_PATH, default={})
    shame_items = collect_shame_items()
    total_count = len(shame_items)

    if total_count == 0:
        print(f"[INFO] No items matched EPSS >= {EPSS_THRESHOLD}%")
        return

    total_vols = math.ceil(total_count / CHUNK_SIZE)

    # 順位変動や件数減少に備えて古い vol-*.md を一度クリーンアップ
    for old_file in glob.glob(os.path.join(OUT_DIR, "vol-*.md")):
        os.remove(old_file)

    for i in range(total_vols):
        chunk = shame_items[i * CHUNK_SIZE : (i + 1) * CHUNK_SIZE]
        render_volume(i + 1, total_vols, chunk, total_count, cwe_dict)


if __name__ == "__main__":
    main()
