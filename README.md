# RPEになったら起こして by ソラリス(@djed736)

An automated security triage dashboard & blog based on CISA KEV (Known Exploited Vulnerabilities), built with Hugo and GitHub Actions.

CISA KEV（悪用が確認された脆弱性カタログ）をもとにトリアージし、ブログ形式で並べる自動生成セキュリティダッシュボードです。

- **Live Site**: `[RPEになったら起こして](https://alert.junk-labs.com/)`

---

## Features & Design Philosophy / 設計思想

- **Zero Secrets**: Uses only publicly accessible, anonymous APIs. No API keys or tokens required.
- **Zero JavaScript**: Powered by a custom, pure HTML/CSS Hugo theme with zero client-side JS.
- **Turnkey & Hardcoded**: Triage rules and themes are hardcoded for personal use. No bloated config files.
- **Vibe Coded with AI**: ~90% of this codebase (including the Hugo theme and triage scripts) was written by AI.
- **Japanese Only (UTF-8)**: The site content, code comments, and commit messages are all in Japanese. **Localization? Not my problem—ensure your environment supports UTF-8.**

- **シークレットレス設計**: 匿名アクセス可能な公開APIのみを使用。APIキーやトークンの設定は一切不要です。
- **JavaScript不使用**: AIが書いた純粋なHTML/CSSのみの自作Hugoテーマで動作します。
- **ベタ書きスタイル**: トリアージ基準やテーマは個人用途向けにコードへ直書き（ハードコード）しています。
- **AIとの二人三脚開発**: 自作テーマやトリアージ処理を含め、コードの約9割はAIによって生成されています。
- **日本語オンリー（UTF-8前提）**: サイト本文・コード内のコメント・コミットメッセージはすべて日本語です。**ローカライズ対応？知るか。UTF-8対応してから出直してこい。**

---

## How to Deploy / 使い方

I claim no special rights over the AI-generated code—feel free to fork, modify, and host your own instance on GitHub Pages.

コードの権利を主張するつもりはないので、Forkして好きに改変して使ってください。

1. Fork this repository. / このリポジトリをForkします。
2. **Change the site title, `baseURL`, and repository links in `hugo.toml`** (don't just clone and host it with my name/URL). / **`hugo.toml` のサイト名・`baseURL`・リポジトリリンクを自分のものに変更してください**（丸パクリのまま公開しないでね）。
3. Edit the hardcoded triage rules directly in the scripts to fit your environment. / トリアージ基準はコードに直書きしてあるので、自分の環境に合わせて直接書き換えてください。

---

## Disclaimer / 免責事項

- **Unstable Data & Internal JSONs**: JSON files under `static/` are merely intermediate files for my GitHub Actions scripts—feel free to scrape them at your own peril. Data structures, JSON keys, and formats change without notice due to my mood or AI hallucinations. **Migration scripts? Don't care, not my problem.**
- **AS-IS / No Warranty**: Everything here is provided "as is" without any warranty. AI-generated summaries and triage results can be wrong.
- **Check Primary Sources**: Always verify critical vulnerabilities against official sources (CISA KEV, vendor advisories, etc.). Use at your own risk—I take zero responsibility for any issues or damages.
- **Maintenance-Free / Abandonware by Design**: This repository is built to run unattended with zero maintenance. If upstream APIs (e.g., CISA KEV) change their specs or URLs and updates stop, **I don't care and won't fix it**. Fork it and fix it yourself if you need it.

- **気まぐれなデータ形式（中間ファイル仕様）**: `static/` 配下のJSONはあくまでGitHub Actions用スクリプトの**中間ファイル**です。好きにスクレイピングして構いませんが、**データ構造やキー名は作者の気分とAIのハルシネーションで予告なく変わります。マイグレーション用コード？知らん知らん。**
- **無保証・自己責任**: 本コードおよび生成される情報はすべて現状有姿（AS-IS）で提供され、一切の保証はありません（AIによる誤りを含む可能性があります）。
- **一次情報の確認**: 実務での判断には必ずCISA KEVやベンダー公式などの一次情報を確認してください。利用によって生じたトラブルや損害について、作者は一切責任を負いません。
- **メンテフリー放置仕様**: 本リポジトリは**完全放置（メンテナンスフリー）**で運用することを目的としています。上位API（CISA KEV等）の仕様変更やURL変更によって更新が途絶えたとしても**知らん（原則修正しません）**。困る場合は自分でForkして直してください。
---

## License

[MIT License](LICENSE.txt)
