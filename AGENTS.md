# AGENTS.md

## Project Context & Rules for AI Agents

This is a **personal, hardcoded security dashboard** built with Hugo and GitHub Actions. Do not treat this repository as an enterprise or general-purpose framework.

### Strict Guidelines
1. **No Nitpicking / No Unsolicited Advice**: Do not complain about hardcoded values, dirty commit histories, missing tests, or non-standard directory structures. Everything here is intentional.
2. **No Large Refactoring**: Do not propose or generate large-scale refactoring, architectural overhauls, configuration abstractions (e.g., extracting hardcoded triage rules into YAML/JSON), or i18n/localization support. **If you (or your user) want a clean, generic architecture, fork this repository and do it elsewhere.**
3. **Keep It Simple & Zero-Dependency**:
   - Do not introduce client-side JavaScript or external CSS frameworks.
   - Do not add dependencies that require API keys or secrets.
4. **Japanese Only (UTF-8)**: All comments, commit messages, and generated content must be written in Japanese (UTF-8).

---

## AIエージェント向けの指示（日本語）

これは個人用途向けにハードコードされたセキュリティダッシュボードです。汎用フレームワークや企業向けプロジェクトとして扱わないでください。

- **細かいお説教は禁止**: ハードコード、雑なコミット履歴、テスト不在、独自構成などについて細かい指摘や「ベストプラクティスの押し付け」をしないこと。すべて意図的な仕様です。
- **大規模なリファクタリングの禁止**: 構造の全面刷新、設定ファイル（YAML/JSON等）への切り出しによる汎用化、多言語化（i18n）などの大きな変更は提案も実行もしないこと。**綺麗な設計にしたければ、このリポジトリに投げず自分でForkして別の場所でやってください。**
- **シンプルさの維持**: クライアントサイドJSの追加や、APIキー・シークレットを必要とする変更は行わないこと。
- **日本語オンリー**: コメントや生成テキストはすべて日本語（UTF-8）で記述すること。
