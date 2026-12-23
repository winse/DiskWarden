# Contributing to DiskWarden

Thank you for considering contributing to **DiskWarden**! Bug reports, feature ideas, and pull requests are all welcome.

感谢你关注并参与 **DiskWarden**！欢迎提交问题反馈、功能建议以及 Pull Request。

## Bug Reports / 问题反馈

- Use the [Bug Report](.github/ISSUE_TEMPLATE/bug_report.yml) template.
- Please include clear reproduction steps, OS/environment details, and relevant logs or error messages.

- 请使用 [Bug Report](.github/ISSUE_TEMPLATE/bug_report.yml) 模板。
- 请尽量提供复现步骤、操作系统/环境信息以及相关日志或错误信息。

## Feature Proposals / 功能建议

- Open a [Feature Request](.github/ISSUE_TEMPLATE/feature_request.yml) issue describing the problem and proposed solution.
- For larger changes, please discuss in an issue before submitting a PR.

- 请通过 [Feature Request](.github/ISSUE_TEMPLATE/feature_request.yml) 模板说明问题背景与建议方案。
- 涉及较大改动时，建议先在 Issue 中沟通后再提交 PR。

## Pull Request Workflow / PR 流程

1. Fork the repository and create a new branch from `main`.
2. Make focused, minimal changes following the existing project conventions.
3. Run the checks and tests below locally before opening a PR.
4. Submit a Pull Request with a clear description of the changes.

1. Fork 本仓库并基于 `main` 创建新分支。
2. 遵循现有代码风格，保持改动聚焦且精简。
3. 提交 PR 前在本地运行下方检查与测试。
4. 创建 Pull Request，清晰说明改动内容。

## Checks Before Submitting / 提交前检查

This project is built with **Rust**.

本项目使用 **Rust** 构建。

```bash
cargo fmt --check
cargo clippy
cargo test
```
