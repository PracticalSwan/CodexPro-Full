<p align="center"><img src="docs/favicon.svg" width="72" height="72" alt="CodexPro Full logo"></p>

# CodexPro Full

Connect ChatGPT, Claude Desktop or ZCode to your local development projects through MCP.

[![CI](https://img.shields.io/github/actions/workflow/status/PracticalSwan/CodexPro-Full/ci.yml?branch=main)](https://github.com/PracticalSwan/CodexPro-Full/actions) [![Release](https://img.shields.io/github/v/release/PracticalSwan/CodexPro-Full)](https://github.com/PracticalSwan/CodexPro-Full/releases)

[中文](README_ZH.md) · [Website](https://practicalswan.github.io/CodexPro-Full/) · [MIT License](LICENSE)

CodexPro Full runs on your computer, giving compatible MCP clients (ChatGPT, Claude Desktop, ZCode) access to the projects you explicitly allow. Requests travel through OpenAI Secure MCP Tunnel by default; file operations and commands run locally.

## What you can do

- **Understand a project:** read source, instructions, Git history and project files.
- **Develop and verify:** make guarded edits, run tests and review changes.
- **Continue work:** recover interrupted operations and track longer verification jobs.
- **Extend your workflow:** use optional CodeGraph, Testing Labs, Goals and local hooks.

## Quick start

**Requires Node.js 22+**, npm, and Git for repository workflows. Windows, Linux and macOS are supported; see the setup guide for the tested scope. ChatGPT needs custom MCP access; Claude Desktop (standard installer; the Microsoft Store build stores its config inside its app container) and ZCode connect via local stdio.

1. Follow [Getting started](GETTING_STARTED.md) to install the [latest release](https://github.com/PracticalSwan/CodexPro-Full/releases/latest) and configure the OpenAI tunnel.
2. Run `codexpro start` in your project directory.
3. Connect the tunnel in ChatGPT and open your workspace.

Start with a narrow project root and only the permissions you need. Full Bash is not an OS sandbox.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Getting started](GETTING_STARTED.md) | Install, connect and use CodexPro Full |
| [Features](FEATURES.md) | Tools, permissions, configuration and limits |
| [Workflows](docs/usage-workflows.md) | Editing, verification, multiple projects and recovery |
| [FAQ](FAQ.md) | Common setup and usage problems |
| [Security](SECURITY.md) | Trust boundaries, credentials and package verification |
| [Alternative transports](DOMAIN_SETUP.md) | ngrok, Cloudflare, Tailscale and local HTTP |
| [Contributing](CONTRIBUTING.md) | Development and contribution process |
| [Changelog](CHANGELOG.md) | Release history |

## License and credits

MIT-licensed independent fork of [rebel0789/codexpro](https://github.com/rebel0789/codexpro). Distributed as `codexpro-full` with the `codexpro` command. See [contributors](CONTRIBUTORS.md) and [license](LICENSE).
