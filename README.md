# revo

Reverse-engineering toolkit: MCP server, CLI, and HTTP API with pluggable provider backends.

Fork of [morluto/rea](https://github.com/morluto/rea) extended with Axe (Rizin), Capstone, counter-detection skills, and a lightweight JSON-RPC interface for pipeline integration.

## Providers

| Provider   | What it needs                             | Coverage                                          |
| ---------- | ----------------------------------------- | ------------------------------------------------- |
| Hopper     | Hopper Disassembler (macOS)               | Pseudocode, assembly, strings, symbols, calls     |
| Ghidra     | Headless Ghidra + JDK                     | Pseudocode, assembly, strings, symbols, calls     |
| IDA        | IDA Pro (bring-your-own)                  | Pseudocode, assembly, strings, symbols, calls     |
| Axe        | `brew install rizin`                      | Assembly, strings, symbols — no JVM required      |
| Capstone   | `pip3 install capstone lief`              | Disassembly and binary parsing                    |
| .NET       | None (static)                             | CIL instructions, metadata, build comparisons     |
| Android    | Headless JADX + JDK (Linux/macOS/Windows) | Manifest, classes, decompiled methods, references |
| JavaScript | Node.js + npm                             | Modules, imports, IPC boundaries, source maps     |
| Browser    | Chrome-family browser                     | Page structure, scripts, network, screenshots     |
| Firmware   | Binwalk / Unblob (Linux)                  | Regions, extraction, native handoffs              |
| EVM        | None (local hex/raw carrier)              | Dispatch selectors, byte offsets, mutability      |
| Process    | Linux/macOS PTY                           | Output, interactions, exit, filesystem diffs      |

## Quick start

**MCP server** (register with your agent):

```bash
npx -y @memjar/revo@latest mcp
```

**CLI**:

```bash
npm install --global @memjar/revo
revo --help
```

**HTTP API** (JSON-RPC over stdio, for pipeline integration):

```bash
revo-thin
```

Sends newline-delimited JSON requests, receives newline-delimited JSON responses. See `src/thin.ts` for the method catalog (`revo.ping`, `revo.disassemble`, `revo.parse_binary`, `revo.scrub_secrets`, `revo.fingerprint`, etc.).

## MCP registration (manual)

```json
{
  "mcpServers": {
    "revo": {
      "command": "npx",
      "args": ["-y", "@memjar/revo@latest", "mcp"]
    }
  }
}
```

## Skills

Additional RE skills live in `skill-src/`:

- `counter-re` — decoy detection and obfuscation heuristics
- `secrets-scrub` — credential and secret redaction
- `fingerprint-evade` — tool fingerprint stripping
- `gguf-inspection` — GGUF model file inspection
- `model-weight-re` — model weight reverse engineering
- `protocol-re` — binary protocol dissection

## Development

```bash
npm ci
npm run build:cached
npm test
```

Requirements: Node.js 22.x (>=22.19), 24.x (>=24.11), or 26+.

See [docs/installation.md](docs/installation.md) for provider setup, [docs/cli.md](docs/cli.md) for CLI reference, and [docs/mcp-contracts.md](docs/mcp-contracts.md) for MCP tool contracts.

## License

[MIT](LICENSE)
