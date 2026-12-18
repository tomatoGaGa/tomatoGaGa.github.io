# INVERSE ORDINALS (`PIX-01`)

> **Ordinals put images on-chain. Inverse Ordinals puts executable multi-chain protocols inside every image.**

[./og-card.png]

- **Live Studio & Decoder**: [https://tomatogaga.github.io](https://tomatogaga.github.io)
- **24/7 Live Torture-Test Feed**: [https://tomatogaga.github.io/live.html](https://tomatogaga.github.io/live.html)
- **Protocol Specification**: [RFC-001: PIX-01 Standard (Final v1.0)](./RFC-001-PIX01.md)
- **X (Twitter)**: [@PIX01Ordinals](https://x.com/PIX01Ordinals)

## Overview

Social platforms like X (Twitter), Discord, and Telegram strip EXIF/PNG metadata and aggressively re-encode images with JPEG `4:2:0` compression, breaking naive steganography.

**PIX-01** embeds compact, cryptographically verifiable protocol frames directly into the **64×64 normalized luminance frequency domain** of ordinary images (PNG, JPEG, WebP). Using **3× spatial diversity spreading** and **GF(256) Reed-Solomon forward error correction (`RS(170, 136)`)**, payloads survive JPEG `Q=65–85` compression and `512px` downscaling with zero metadata and zero backend servers—everything runs 100% locally in the browser.

## Strict 4-Action Security Whitelist

To eliminate hidden approvals or arbitrary calldata phishing, `unpackPix01Frame()` enforces a hard-coded whitelist of four transparent, non-custodial actions:

| Action ID | Type | Description |
| :--- | :--- | :--- |
| `0x01` | `SWAP_INTENT` | Multi-chain DEX swap intent (Base, Solana, BSC, Ethereum); opens whitelisted non-custodial routers only. |
| `0x02` | `SIGNED_PROOF` | Anti-Photoshop cryptographic proof verified locally via `EIP-191` (EVM) or `Ed25519` (Solana). |
| `0x03` | `TIP_INTENT` | Non-custodial transfer intent displaying raw recipient address, chain, amount, and memo. |
| `0x04` | `AGENT_SKILL` | `x402` / `MCP` / `A2A` AI agent directive restricted strictly to `https://` or `mcp://` schemes. |

## Base Mainnet Reference Token (`$PIX01`)

- **Network**: Base
- **Contract Address**: `0x08bd384e51865931a38e01f6cc3e680079c71c01`
- **Launchpad**: `o1.exchange` (permanently locked Uniswap v4 liquidity)

## Standalone Chrome Extension (`x.com` Hover Scanner)

1. Download [`pix01-chrome-extension.zip`](./pix01-chrome-extension.zip) and unzip it locally.
2. Open `chrome://extensions` in Chrome, Brave, or Edge and enable **Developer mode**.
3. Click **Load unpacked** and select the unzipped folder.
4. Browse `x.com` to detect and decode `PIX-01` frames locally in one click.

## Repository Layout

- `index.html` — Browser-local Pixel Studio & Decoder UI
- `live.html` — 24/7 continuous encode/compress/decode torture-test dashboard
- `pix01.js` — Zero-dependency ES6 `PIX-01` encoder, decoder, CRC-32, and `RS(170, 136)` implementation
- `crypto_local.js` — Local `EIP-191` & `Ed25519` signature generation and verification
- `app.js` / `config.js` — Frontend workbench logic and Base mainnet configuration
- `RFC-001-PIX01.md` — Full wire-format and threat-model specification
- `pix01-chrome-extension.zip` — Manifest V3 Chrome extension bundle

## License

MIT / Public Domain Specification — authored by [@PIX01Ordinals](https://x.com/PIX01Ordinals).
