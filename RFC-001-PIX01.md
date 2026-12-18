# RFC-001: PIX-01 — Inverse Ordinals Multi-Chain Executable Pixel Standard

- **Status**: Draft v1.0 (Reference Implementation Verified)
- **Authors**: Inverse Ordinals Open Protocol Contributors
- **Networks**: Solana (`0x01`), BNB Smart Chain (`0x02`), Base (`0x03`), Ethereum (`0x04`)
- **License**: MIT / Public Domain Specification

---

## 1. Abstract

Bitcoin Ordinals inscribed image bytes onto a blockchain. **Inverse Ordinals (`PIX-01`)** inverts the paradigm: it inscribes compact, cryptographically verifiable, multi-chain executable protocol packets invisibly inside the luminance frequency domain of ordinary internet images (PNG, JPEG, WebP).

Unlike naive LSB steganography or EXIF/PNG metadata chunks—which are instantly destroyed by X (Twitter), Discord, Telegram, and WhatsApp image re-encoding pipelines—`PIX-01` uses a **64×64 normalized checkerboard luminance differential carrier**, **3× spatial diversity spreading**, and **GF(256) Reed-Solomon forward error correction (`RS(170, 136)`)** to survive aggressive JPEG `4:2:0` re-compression (`Q=65–85`) and aspect-ratio-preserving image downscaling (`1024px → 512px`).

---

## 2. Threat Model & Strict Security Whitelist

Because arbitrary executable payloads hidden inside images could be abused for phishing or malicious approvals (`ERC-20 approve`, `setApprovalForAll`, arbitrary calldata), **`PIX-01` enforces a strict protocol-level whitelist of exactly four transparent, non-custodial action types**:

| Action ID | Name | Purpose | Security Invariant |
| :--- | :--- | :--- | :--- |
| `0x01` | `SWAP_INTENT` | Multi-chain DEX swap buy intent | Displays raw CA, chain, amount, slippage, live DexScreener verification; opens non-custodial DEX router (`Jupiter`, `PancakeSwap`, `Uniswap`). Zero hidden approvals. |
| `0x02` | `SIGNED_PROOF` | Anti-Photoshop cryptographic proof | Verifies real `Ed25519` (Solana) or `EIP-191 Secp256k1` (EVM) wallet signature locally. Bit-0 flag `FLAG_DEMO_KEY` prevents demo keys from ever spoofing real wallets. |
| `0x03` | `TIP_INTENT` | Direct non-custodial tip / payment | Displays raw recipient address, chain, amount, and memo in plain UI before any wallet interaction. |
| `0x04` | `AGENT_SKILL` | `x402` / `MCP` / `A2A` AI agent directive | Requires `https://` or `mcp://` URI scheme; rejects `javascript:`, `data:`, or arbitrary script schemes at frame-unpack level. |

Any unknown `action_id` MUST cause `unpack_pix01_frame()` to hard-fail and reject the frame.

---

## 3. Binary Wire Format (`136` Data Bytes → `170` RS Codeword Bytes)

```text
Offset   Size   Field         Description
---------------------------------------------------------------------
0        3      magic         ASCII "PX" + version 0x01 (0x50 0x58 0x01)
3        1      chain_id      1=Solana, 2=BSC, 3=Base, 4=Ethereum
4        1      action_id     1=SWAP_INTENT, 2=SIGNED_PROOF, 3=TIP_INTENT, 4=AGENT_SKILL
5        1      flags         bit 0: FLAG_DEMO_KEY (0x01)
6        1      payload_len   Valid payload bytes (0..125)
7        125    payload       Compact binary payload, zero-padded to 125 bytes
132      4      crc32         IEEE 802.3 CRC-32 (uint32 big-endian) over bytes [0..131]
---------------------------------------------------------------------
Total Data Frame:             136 bytes
RS Parity Suffix:             34 bytes (GF(2^8), primitive poly 0x11d, generator alpha=2)
Total Codeword:               170 bytes (1,360 bits; corrects up to 17 full corrupted bytes)
```

### 3.1 Canonical Signing Schema (`SIGNED_PROOF`)

To guarantee deterministic cross-chain verification across Solana and EVM wallets without custom binary parsers:

```text
PIX-01|PROOF|<CHAIN_UPPER>|<WALLET_ADDRESS>|<UNIX_TIMESTAMP>|<CLAIM_UTF8>
```

- **Solana (`0x01`)**: Raw 32-byte Ed25519 public key + 64-byte Ed25519 signature over UTF-8 canonical string.
- **EVM (`0x02` / `0x03` / `0x04`)**: Raw 20-byte address (lowercase hex in canonical string for cross-wallet EIP-55 interoperability) + 65-byte `EIP-191` (`personal_sign`) Secp256k1 signature verified via `ecrecover`.

---

## 4. Frequency-Domain Spatial Carrier (`64×64` Normalized Grid)

1. **Grid Mapping**: Any image of resolution `(W, H)` is partitioned into `64 × 64 = 4,096` normalized macro-blocks with integer bounds `xs[i] = floor(i * W / 64)` and `ys[i] = floor(i * H / 64)`. Because bounds scale proportionally with `(W, H)`, aspect-preserving social-media resizing preserves every block's relative alignment.
2. **Spatial Spreading**: The 4,096 macro-blocks are deterministically permuted via `Mulberry32(seed = 0x50495831)` Fisher-Yates shuffle. Each of the `1,360` codeword bits is embedded `3` times at indices `BLOCK_PERM[rep * 1360 + bit_idx]` (`rep ∈ {0, 1, 2}`, total `4,080` blocks).
3. **2×2 Checkerboard Luminance Differential**:
   Each macro-block is split into four equal sub-quadrants `Q00, Q01, Q10, Q11`. Using BT.601 luminance `Y = 0.299R + 0.587G + 0.114B`:

```text
D = (mean(Y_00) + mean(Y_11)) - (mean(Y_01) + mean(Y_10))
```
   - Bit `1` drives `D >= +M`; Bit `0` drives `D <= -M`.
   - Adjusting `R, G, B` equally preserves pixel hue/saturation while shifting `Y` purely in the low-mid spatial frequency band preserved by JPEG `4:2:0` quantization tables.
   - Differential symmetry cancels out global brightness shifts and smooth linear gradients.
4. **Soft-Decision Decoding**:
   For each bit, the decoder clamps each copy's measured `D` to `[-36, +36]` and sums across all 3 distant copies before hard thresholding (`sum >= 0 ? 1 : 0`), then executes Berlekamp-Massey + Chien + Forney Reed-Solomon correction and CRC-32 validation.

---

## 5. Multi-Chain Ecosystem & Extension Roadmap

- **Phase 1 (Live Reference)**: Open-source Python SDK, zero-dependency browser ES6 codec, web Studio/Decoder, Manifest V3 Chrome Extension (`x.com` hover scanner), and MCP server for AI agents (`Claude Code`, `Cursor`, `Windsurf`).
- **Phase 2**: On-chain 8-byte Short-ID registry (extreme thumbnail resilience down to `200px` avatars) + non-custodial multi-chain routing fee aggregation (`Jupiter`, `PancakeSwap`, `Uniswap`).
- **Phase 3**: Universal visual `x402` machine-to-machine payment & intent layer across social media feeds.
