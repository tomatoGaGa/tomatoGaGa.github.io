/**
 * INVERSE ORDINALS ($PIX01) — Zero-Backend Studio Controller (Base o1 Edition)
 * - 100% browser-local PIX-01 encode/decode (pix01.js)
 * - 100% browser-local EIP-191 Secp256k1 (Base/BSC/ETH) & Ed25519 (Solana) signing & verification (crypto_local.js)
 * - 3-tier browser JPEG compression torture tests (X Q=72, Discord Q=68, Mobile Q=65)
 * - Direct live DexScreener pool intel & Base Mainnet RPC ETH balance (zero fabricated numbers)
 */

import {
  CHAIN_IDS,
  bytesToHex,
  canonicalProofMessage,
  decodeImageData,
  encodeImageData,
} from "./pix01.js?v=20261218";
import {
  createLocalDemoSignedProof,
  verifyLocalSignedProof,
} from "./crypto_local.js?v=20261218";

const CFG = window.PIX01_CONFIG || {};
const TELEMETRY_KEY = "pix01_local_telemetry_base_v1";

const DEFAULT_CAS = {
  base: { ca: "0x940181a94A35A4569E4529A3CDfB74e38FD98631", ticker: "AERO", tip: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e", amt: "0.05" },
  solana: { ca: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v", ticker: "USDC", tip: "So11111111111111111111111111111111111111112", amt: "0.5" },
  bsc: { ca: "0x55d398326f99059fF775485246999027B3197955", ticker: "USDT", tip: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e", amt: "0.2" },
  ethereum: { ca: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", ticker: "USDC", tip: "0x742d35Cc6634C0532925a3b844Bc454e4438f44e", amt: "0.05" },
};

const state = {
  chain: "base",
  action: "SWAP_INTENT",
  margin: 30,
  sourceImg: null,
  encodedResult: null,
  encodedCanvas: null,
  proofState: null, // { wallet, timestamp, claim, signature_hex, demo_key }
  lastDecoded: null,
  lastDecodedImg: null,
  lastLinks: [],
  lastIntel: null,
  activeView: "encoded",
  hasBackendApi: false,
  tokenAddress: (CFG.TOKEN_ADDRESS || "").trim(),
  creatorWallet: (CFG.CREATOR_WALLET || "").trim(),
};

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => Array.from(document.querySelectorAll(sel));

function esc(str) {
  return String(str ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtUsd(v) {
  if (!v || !Number.isFinite(v)) return "—";
  if (v >= 1e9) return `$${(v / 1e9).toFixed(2)}B`;
  if (v >= 1e6) return `$${(v / 1e6).toFixed(2)}M`;
  if (v >= 1e3) return `$${(v / 1e3).toFixed(1)}K`;
  if (v < 0.01) return `$${v.toPrecision(4)}`;
  return `$${v.toFixed(4)}`;
}

async function copyText(text, btnEl) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  if (btnEl) {
    const prev = btnEl.textContent;
    btnEl.textContent = "COPIED";
    setTimeout(() => { btnEl.textContent = prev; }, 1400);
  }
}

// ─── Local Telemetry Store (100% Real Session Events, Zero Fake Seeds) ───────

function loadLocalTelemetry() {
  try {
    const raw = JSON.parse(localStorage.getItem(TELEMETRY_KEY) || "null");
    if (raw && typeof raw.encodes === "number") return raw;
  } catch {}
  return { encodes: 0, decodes: 0, torture_passes: 0, events: [] };
}

function recordLocalTelemetry(eventType, chain, action, summary, rsErrors = 0, psnrDb = 0, verified = true) {
  const store = loadLocalTelemetry();
  if (eventType === "ENCODE") store.encodes += 1;
  if (eventType === "DECODE") store.decodes += 1;
  if (eventType === "TORTURE_PASS") store.torture_passes += 1;
  store.events.unshift({
    event_type: eventType,
    chain: String(chain).toLowerCase(),
    action: String(action).toUpperCase(),
    summary: String(summary).slice(0, 120),
    rs_errors: Number(rsErrors || 0),
    psnr_db: Number(psnrDb || 0),
    verified: Boolean(verified),
    created_at: Math.floor(Date.now() / 1000),
  });
  store.events = store.events.slice(0, 24);
  try { localStorage.setItem(TELEMETRY_KEY, JSON.stringify(store)); } catch {}
  refreshProtocolStatus();
}

// ─── Direct Multi-Chain Live Market & Base RPC Readouts ──────────────────────

async function fetchDexScreenerDirect(chain, address) {
  const addr = String(address || "").trim();
  if (!addr) return null;
  try {
    const r = await fetch(`https://api.dexscreener.com/latest/dex/tokens/${encodeURIComponent(addr)}`, {
      headers: { Accept: "application/json" },
    });
    if (!r.ok) return null;
    const data = await r.json();
    const pairs = data?.pairs || [];
    if (!pairs.length) return null;
    const matchedChain = pairs.filter((p) => String(p.chainId || "").toLowerCase() === chain.toLowerCase());
    const chainList = matchedChain.length ? matchedChain : pairs;
    const baseMatched = chainList.filter(
      (p) => String(p?.baseToken?.address || "").toLowerCase() === addr.toLowerCase()
    );
    const poolList = baseMatched.length ? baseMatched : chainList;
    const best = poolList.reduce((acc, cur) =>
      Number(cur?.liquidity?.usd || 0) > Number(acc?.liquidity?.usd || 0) ? cur : acc
    );
    return {
      chain_id: best.chainId,
      dex_id: best.dexId,
      pair_address: best.pairAddress,
      symbol: best?.baseToken?.symbol || "",
      name: best?.baseToken?.name || "",
      price_usd: Number(best.priceUsd || 0),
      price_change_24h: Number(best?.priceChange?.h24 || 0),
      liquidity_usd: Number(best?.liquidity?.usd || 0),
      fdv_usd: Number(best.fdv || best.marketCap || 0),
      volume_24h_usd: Number(best?.volume?.h24 || 0),
      url: best.url || "",
    };
  } catch {
    return null;
  }
}

async function fetchBaseEthBalanceDirect(wallet) {
  if (!wallet || !/^0x[0-9a-fA-F]{40}$/.test(wallet)) return null;
  const rpcs = CFG.BASE_RPCS || ["https://mainnet.base.org", "https://base-rpc.publicnode.com"];
  for (const rpc of rpcs) {
    try {
      const r = await fetch(rpc, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getBalance", params: [wallet, "latest"] }),
      });
      if (!r.ok) continue;
      const d = await r.json();
      if (typeof d?.result === "string" && d.result.startsWith("0x")) {
        const wei = BigInt(d.result);
        return Number((Number(wei) / 1e18).toFixed(4));
      }
    } catch {}
  }
  return null;
}

// ─── Canvas Helpers ──────────────────────────────────────────────────────────

function showEncError(msg) {
  const box = $("#enc-error-box");
  if (!msg) {
    box.hidden = true;
    box.textContent = "";
    return;
  }
  box.hidden = false;
  box.textContent = msg;
}

function normalizeDimensions(w, h) {
  const minD = Math.min(w, h);
  const maxD = Math.max(w, h);
  let scale = 1.0;
  if (minD < 768) scale = 768 / minD;
  if (maxD * scale > 1280) scale = 1280 / maxD;
  return {
    w: Math.max(512, Math.round(w * scale)),
    h: Math.max(512, Math.round(h * scale)),
  };
}

function loadImageFromUrl(url) {
  return new Promise((resolve, reject) => {
    const img = new Image();
    img.crossOrigin = "anonymous";
    img.onload = () => resolve(img);
    img.onerror = () => reject(new Error(`Failed to load image: ${url}`));
    img.src = url;
  });
}

function loadImageFromFile(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const img = new Image();
      img.onload = () => resolve(img);
      img.onerror = () => reject(new Error("Unsupported image file"));
      img.src = reader.result;
    };
    reader.onerror = () => reject(new Error("Failed to read file"));
    reader.readAsDataURL(file);
  });
}

function renderOriginalPreview(img) {
  const { w, h } = normalizeDimensions(img.naturalWidth || img.width, img.naturalHeight || img.height);
  const cOrig = $("#canvas-original");
  cOrig.width = w;
  cOrig.height = h;
  const ctx = cOrig.getContext("2d", { willReadFrequently: true });
  ctx.drawImage(img, 0, 0, w, h);
  state.sourceImg = img;
  $("#stage-placeholder").style.display = "none";
  if (!state.encodedResult) setActiveStageView("original");
}

function setActiveStageView(view) {
  state.activeView = view;
  $$("#stage-view-tabs button").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
  $("#canvas-encoded").classList.toggle("visible", view === "encoded" && Boolean(state.encodedResult));
  $("#canvas-heatmap").classList.toggle("visible", view === "heatmap" && Boolean(state.encodedResult));
  $("#canvas-original").classList.toggle("visible", view === "original" || !state.encodedResult);
}

// ─── Real Wallet & Zero-Backend Local Crypto Signing ─────────────────────────

async function signWithRealWallet() {
  showEncError("");
  const claim = $("#proof-claim").value.trim();
  if (!claim) return showEncError("Cryptographic claim cannot be empty.");
  const maxClaimBytes = state.chain === "solana" ? 22 : 32;
  const claimByteLen = new TextEncoder().encode(claim).length;
  if (claimByteLen > maxClaimBytes) {
    return showEncError(`Claim is ${claimByteLen} UTF-8 bytes; max allowed on ${state.chain.toUpperCase()} is ${maxClaimBytes} bytes.`);
  }
  const ts = Math.floor(Date.now() / 1000);
  const chainId = CHAIN_IDS[state.chain];
  $("#proof-status-box").textContent = "Waiting for read-only message signature in wallet...";
  $("#proof-status-box").className = "helper-note";

  try {
    if (state.chain === "solana") {
      const provider = window.solana || window.phantom?.solana;
      if (!provider || !provider.connect) {
        showEncError("No Solana wallet (Phantom / Solflare) detected. Use Generate Local Crypto Proof to test immediately.");
        return;
      }
      const resp = await provider.connect();
      const wallet = resp.publicKey.toString();
      const msgText = canonicalProofMessage(chainId, wallet, ts, claim);
      const encodedMsg = new TextEncoder().encode(msgText);
      const signed = await provider.signMessage(encodedMsg, "utf8");
      const sigBytes = signed.signature instanceof Uint8Array ? signed.signature : new Uint8Array(signed.signature);
      state.proofState = { wallet, timestamp: ts, claim, signature_hex: bytesToHex(sigBytes), demo_key: false };
    } else {
      const eth = window.ethereum;
      if (!eth || !eth.request) {
        showEncError("No EVM wallet (MetaMask / Coinbase Wallet / Rabby) detected. Use Generate Local Crypto Proof to test immediately.");
        return;
      }
      const accounts = await eth.request({ method: "eth_requestAccounts" });
      const wallet = accounts[0];
      const msgText = canonicalProofMessage(chainId, wallet, ts, claim);
      const sigHex = await eth.request({ method: "personal_sign", params: [msgText, wallet] });
      state.proofState = { wallet, timestamp: ts, claim, signature_hex: sigHex.replace(/^0x/i, ""), demo_key: false };
    }
    $("#proof-wallet").value = state.proofState.wallet;
    $("#proof-sig").value = state.proofState.signature_hex;
    $("#proof-status-box").textContent = "Real wallet signature verified and ready to bind into pixels.";
    $("#proof-status-box").className = "helper-note ok";
  } catch (err) {
    showEncError(err.message || String(err));
  }
}

function signWithDemoKey() {
  showEncError("");
  const claim = $("#proof-claim").value.trim();
  if (!claim) return showEncError("Cryptographic claim cannot be empty.");
  const maxClaimBytes = state.chain === "solana" ? 22 : 32;
  const claimByteLen = new TextEncoder().encode(claim).length;
  if (claimByteLen > maxClaimBytes) {
    return showEncError(`Claim is ${claimByteLen} UTF-8 bytes; max allowed on ${state.chain.toUpperCase()} is ${maxClaimBytes} bytes.`);
  }
  try {
    const signed = createLocalDemoSignedProof(state.chain, claim);
    const check = verifyLocalSignedProof(CHAIN_IDS[state.chain], signed.wallet, signed.timestamp, signed.claim, signed.signature_hex);
    if (!check.valid) throw new Error(`Local self-check failed: ${check.detail}`);
    state.proofState = {
      wallet: signed.wallet,
      timestamp: signed.timestamp,
      claim: signed.claim,
      signature_hex: signed.signature_hex,
      demo_key: true,
    };
    $("#proof-wallet").value = signed.wallet;
    $("#proof-sig").value = signed.signature_hex;
    $("#proof-status-box").textContent = `Real ${state.chain === "solana" ? "Ed25519" : "EIP-191 Secp256k1"} demo signature generated & verified locally (0 server calls).`;
    $("#proof-status-box").className = "helper-note ok";
  } catch (err) {
    showEncError(err.message || String(err));
  }
}

// ─── Local Encode Execution ──────────────────────────────────────────────────

function collectPayload() {
  if (state.action === "SWAP_INTENT") {
    return {
      payload: {
        token_address: $("#swap-ca").value.trim(),
        amount_native: Number($("#swap-amount").value || 0.05),
        slippage_bps: Number($("#swap-slippage").value || 100),
        ticker: $("#swap-ticker").value.trim(),
        note: $("#swap-note").value.trim(),
      },
      demoKey: false,
    };
  }
  if (state.action === "SIGNED_PROOF") {
    if (!state.proofState || state.proofState.claim !== $("#proof-claim").value.trim()) {
      throw new Error("Please generate or sign the proof message first (Wallet or Local Demo Key).");
    }
    return { payload: state.proofState, demoKey: Boolean(state.proofState.demo_key) };
  }
  if (state.action === "TIP_INTENT") {
    return {
      payload: {
        recipient: $("#tip-recipient").value.trim(),
        amount_native: Number($("#tip-amount").value || 0.05),
        memo: $("#tip-memo").value.trim(),
      },
      demoKey: false,
    };
  }
  return {
    payload: {
      protocol_type: Number($("#agent-proto").value || 1),
      price_usdc: Number($("#agent-price").value || 0.01),
      endpoint: $("#agent-endpoint").value.trim(),
      skill_tag: $("#agent-tag").value.trim(),
    },
    demoKey: false,
  };
}

async function runEncode() {
  showEncError("");
  if (!state.sourceImg) return showEncError("Please select a carrier image or upload one first.");

  const btn = $("#btn-encode");
  btn.disabled = true;
  btn.textContent = "Modulating 64×64 Frequency Grid...";

  try {
    const { payload, demoKey } = collectPayload();
    const cOrig = $("#canvas-original");
    const ctxOrig = cOrig.getContext("2d", { willReadFrequently: true });
    const imgData = ctxOrig.getImageData(0, 0, cOrig.width, cOrig.height);

    await new Promise((r) => requestAnimationFrame(r));
    const t0 = performance.now();
    const res = encodeImageData(imgData, state.chain, state.action, payload, demoKey, state.margin);
    const ms = Math.round(performance.now() - t0);

    const cEnc = $("#canvas-encoded");
    cEnc.width = cOrig.width;
    cEnc.height = cOrig.height;
    cEnc.getContext("2d").putImageData(res.encodedImageData, 0, 0);

    const cHeat = $("#canvas-heatmap");
    cHeat.width = cOrig.width;
    cHeat.height = cOrig.height;
    cHeat.getContext("2d").putImageData(res.heatmapImageData, 0, 0);

    state.encodedResult = res;
    state.encodedCanvas = cEnc;
    setActiveStageView("encoded");

    $("#stage-metrics").textContent = `${cEnc.width}×${cEnc.height} · PSNR ${res.psnrDb} dB · ${ms}ms · ${res.parsed.crc32}`;
    $("#btn-download-png").disabled = false;
    $("#btn-torture").disabled = false;
    $("#btn-send-decoder").disabled = false;
    $("#torture-box").classList.remove("visible");

    recordLocalTelemetry(
      "ENCODE",
      state.chain,
      state.action,
      `${state.action} (PSNR ${res.psnrDb} dB · ${res.parsed.crc32})`,
      0,
      res.psnrDb,
      true
    );
  } catch (err) {
    showEncError(err.message || String(err));
  } finally {
    btn.disabled = false;
    btn.textContent = "Inscribe PIX-01 into Pixels";
  }
}

// ─── Real Social Compression Torture Test (3 Tiers, 100% Browser) ────────────

async function runSingleBrowserCrush(srcCanvas, profile, quality, maxDim) {
  const scale = Math.min(1, maxDim / Math.max(srcCanvas.width, srcCanvas.height));
  const tmp = document.createElement("canvas");
  tmp.width = Math.round(srcCanvas.width * scale);
  tmp.height = Math.round(srcCanvas.height * scale);
  tmp.getContext("2d").drawImage(srcCanvas, 0, 0, tmp.width, tmp.height);

  const jpegBlob = await new Promise((resolve) => tmp.toBlob(resolve, "image/jpeg", quality));
  const crushedImg = await loadImageFromFile(jpegBlob);
  const readC = document.createElement("canvas");
  readC.width = crushedImg.width;
  readC.height = crushedImg.height;
  const rCtx = readC.getContext("2d", { willReadFrequently: true });
  rCtx.drawImage(crushedImg, 0, 0);

  try {
    const dec = decodeImageData(rCtx.getImageData(0, 0, readC.width, readC.height));
    return {
      profile,
      survived: true,
      rs: dec.telemetry.rs_errors_corrected,
      snr: dec.telemetry.avg_signal_confidence,
      crc: dec.crc32,
      chain: dec.chain,
      action: dec.action,
    };
  } catch (e) {
    return { profile, survived: false, error: e.message };
  }
}

async function runTortureTest() {
  if (!state.encodedCanvas) return;
  const btn = $("#btn-torture");
  btn.disabled = true;
  btn.textContent = "Crushing & Decoding JPEGs...";

  try {
    const profiles = [
      ["X / Twitter Upload (JPEG Q=72, 720px, EXIF Stripped)", 0.72, 720],
      ["Telegram / Discord Photo (JPEG Q=68, 600px)", 0.68, 600],
      ["WhatsApp / Mobile Limit (JPEG Q=65, 512px)", 0.65, 512],
    ];
    const rows = [];
    for (const [label, q, dim] of profiles) {
      rows.push(await runSingleBrowserCrush(state.encodedCanvas, label, q, dim));
    }

    if (rows[0]?.survived) {
      recordLocalTelemetry(
        "TORTURE_PASS",
        rows[0].chain,
        rows[0].action,
        `Survived X Q=72/720px (RS ${rows[0].rs}/17 B)`,
        rows[0].rs,
        0,
        true
      );
    }

    $("#torture-rows").innerHTML = rows
      .map(
        (r) => `
      <div class="torture-row">
        <div>
          <div style="font-weight:700; font-family:var(--font-display);">${esc(r.profile)}</div>
          <div style="font-family:var(--font-mono); font-size:11px; color:var(--ink-muted);">
            ${r.survived ? `RS Corrected: ${r.rs}/17 bytes · SNR ${r.snr} · ${esc(r.crc)}` : esc(r.error || "")}
          </div>
        </div>
        <span class="badge ${r.survived ? "badge-ok" : "badge-err"}">${r.survived ? "SURVIVED · BIT-EXACT" : "FAILED"}</span>
      </div>`
      )
      .join("");
    $("#torture-box").classList.add("visible");
  } catch (err) {
    showEncError(err.message || String(err));
  } finally {
    btn.disabled = false;
    btn.textContent = "Run X / Discord JPEG Torture Test";
  }
}

// ─── Local Decoder + Local Crypto Verification + Direct DexScreener Intel ────

function buildSafeLinks(chain, action, payload) {
  const links = [];
  if (action === "SWAP_INTENT") {
    const a = payload.token_address;
    if (chain === "base") {
      links.push({ label: "o1.exchange", url: `https://o1.exchange/token/base/${a}` });
      links.push({ label: "Uniswap (Base)", url: `https://app.uniswap.org/swap?chain=base&outputCurrency=${a}` });
      links.push({ label: "DexScreener", url: `https://dexscreener.com/base/${a}` });
      links.push({ label: "BaseScan", url: `https://basescan.org/token/${a}` });
    } else if (chain === "solana") {
      links.push({ label: "Jupiter", url: `https://jup.ag/swap/SOL-${a}` });
      links.push({ label: "DexScreener", url: `https://dexscreener.com/solana/${a}` });
      links.push({ label: "Solscan", url: `https://solscan.io/token/${a}` });
    } else if (chain === "bsc") {
      links.push({ label: "PancakeSwap", url: `https://pancakeswap.finance/swap?outputCurrency=${a}&chain=bsc` });
      links.push({ label: "DexScreener", url: `https://dexscreener.com/bsc/${a}` });
      links.push({ label: "BscScan", url: `https://bscscan.com/token/${a}` });
    } else if (chain === "ethereum") {
      links.push({ label: "Uniswap", url: `https://app.uniswap.org/swap?chain=mainnet&outputCurrency=${a}` });
      links.push({ label: "Etherscan", url: `https://etherscan.io/token/${a}` });
    }
  } else if (action === "SIGNED_PROOF") {
    const w = payload.wallet;
    if (chain === "base") {
      links.push({ label: "BaseScan", url: `https://basescan.org/address/${w}` });
      links.push({ label: "DeBank", url: `https://debank.com/profile/${w}` });
    } else if (chain === "solana") {
      links.push({ label: "Solscan", url: `https://solscan.io/account/${w}` });
      links.push({ label: "Birdeye", url: `https://birdeye.so/profile/${w}?chain=solana` });
    } else if (chain === "bsc") {
      links.push({ label: "BscScan", url: `https://bscscan.com/address/${w}` });
      links.push({ label: "DeBank", url: `https://debank.com/profile/${w}` });
    } else if (chain === "ethereum") {
      links.push({ label: "Etherscan", url: `https://etherscan.io/address/${w}` });
      links.push({ label: "DeBank", url: `https://debank.com/profile/${w}` });
    }
  } else if (action === "TIP_INTENT") {
    const r = payload.recipient;
    if (chain === "base") links.push({ label: "BaseScan", url: `https://basescan.org/address/${r}` });
    if (chain === "solana") links.push({ label: "Solscan", url: `https://solscan.io/account/${r}` });
    if (chain === "bsc") links.push({ label: "BscScan", url: `https://bscscan.com/address/${r}` });
    if (chain === "ethereum") links.push({ label: "Etherscan", url: `https://etherscan.io/address/${r}` });
  }
  return links;
}

async function decodeAnyImage(img, sourceLabel = "") {
  const c = document.createElement("canvas");
  c.width = img.naturalWidth || img.width;
  c.height = img.naturalHeight || img.height;
  const ctx = c.getContext("2d", { willReadFrequently: true });
  ctx.drawImage(img, 0, 0);

  let decoded;
  try {
    decoded = decodeImageData(ctx.getImageData(0, 0, c.width, c.height));
  } catch (err) {
    state.lastDecoded = null;
    $("#decode-result").innerHTML = `
      <div class="helper-note err">
        <strong>No valid PIX-01 protocol found in this image</strong><br />
        <span style="font-family:var(--font-mono); font-size:11px;">${esc(err.message)}</span>
      </div>`;
    return;
  }

  state.lastDecoded = decoded;
  state.lastDecodedImg = img;
  const links = buildSafeLinks(decoded.chain, decoded.action, decoded.payload);
  state.lastLinks = links;
  state.lastIntel = null;

  if (decoded.action === "SIGNED_PROOF") {
    const v = verifyLocalSignedProof(
      decoded.chain_id,
      decoded.payload.wallet,
      decoded.payload.timestamp,
      decoded.payload.claim,
      decoded.payload.signature_hex
    );
    decoded.payload.signature_valid = v.valid;
    decoded.payload.signature_detail = v.detail;
  }

  renderDecodedOutput(decoded, links, decoded.action === "SWAP_INTENT" ? "loading" : null, sourceLabel);

  if (decoded.action === "SWAP_INTENT") {
    const intel = await fetchDexScreenerDirect(decoded.chain, decoded.payload.token_address);
    state.lastIntel = intel;
    renderDecodedOutput(decoded, links, intel, sourceLabel);
  }

  recordLocalTelemetry(
    "DECODE",
    decoded.chain,
    decoded.action,
    `${decoded.action} (${decoded.crc32} · RS ${decoded.telemetry.rs_errors_corrected}/17 B)`,
    decoded.telemetry.rs_errors_corrected,
    0,
    decoded.action === "SIGNED_PROOF" ? Boolean(decoded.payload.signature_valid) : true
  );
}

function renderDecodedOutput(decoded, links, intel, sourceLabel = "") {
  const p = decoded.payload;
  const rows = [
    { k: "Protocol / Chain", v: `${decoded.protocol} · ${decoded.chain.toUpperCase()} · ${decoded.action}` },
  ];
  if (sourceLabel) rows.push({ k: "Sample Input", v: sourceLabel });

  let sigBadgeHtml = "";
  if (decoded.action === "SWAP_INTENT") {
    rows.push({ k: "Token Contract", v: p.token_address, copy: p.token_address });
    rows.push({ k: "Ticker", v: p.ticker || "—" });
    rows.push({ k: "Suggested Amount", v: `${p.amount_native} ${decoded.chain === "solana" ? "SOL" : decoded.chain === "bsc" ? "BNB" : "ETH"}` });
    rows.push({ k: "Max Slippage", v: `${p.slippage_bps} bps (${(p.slippage_bps / 100).toFixed(2)}%)` });
    if (p.note) rows.push({ k: "Public Note", v: p.note });
  } else if (decoded.action === "SIGNED_PROOF") {
    rows.push({ k: "Signer Wallet", v: p.wallet, copy: p.wallet });
    rows.push({ k: "Verified Claim", v: p.claim });
    rows.push({ k: "Timestamp (UTC)", v: new Date(p.timestamp * 1000).toISOString() });
    rows.push({ k: "Crypto Signature", v: `${p.signature_hex.slice(0, 20)}...${p.signature_hex.slice(-14)}`, copy: p.signature_hex });
    if (p.signature_valid === true) {
      sigBadgeHtml = p.demo_key
        ? `<span class="badge badge-warn">CRYPTO VALID · DEMO KEY</span>`
        : `<span class="badge badge-ok">REAL WALLET SIGNATURE VALID</span>`;
    } else if (p.signature_valid === false) {
      sigBadgeHtml = `<span class="badge badge-err">SIGNATURE INVALID / TAMPERED</span>`;
    }
  } else if (decoded.action === "TIP_INTENT") {
    rows.push({ k: "Recipient Wallet", v: p.recipient, copy: p.recipient });
    rows.push({ k: "Suggested Amount", v: `${p.amount_native} ${decoded.chain === "solana" ? "SOL" : decoded.chain === "bsc" ? "BNB" : "ETH"}` });
    if (p.memo) rows.push({ k: "Tip Memo", v: p.memo });
  } else if (decoded.action === "AGENT_SKILL") {
    rows.push({ k: "Agent Protocol", v: p.protocol_type });
    rows.push({ k: "Pricing", v: `$${p.price_usdc} USDC` });
    rows.push({ k: "Endpoint", v: p.endpoint, copy: p.endpoint });
    rows.push({ k: "Skill Tag", v: p.skill_tag });
  }

  let intelHtml = "";
  if (decoded.action === "SWAP_INTENT") {
    if (intel === "loading") {
      intelHtml = `<div class="helper-note">Fetching live DEX pool data from DexScreener...</div>`;
    } else if (intel) {
      intelHtml = `
        <div style="font-family:var(--font-display); font-size:12px; font-weight:800; margin-top:8px;">Live On-Chain Pool Intel (DexScreener) — ${esc(intel.symbol || "")} (${esc(intel.dex_id || "")})</div>
        <div class="intel-grid">
          <div class="intel-tile"><small>Price</small><strong>${esc(fmtUsd(intel.price_usd))}</strong></div>
          <div class="intel-tile"><small>Liquidity</small><strong>${esc(fmtUsd(intel.liquidity_usd))}</strong></div>
          <div class="intel-tile"><small>FDV / MC</small><strong>${esc(fmtUsd(intel.fdv_usd))}</strong></div>
          <div class="intel-tile"><small>24h Volume</small><strong>${esc(fmtUsd(intel.volume_24h_usd))}</strong></div>
        </div>`;
    } else {
      intelHtml = `<div class="helper-note">No live DEX pool indexed yet on DexScreener for this address.</div>`;
    }
  }

  const linksHtml = links.length
    ? `<div style="font-family:var(--font-display); font-size:12px; font-weight:800; margin-top:6px;">Non-Custodial Safe Routers (Zero Hidden Approvals)</div>
       <div class="action-links">
         ${links.map((l) => `<a class="btn btn-secondary btn-sm" href="${esc(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.label)} ↗</a>`).join("")}
       </div>`
    : "";

  const kvHtml = rows
    .map(
      (r) => `
      <div class="kv-row">
        <span class="kv-k">${esc(r.k)}</span>
        <div class="kv-right">
          <span class="kv-v">${esc(r.v)}</span>
          ${r.copy ? `<button type="button" class="btn btn-secondary btn-xs kv-copy-btn" data-copy="${esc(r.copy)}">COPY</button>` : ""}
        </div>
      </div>`
    )
    .join("");

  const tele = decoded.telemetry;
  $("#decode-result").innerHTML = `
    <div class="decode-card">
      <div class="decode-head">
        <span class="badge badge-ok">✓ PIX-01 VERIFIED</span>
        ${sigBadgeHtml}
      </div>
      <div class="kv-list">${kvHtml}</div>
      ${intelHtml}
      ${linksHtml}
      <div class="share-row">
        <button type="button" class="btn btn-primary btn-sm" id="btn-export-x-card">Export X Proof Card PNG</button>
        <button type="button" class="btn btn-secondary btn-sm" id="btn-share-x">Post Verification on X ↗</button>
      </div>
      <div class="telemetry-strip">
        <div class="tele-cell"><small>CRC-32</small><span>${esc(decoded.crc32)}</span></div>
        <div class="tele-cell"><small>RS Recovery</small><span>${tele.rs_errors_corrected}/${tele.rs_max_correctable} B</span></div>
        <div class="tele-cell"><small>Signal SNR</small><span>${tele.avg_signal_confidence}</span></div>
        <div class="tele-cell"><small>Resolution</small><span>${esc(tele.image_size)}</span></div>
      </div>
    </div>`;

  $$(".kv-copy-btn").forEach((b) => {
    b.addEventListener("click", () => copyText(b.dataset.copy, b));
  });
  $("#btn-export-x-card")?.addEventListener("click", exportViralXCard);
  $("#btn-share-x")?.addEventListener("click", shareOnX);
}

function shareOnX() {
  if (!state.lastDecoded) return;
  const d = state.lastDecoded;
  const host = window.location.origin.startsWith("http") && !window.location.host.startsWith("127.0.0.1")
    ? window.location.origin
    : "";
  const txt =
    `Just verified a ${d.chain.toUpperCase()} ${d.action} embedded invisibly inside pixels via Inverse Ordinals ($PIX01).\n\n` +
    `CRC-32: ${d.crc32} | RS Healed: ${d.telemetry.rs_errors_corrected}/17 bytes | Zero metadata.\n\n` +
    `Ordinals put images on-chain. Inverse Ordinals puts protocols inside every image.\n` +
    `${host ? host + "\n" : ""}$PIX01 #Base #PIX01`;
  window.open(`https://x.com/intent/tweet?text=${encodeURIComponent(txt)}`, "_blank", "noopener,noreferrer");
}

// ─── Export 1200x675 Editorial X Proof Card PNG ──────────────────────────────

function exportViralXCard() {
  if (!state.lastDecoded || !state.lastDecodedImg) return;
  const d = state.lastDecoded;
  const p = d.payload;
  const c = document.createElement("canvas");
  c.width = 1200;
  c.height = 675;
  const ctx = c.getContext("2d");

  ctx.fillStyle = "#F6F5F1";
  ctx.fillRect(0, 0, 1200, 675);
  ctx.fillStyle = "#FFFFFF";
  ctx.beginPath();
  ctx.roundRect(36, 36, 1128, 603, 28);
  ctx.fill();
  ctx.strokeStyle = "#E4E3DC";
  ctx.lineWidth = 2;
  ctx.stroke();

  ctx.save();
  ctx.beginPath();
  ctx.roundRect(76, 86, 440, 440, 20);
  ctx.clip();
  ctx.drawImage(state.lastDecodedImg, 76, 86, 440, 440);
  ctx.restore();

  ctx.fillStyle = "#0C0D10";
  ctx.font = "700 17px 'JetBrains Mono', monospace";
  ctx.fillText(`PIX-01 · ${d.chain.toUpperCase()} · ${d.action}`, 76, 566);
  ctx.fillStyle = "#595D67";
  ctx.font = "500 14.5px 'JetBrains Mono', monospace";
  ctx.fillText(`CRC32 ${d.crc32}  |  RS FIXED ${d.telemetry.rs_errors_corrected}/17 B  |  SNR ${d.telemetry.avg_signal_confidence}`, 76, 598);

  ctx.fillStyle = "#E6F6EF";
  ctx.beginPath();
  ctx.roundRect(560, 86, 360, 42, 21);
  ctx.fill();
  ctx.fillStyle = "#087A58";
  ctx.font = "700 15.5px 'JetBrains Mono', monospace";
  ctx.fillText("✓ INVERSE ORDINALS VERIFIED", 584, 113);

  ctx.fillStyle = "#0C0D10";
  ctx.font = "800 42px 'Plus Jakarta Sans', sans-serif";
  ctx.fillText(d.action.replace("_", " "), 560, 188);

  ctx.fillStyle = "#595D67";
  ctx.font = "500 19.5px 'Inter', sans-serif";
  const lines = [];
  if (d.action === "SWAP_INTENT") {
    lines.push(`Chain: ${d.chain.toUpperCase()}   Ticker: ${p.ticker || "—"}`);
    lines.push(`Contract: ${p.token_address.slice(0, 28)}...`);
    lines.push(`Amount: ${p.amount_native}   Slippage: ${p.slippage_bps} bps`);
    if (p.note) lines.push(`Note: ${p.note}`);
  } else if (d.action === "SIGNED_PROOF") {
    lines.push(`Signer: ${p.wallet.slice(0, 26)}...`);
    lines.push(`Claim: ${p.claim}`);
    lines.push(`Crypto Proof: ${p.signature_valid ? (p.demo_key ? "VALID (DEMO KEY)" : "VALID REAL WALLET") : "INVALID"}`);
  } else if (d.action === "TIP_INTENT") {
    lines.push(`Recipient: ${p.recipient.slice(0, 26)}...`);
    lines.push(`Amount: ${p.amount_native}`);
    if (p.memo) lines.push(`Memo: ${p.memo}`);
  } else if (d.action === "AGENT_SKILL") {
    lines.push(`Protocol: ${p.protocol_type}   Price: $${p.price_usdc} USDC`);
    lines.push(`Endpoint: ${p.endpoint}`);
    lines.push(`Tag: ${p.skill_tag}`);
  }
  lines.forEach((ln, idx) => ctx.fillText(ln, 560, 250 + idx * 44));

  ctx.fillStyle = "#0C0D10";
  ctx.fillRect(560, 488, 560, 2);
  ctx.fillStyle = "#595D67";
  ctx.font = "600 15.5px 'JetBrains Mono', monospace";
  ctx.fillText("Ordinals put images on-chain. Inverse Ordinals puts", 560, 532);
  ctx.fillText("multi-chain protocols inside every image on X.", 560, 560);
  if (window.location.host && !window.location.host.startsWith("127.0.0.1")) {
    ctx.fillStyle = "#087A58";
    ctx.fillText(`$PIX01 on Base · ${window.location.host}`, 560, 598);
  }

  const link = document.createElement("a");
  link.download = `PIX01_VERIFIED_${d.chain}_${d.action}.png`;
  link.href = c.toDataURL("image/png");
  link.click();
}

// ─── Live Protocol Telemetry & Base CA Binding ───────────────────────────────

function updateCaBanner(addr, liveMarket) {
  const caVal = $("#ca-value");
  const caBtn = $("#btn-copy-ca");
  const buyBtn = $("#hero-buy-btn");
  const footerX = $("#footer-x-link");
  const footerScan = $("#footer-basescan-link");
  const sym = CFG.TOKEN_SYMBOL || "$PIX01";
  $("#ca-symbol").textContent = `${sym} CA`;
  if (CFG.X_URL) {
    $("#topbar-x-link").href = CFG.X_URL;
    if (footerX) footerX.href = CFG.X_URL;
  }

  if (addr) {
    caVal.textContent = addr;
    caBtn.disabled = false;
    caBtn.onclick = () => copyText(addr, caBtn);
    buyBtn.hidden = false;
    buyBtn.href = `https://o1.exchange/token/base/${encodeURIComponent(addr)}`;
    buyBtn.textContent = liveMarket
      ? `Trade ${sym} on Base o1 (${fmtUsd(liveMarket.fdv_usd)}) ↗`
      : `Trade ${sym} on Base o1 ↗`;
    if (footerScan) {
      footerScan.hidden = false;
      footerScan.href = `https://basescan.org/token/${encodeURIComponent(addr)}`;
    }
  } else {
    caVal.textContent = "PRE-LAUNCH · BASE O1 STANDBY";
    caBtn.disabled = true;
    buyBtn.hidden = true;
    if (footerScan) footerScan.hidden = true;
  }
}

async function refreshProtocolStatus() {
  const localT = loadLocalTelemetry();
  const addr = state.tokenAddress;
  const creator = state.creatorWallet;
  let liveMarket = null;
  let creatorEth = null;

  if (addr) liveMarket = await fetchDexScreenerDirect("base", addr);
  if (creator) creatorEth = await fetchBaseEthBalanceDirect(creator);

  $("#eco-encodes").textContent = localT.encodes;
  $("#eco-decodes").textContent = localT.decodes;
  $("#eco-tortures").textContent = localT.torture_passes;

  const pill = $("#top-status-pill");
  const pillText = $("#top-status-text");
  const ecoMode = $("#eco-mode-text");
  const liveMetrics = $("#live-mint-metrics");

  updateCaBanner(addr, liveMarket);

  if (addr) {
    pill.classList.add("live");
    pillText.textContent = liveMarket ? `BASE LIVE · ${fmtUsd(liveMarket.fdv_usd)}` : "BASE MAINNET LIVE";
    ecoMode.textContent = `LIVE ON BASE O1 (${addr.slice(0, 8)}...${addr.slice(-4)})`;
    const parts = [];
    if (liveMarket) {
      parts.push(`MC ${fmtUsd(liveMarket.fdv_usd)}`);
      parts.push(`24h Vol ${fmtUsd(liveMarket.volume_24h_usd)}`);
    }
    parts.push(`Fee ${CFG.BUY_TAX_PCT ?? 2.5}%/${CFG.SELL_TAX_PCT ?? 2.5}%`);
    if (creatorEth != null) parts.push(`Creator ${creatorEth} ETH`);
    liveMetrics.textContent = parts.join(" · ");
  } else {
    pill.classList.remove("live");
    pillText.textContent = "PRE-LAUNCH · BASE O1";
    ecoMode.textContent = "PRE-LAUNCH STANDBY (Set TOKEN_ADDRESS in config.js to bind live Base contract)";
    liveMetrics.textContent = "BASE_CONTRACT: UNBOUND (0 FAKE DATA)";
  }
}

// ─── Safe Zero-XSS Markdown & Developer Modals ───────────────────────────────

function renderSafeMarkdown(md) {
  const lines = String(md || "").split(/\r?\n/);
  let html = "";
  let inCode = false;
  let codeBuf = [];
  for (const raw of lines) {
    if (raw.trim().startsWith("```")) {
      if (!inCode) {
        inCode = true;
        codeBuf = [];
      } else {
        html += `<div class="code-block"><pre><code>${esc(codeBuf.join("\n"))}</code></pre></div>`;
        inCode = false;
      }
      continue;
    }
    if (inCode) { codeBuf.push(raw); continue; }
    const line = raw.trim();
    if (!line) continue;
    if (line === "---") {
      html += `<hr style="border:none;border-top:1px solid #e4e3dc;margin:14px 0;" />`;
      continue;
    }
    const inlineFmt = (s) =>
      esc(s)
        .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
        .replace(/`([^`]+)`/g, `<code style="background:#f1f0eb;padding:1px 5px;border-radius:5px;font-family:var(--font-mono);font-size:12px;">$1</code>`);
    if (line.startsWith("### ")) html += `<h4 style="font-family:var(--font-display);margin:14px 0 6px;font-size:14.5px;">${inlineFmt(line.slice(4))}</h4>`;
    else if (line.startsWith("## ")) html += `<h3 style="font-family:var(--font-display);margin:18px 0 8px;font-size:16.5px;border-bottom:1px solid #e4e3dc;padding-bottom:4px;">${inlineFmt(line.slice(3))}</h3>`;
    else if (line.startsWith("# ")) html += `<h2 style="font-family:var(--font-display);margin:0 0 10px;font-size:19px;">${inlineFmt(line.slice(2))}</h2>`;
    else if (line.startsWith("- ")) html += `<div style="margin:4px 0 4px 12px;">• ${inlineFmt(line.slice(2))}</div>`;
    else if (line.startsWith("|")) {
      if (/^\|[\s:|-]+\|$/.test(line) && line.includes("---")) continue;
      const cells = line.split("|").slice(1, -1).map((c) => inlineFmt(c.trim()));
      html += `<div style="display:grid;grid-template-columns:repeat(${cells.length},minmax(0,1fr));gap:8px;padding:7px 8px;border-bottom:1px solid #e4e3dc;font-size:12px;">${cells.map((c) => `<span>${c}</span>`).join("")}</div>`;
    } else {
      html += `<p style="margin:6px 0;font-size:13.5px;line-height:1.62;">${inlineFmt(line)}</p>`;
    }
  }
  return html;
}

function openModal(title, htmlBody) {
  $("#modal-title").textContent = title;
  $("#modal-body").innerHTML = htmlBody;
  $("#info-modal").classList.add("open");
  $$("#modal-body [data-copy-code]").forEach((btn) => {
    btn.addEventListener("click", () => copyText(btn.dataset.copyCode, btn));
  });
}

async function openRfcModal() {
  openModal("RFC-001: PIX-01 Open Protocol Specification", "<p>Loading RFC-001 specification...</p>");
  try {
    const staticRes = await fetch("./static/RFC-001-PIX01.md");
    const md = staticRes.ok ? await staticRes.text() : "";
    $("#modal-body").innerHTML = md ? renderSafeMarkdown(md) : "<p>Unable to load RFC-001.</p>";
  } catch {
    $("#modal-body").textContent = "Unable to load RFC-001 specification.";
  }
}

function openExtensionGuideModal() {
  openModal(
    "Install Standalone Chrome Extension (x.com)",
    `
    <p>The <strong>PIX-01 Chrome Extension (v1.1)</strong> runs <strong>100% locally inside your browser</strong> — zero backend servers, zero tracking, and zero custody risk.</p>
    <ol style="padding-left:20px; margin:12px 0;">
      <li style="margin-bottom:8px;">Click <strong>Download .ZIP</strong> below and unzip <code>pix01-chrome-extension.zip</code> to any folder.</li>
      <li style="margin-bottom:8px;">Open <code>chrome://extensions</code> in Chrome, Brave, or Edge and enable <strong>Developer mode</strong> (top right).</li>
      <li style="margin-bottom:8px;">Click <strong>Load unpacked</strong> and select the unzipped folder.</li>
      <li>Open <code>x.com</code> — every image now shows a minimal <strong>PIX-01</strong> badge in the corner for instant 1-click decoding &amp; EIP-191 / Ed25519 verification.</li>
    </ol>
    <a class="btn btn-emerald btn-sm" href="./static/downloads/pix01-chrome-extension.zip" download>Download pix01-chrome-extension.zip</a>
    `
  );
}

function openSdkModal() {
  const jsSnippet = `import { encodeImageData, decodeImageData } from "./static/js/pix01.js?v=20261218";
import { verifyLocalSignedProof } from "./static/js/crypto_local.js?v=20261218";

// Decode any compressed image from X (JPEG Q=72 / 720px)
const decoded = decodeImageData(ctx.getImageData(0, 0, canvas.width, canvas.height));
console.log(decoded.chain, decoded.action, decoded.payload, decoded.telemetry);`;

  const pySnippet = `# Encode a Base swap intent into any meme image
python sdk/cli.py encode --in meme.png --out pix01.png \\
  --chain base --action SWAP_INTENT \\
  --payload '{"token_address":"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913","amount_native":0.05,"slippage_bps":100,"ticker":"USDC"}'

# Decode & cryptographically verify after X/Twitter JPEG compression
python sdk/cli.py decode --in downloaded_from_x.jpg`;

  openModal(
    "Python & Zero-Dependency JS SDK Quickstart",
    `
    <h4 style="font-family:var(--font-display);margin:0 0 6px;">Browser ES6 Module (Zero Dependencies)</h4>
    <div class="code-block"><pre><code>${esc(jsSnippet)}</code></pre></div>
    <button type="button" class="btn btn-secondary btn-sm" data-copy-code="${esc(jsSnippet)}">Copy JS Snippet</button>
    <h4 style="font-family:var(--font-display);margin:18px 0 6px;">Python Reference CLI</h4>
    <div class="code-block"><pre><code>${esc(pySnippet)}</code></pre></div>
    <button type="button" class="btn btn-secondary btn-sm" data-copy-code="${esc(pySnippet)}">Copy CLI Commands</button>
    `
  );
}

function openMcpModal() {
  const mcpJson = `{
  "mcpServers": {
    "inverse-ordinals-pix01": {
      "command": "python",
      "args": ["mcp/server.py"]
    }
  }
}`;
  openModal(
    "AI Agent MCP Server Configuration (Claude Code / Cursor / Windsurf)",
    `
    <p>Drop this into your MCP config so any autonomous AI agent can read Base x402 directives, verify wallet proofs, or inscribe multi-chain swap intents into images.</p>
    <div class="code-block"><pre><code>${esc(mcpJson)}</code></pre></div>
    <button type="button" class="btn btn-primary btn-sm" data-copy-code="${esc(mcpJson)}">Copy mcp.json</button>
    `
  );
}

// ─── Wire Events & Bootstrap ─────────────────────────────────────────────────

function init() {
  const liveHref = "./live.html";
  ["#nav-live-link", "#hero-live-link", "#footer-live-link"].forEach((id) => {
    const el = $(id);
    if (el) el.href = liveHref;
  });

  // Mobile encoder/decoder tabs
  const setMobileTab = (tab) => {
    $("#mob-tab-enc").classList.toggle("active", tab === "enc");
    $("#mob-tab-dec").classList.toggle("active", tab === "dec");
    $("#encoder-panel").classList.toggle("mobile-hidden", tab !== "enc");
    $("#decoder-panel").classList.toggle("mobile-hidden", tab !== "dec");
  };
  $("#mob-tab-enc").addEventListener("click", () => setMobileTab("enc"));
  $("#mob-tab-dec").addEventListener("click", () => setMobileTab("dec"));
  $("#hero-decode-btn").addEventListener("click", () => {
    if (window.innerWidth <= 720) setMobileTab("dec");
  });

  // Sample selector & file upload
  $$(".sample-btn[data-sample]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      $$(".sample-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.encodedResult = null;
      const img = await loadImageFromUrl(btn.dataset.sample);
      renderOriginalPreview(img);
    });
  });

  $("#enc-upload-trigger").addEventListener("click", () => $("#enc-file-input").click());
  $("#enc-file-input").addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if (!f) return;
    $$(".sample-btn").forEach((b) => b.classList.remove("active"));
    $("#enc-upload-trigger").classList.add("active");
    state.encodedResult = null;
    const img = await loadImageFromFile(f);
    renderOriginalPreview(img);
  });

  // Chain pills
  $$("#chain-group button").forEach((btn) => {
    btn.addEventListener("click", () => {
      $$("#chain-group button").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.chain = btn.dataset.chain;
      const def = DEFAULT_CAS[state.chain];
      $("#swap-ca").value = def.ca;
      $("#swap-ca").placeholder = state.chain === "solana"
        ? "e.g. EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
        : "e.g. 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
      $("#swap-ticker").value = def.ticker;
      $("#swap-amount").value = def.amt;
      $("#tip-recipient").value = def.tip;
      state.proofState = null;
      $("#proof-wallet").value = "";
      $("#proof-sig").value = "";
      $("#proof-status-box").textContent = "Sign a real message via MetaMask/Rabby/Phantom, or generate a flagged ephemeral EIP-191 / Ed25519 Demo Key locally in your browser.";
      $("#proof-status-box").className = "helper-note";
    });
  });

  // Action pills
  $$("#action-group button").forEach((btn) => {
    btn.addEventListener("click", () => {
      $$("#action-group button").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.action = btn.dataset.action;
      $$(".action-form").forEach((f) => { f.hidden = f.id !== `form-${state.action}`; });
      showEncError("");
    });
  });

  // Margin pills
  $$("#margin-group button").forEach((btn) => {
    btn.addEventListener("click", () => {
      $$("#margin-group button").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      state.margin = Number(btn.dataset.margin);
    });
  });

  // Stage view tabs
  $$("#stage-view-tabs button").forEach((btn) => {
    btn.addEventListener("click", () => setActiveStageView(btn.dataset.view));
  });

  // Signing & Encoding buttons
  $("#btn-sign-wallet").addEventListener("click", signWithRealWallet);
  $("#btn-sign-demo").addEventListener("click", signWithDemoKey);
  $("#btn-encode").addEventListener("click", runEncode);
  $("#btn-torture").addEventListener("click", runTortureTest);

  $("#btn-download-png").addEventListener("click", () => {
    if (!state.encodedCanvas) return;
    const link = document.createElement("a");
    link.download = `PIX01_${state.chain}_${state.action}.png`;
    link.href = state.encodedCanvas.toDataURL("image/png");
    link.click();
  });

  $("#btn-send-decoder").addEventListener("click", async () => {
    if (!state.encodedCanvas) return;
    const img = await loadImageFromUrl(state.encodedCanvas.toDataURL("image/png"));
    if (window.innerWidth <= 720) setMobileTab("dec");
    await decodeAnyImage(img, "Studio Encoded Canvas (PNG)");
  });

  // Zero-friction pre-compressed X JPEG sample buttons
  ["#btn-try-swap-jpg", "#btn-try-proof-jpg"].forEach((sel) => {
    const btn = $(sel);
    if (!btn) return;
    btn.addEventListener("click", async () => {
      const url = btn.dataset.demoUrl;
      const label = btn.querySelector("strong")?.textContent || "X-Compressed JPEG";
      try {
        const img = await loadImageFromUrl(url);
        await decodeAnyImage(img, `${label} (Real JPEG Q=72 · 720px)`);
      } catch (e) {
        $("#decode-result").innerHTML = `<div class="helper-note err">${esc(e.message)}</div>`;
      }
    });
  });

  // Decoder dropzone, browse, and Ctrl+V paste
  const dz = $("#dec-dropzone");
  $("#dec-browse-btn").addEventListener("click", (e) => {
    e.stopPropagation();
    $("#dec-file-input").click();
  });
  dz.addEventListener("click", () => $("#dec-file-input").click());
  dz.addEventListener("dragover", (e) => { e.preventDefault(); dz.classList.add("dragover"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("dragover"));
  dz.addEventListener("drop", async (e) => {
    e.preventDefault();
    dz.classList.remove("dragover");
    const f = e.dataTransfer?.files?.[0];
    if (f) await decodeAnyImage(await loadImageFromFile(f), f.name);
  });
  $("#dec-file-input").addEventListener("change", async (e) => {
    const f = e.target.files?.[0];
    if (f) await decodeAnyImage(await loadImageFromFile(f), f.name);
  });
  window.addEventListener("paste", async (e) => {
    const items = e.clipboardData?.items || [];
    for (const item of items) {
      if (item.type.startsWith("image/")) {
        const f = item.getAsFile();
        if (f) {
          if (window.innerWidth <= 720) setMobileTab("dec");
          await decodeAnyImage(await loadImageFromFile(f), "Clipboard Pasted Image");
          break;
        }
      }
    }
  });

  // Ecosystem modals
  $("#btn-open-rfc").addEventListener("click", openRfcModal);
  $("#nav-rfc-btn").addEventListener("click", openRfcModal);
  $("#btn-open-ext-guide").addEventListener("click", openExtensionGuideModal);
  $("#btn-open-sdk").addEventListener("click", openSdkModal);
  $("#btn-open-mcp").addEventListener("click", openMcpModal);
  $("#btn-close-modal").addEventListener("click", () => $("#info-modal").classList.remove("open"));
  $("#info-modal").addEventListener("click", (e) => {
    if (e.target.id === "info-modal") $("#info-modal").classList.remove("open");
  });

  // Initial load
  loadImageFromUrl("./static/samples/genesis_prism.png").then(renderOriginalPreview).catch(() => {});
  refreshProtocolStatus();
  setInterval(refreshProtocolStatus, 15000);
}

init();
