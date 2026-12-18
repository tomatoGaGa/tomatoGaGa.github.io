/**
 * PIX-01 — Inverse Ordinals Zero-Dependency Browser Codec (ES Module)
 * Spec: RFC-001 — Bit-for-bit deterministic parity with sdk/pix01.py
 *
 * Runs 100% locally in the user's browser (zero server compute, zero key exposure).
 */

export const PIX_MAGIC = [0x50, 0x58, 0x01];
export const GRID_SIZE = 64;
export const TOTAL_BLOCKS = GRID_SIZE * GRID_SIZE; // 4096
export const DATA_BYTES = 136;
export const RS_NSYM = 34;
export const CODEWORD_BYTES = DATA_BYTES + RS_NSYM; // 170
export const REPETITIONS = 3;
export const TOTAL_BITS = CODEWORD_BYTES * 8; // 1360
export const PRNG_SEED = 0x50495831;
export const HEADER_SIZE = 7;
export const CRC_SIZE = 4;
export const MAX_PAYLOAD_BYTES = DATA_BYTES - HEADER_SIZE - CRC_SIZE; // 125
export const FLAG_DEMO_KEY = 0x01;

export const CHAINS = {
  1: "solana",
  2: "bsc",
  3: "base",
  4: "ethereum",
};
export const CHAIN_IDS = {
  solana: 1,
  bsc: 2,
  base: 3,
  ethereum: 4,
};

export const ACTIONS = {
  1: "SWAP_INTENT",
  2: "SIGNED_PROOF",
  3: "TIP_INTENT",
  4: "AGENT_SKILL",
};
export const ACTION_IDS = {
  SWAP_INTENT: 1,
  SIGNED_PROOF: 2,
  TIP_INTENT: 3,
  AGENT_SKILL: 4,
};

const B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = Object.fromEntries([...B58_ALPHABET].map((c, i) => [c, i]));

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder();

// ─── Base58 & Address Utilities ──────────────────────────────────────────────

export function b58Encode(bytes) {
  let n = 0n;
  for (let i = 0; i < bytes.length; i++) {
    n = (n << 8n) | BigInt(bytes[i]);
  }
  const chars = [];
  while (n > 0n) {
    const rem = Number(n % 58n);
    n = n / 58n;
    chars.push(B58_ALPHABET[rem]);
  }
  let lead = 0;
  for (let i = 0; i < bytes.length && bytes[i] === 0; i++) lead++;
  return "1".repeat(lead) + chars.reverse().join("");
}

export function b58Decode(str) {
  const s = str.trim();
  if (!s) throw new Error("Empty Base58 string");
  let n = 0n;
  for (const ch of s) {
    if (B58_MAP[ch] === undefined) throw new Error(`Invalid Base58 character: ${ch}`);
    n = n * 58n + BigInt(B58_MAP[ch]);
  }
  const hex = n === 0n ? "" : n.toString(16);
  const padded = hex.length % 2 ? "0" + hex : hex;
  const raw = new Uint8Array(padded.length / 2);
  for (let i = 0; i < raw.length; i++) {
    raw[i] = parseInt(padded.slice(i * 2, i * 2 + 2), 16);
  }
  let lead = 0;
  for (let i = 0; i < s.length && s[i] === "1"; i++) lead++;
  const out = new Uint8Array(lead + raw.length);
  out.set(raw, lead);
  return out;
}

export function hexToBytes(hexStr) {
  const clean = hexStr.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToHex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function encodeChainAddress(chainId, addr) {
  const s = addr.trim();
  if (chainId === 1) {
    const raw = b58Decode(s);
    if (raw.length !== 32) throw new Error(`Solana address must decode to 32 bytes (got ${raw.length})`);
    return raw;
  }
  if (chainId >= 2 && chainId <= 4) {
    const clean = s.replace(/^0x/i, "");
    if (clean.length !== 40 || !/^[0-9a-fA-F]{40}$/.test(clean)) {
      throw new Error("EVM address must be 40 hex characters (0x...)");
    }
    return hexToBytes(clean);
  }
  throw new Error(`Unsupported chain_id: ${chainId}`);
}

export function decodeChainAddress(chainId, raw) {
  if (chainId === 1) {
    if (raw.length !== 32) throw new Error("Invalid Solana address byte length");
    return b58Encode(raw);
  }
  if (chainId >= 2 && chainId <= 4) {
    if (raw.length !== 20) throw new Error("Invalid EVM address byte length");
    return "0x" + bytesToHex(raw);
  }
  throw new Error(`Unsupported chain_id: ${chainId}`);
}

// ─── CRC-32 IEEE 802.3 ───────────────────────────────────────────────────────

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
    }
    t[i] = c >>> 0;
  }
  return t;
})();

export function crc32(bytes) {
  let c = 0xFFFFFFFF;
  for (let i = 0; i < bytes.length; i++) {
    c = CRC_TABLE[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8);
  }
  return (c ^ 0xFFFFFFFF) >>> 0;
}

// ─── GF(256) Reed-Solomon Codec (Primitive 0x11d, Matches Python 100%) ───────

const GF_EXP = new Uint8Array(512);
const GF_LOG = new Uint8Array(256);
(() => {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF_EXP[i] = x;
    GF_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11D;
  }
  for (let i = 255; i < 512; i++) GF_EXP[i] = GF_EXP[i - 255];
})();

const gfMul = (a, b) => (a === 0 || b === 0 ? 0 : GF_EXP[GF_LOG[a] + GF_LOG[b]]);
const gfDiv = (a, b) => {
  if (b === 0) throw new Error("GF div by zero");
  return a === 0 ? 0 : GF_EXP[(GF_LOG[a] + 255 - GF_LOG[b]) % 255];
};
const gfPow = (x, p) => GF_EXP[((GF_LOG[x] * p) % 255 + 255) % 255];
const gfInv = (x) => GF_EXP[255 - GF_LOG[x]];

function gfPolyScale(p, x) {
  return p.map((c) => gfMul(c, x));
}
function gfPolyAdd(p, q) {
  const r = new Array(Math.max(p.length, q.length)).fill(0);
  for (let i = 0; i < p.length; i++) r[i + r.length - p.length] ^= p[i];
  for (let i = 0; i < q.length; i++) r[i + r.length - q.length] ^= q[i];
  return r;
}
function gfPolyMul(p, q) {
  const r = new Array(p.length + q.length - 1).fill(0);
  for (let j = 0; j < q.length; j++) {
    for (let i = 0; i < p.length; i++) {
      r[i + j] ^= gfMul(p[i], q[j]);
    }
  }
  return r;
}
function gfPolyEval(poly, x) {
  let y = poly[0];
  for (let i = 1; i < poly.length; i++) y = gfMul(y, x) ^ poly[i];
  return y;
}
function rsGeneratorPoly(nsym) {
  let g = [1];
  for (let i = 0; i < nsym; i++) g = gfPolyMul(g, [1, gfPow(2, i)]);
  return g;
}

const RS_GEN = rsGeneratorPoly(RS_NSYM);

export function rsEncode(data, nsym = RS_NSYM) {
  const gen = nsym === RS_NSYM ? RS_GEN : rsGeneratorPoly(nsym);
  const msg = new Uint8Array(data.length + nsym);
  msg.set(data, 0);
  for (let i = 0; i < data.length; i++) {
    const coef = msg[i];
    if (coef !== 0) {
      for (let j = 1; j < gen.length; j++) {
        msg[i + j] ^= gfMul(gen[j], coef);
      }
    }
  }
  msg.set(data, 0);
  return msg;
}

function rsCalcSyndromes(msg, nsym) {
  const s = [0];
  for (let i = 0; i < nsym; i++) s.push(gfPolyEval(msg, gfPow(2, i)));
  return s;
}

function rsFindErrorLocator(synd, nsym) {
  let errLoc = [1];
  let oldLoc = [1];
  const syndShift = synd.length - nsym;
  for (let i = 0; i < nsym; i++) {
    const K = i + syndShift;
    let delta = synd[K];
    for (let j = 1; j < errLoc.length; j++) {
      delta ^= gfMul(errLoc[errLoc.length - 1 - j], synd[K - j]);
    }
    oldLoc.push(0);
    if (delta !== 0) {
      if (oldLoc.length > errLoc.length) {
        const newLoc = gfPolyScale(oldLoc, delta);
        oldLoc = gfPolyScale(errLoc, gfInv(delta));
        errLoc = newLoc;
      }
      errLoc = gfPolyAdd(errLoc, gfPolyScale(oldLoc, delta));
    }
  }
  while (errLoc.length && errLoc[0] === 0) errLoc.shift();
  const errs = errLoc.length - 1;
  if (errs * 2 > nsym) throw new Error(`Too many RS errors (${errs} > ${nsym >> 1})`);
  return errLoc;
}

function rsFindErrors(errLoc, nmess) {
  const errs = errLoc.length - 1;
  const errPos = [];
  for (let i = 0; i < nmess; i++) {
    if (gfPolyEval(errLoc, gfPow(2, i)) === 0) {
      errPos.push(nmess - 1 - i);
    }
  }
  if (errPos.length !== errs) throw new Error("RS Chien search root count mismatch");
  return errPos;
}

function rsFindErrataLocator(ePos) {
  let eLoc = [1];
  for (const p of ePos) {
    eLoc = gfPolyMul(eLoc, gfPolyAdd([1], [gfPow(2, p), 0]));
  }
  return eLoc;
}

function rsFindErrorEvaluator(synd, errLoc, nsym) {
  const prod = gfPolyMul(synd, errLoc);
  return prod.slice(prod.length - (nsym + 1));
}

function rsCorrectErrata(msgIn, synd, errPos) {
  const msg = [...msgIn];
  const coefPos = errPos.map((p) => msg.length - 1 - p);
  const errLoc = rsFindErrataLocator(coefPos);
  const errEval = rsFindErrorEvaluator([...synd].reverse(), errLoc, errLoc.length - 1).reverse();
  const X = coefPos.map((p) => gfPow(2, -(255 - p)));
  const E = new Array(msg.length).fill(0);
  for (let i = 0; i < X.length; i++) {
    const Xi = X[i];
    const XiInv = gfInv(Xi);
    let errLocPrime = 1;
    for (let j = 0; j < X.length; j++) {
      if (j !== i) errLocPrime = gfMul(errLocPrime, 1 ^ gfMul(XiInv, X[j]));
    }
    if (errLocPrime === 0) throw new Error("RS Forney zero denominator");
    let y = gfPolyEval([...errEval].reverse(), XiInv);
    y = gfMul(gfPow(Xi, 1), y);
    E[errPos[i]] = gfDiv(y, errLocPrime);
  }
  return msg.map((m, idx) => m ^ E[idx]);
}

export function rsDecode(codeword, nsym = RS_NSYM) {
  const msg = Array.from(codeword);
  const synd = rsCalcSyndromes(msg, nsym);
  if (Math.max(...synd) === 0) {
    return { data: new Uint8Array(msg.slice(0, msg.length - nsym)), errorsCorrected: 0 };
  }
  const errLoc = rsFindErrorLocator(synd, nsym);
  const errPos = rsFindErrors([...errLoc].reverse(), msg.length);
  const corrected = rsCorrectErrata(msg, synd, errPos);
  const check = rsCalcSyndromes(corrected, nsym);
  if (Math.max(...check) !== 0) throw new Error("RS decode post-verification failed");
  return {
    data: new Uint8Array(corrected.slice(0, corrected.length - nsym)),
    errorsCorrected: errPos.length,
  };
}

// ─── Deterministic Block Permutation (Mulberry32, Exact Bit Match to Python) ─

function mulberry32(seed) {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6D2B79F5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1) >>> 0;
    t = (t ^ ((t + Math.imul(t ^ (t >>> 7), t | 61)) >>> 0)) >>> 0;
    return (t ^ (t >>> 14)) >>> 0;
  };
}

export const BLOCK_PERM = (() => {
  const arr = new Uint16Array(TOTAL_BLOCKS);
  for (let i = 0; i < TOTAL_BLOCKS; i++) arr[i] = i;
  const rng = mulberry32(PRNG_SEED);
  for (let i = TOTAL_BLOCKS - 1; i > 0; i--) {
    const j = rng() % (i + 1);
    const tmp = arr[i];
    arr[i] = arr[j];
    arr[j] = tmp;
  }
  return arr;
})();

// ─── Frame Packing & Unpacking ───────────────────────────────────────────────

export function canonicalProofMessage(chainId, wallet, timestamp, claim) {
  const name = (CHAINS[chainId] || `chain-${chainId}`).toUpperCase();
  const normWallet = Number(chainId) === 1 ? String(wallet).trim() : String(wallet).trim().toLowerCase();
  return `PIX-01|PROOF|${name}|${normWallet}|${timestamp}|${claim}`;
}

function writeUint64BE(buf, offset, num) {
  const big = BigInt(num);
  for (let i = 7; i >= 0; i--) {
    buf[offset + (7 - i)] = Number((big >> BigInt(i * 8)) & 0xFFn);
  }
}

function readUint64BE(buf, offset) {
  let v = 0n;
  for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(buf[offset + i]);
  return Number(v);
}

export function packPix01Frame(chain, action, payloadObj, demoKey = false) {
  const chainId = CHAIN_IDS[String(chain).toLowerCase()];
  if (!chainId) throw new Error(`Unsupported chain: ${chain}`);
  const actionId = ACTION_IDS[String(action).toUpperCase()];
  if (!actionId) throw new Error(`Action not in PIX-01 security whitelist: ${action}`);

  const flags = demoKey ? FLAG_DEMO_KEY : 0;
  const parts = [];
  const pushByte = (b) => parts.push(b & 0xFF);
  const pushBytes = (arr) => { for (let i = 0; i < arr.length; i++) parts.push(arr[i]); };

  if (actionId === 1) {
    const tokenRaw = encodeChainAddress(chainId, payloadObj.token_address);
    const amt = Number(payloadObj.amount_native ?? 0.1);
    if (!Number.isFinite(amt) || amt < 0 || amt > 1_000_000) throw new Error("Invalid amount_native");
    const amtMicro = Math.round(amt * 1_000_000);
    const slip = Math.round(Number(payloadObj.slippage_bps ?? 100));
    if (slip < 1 || slip > 5000) throw new Error("slippage_bps must be 1..5000");
    const ticker = utf8Enc.encode(String(payloadObj.ticker || "").trim().slice(0, 16));
    const note = utf8Enc.encode(String(payloadObj.note || "").trim()).slice(0, 44);
    pushByte(tokenRaw.length);
    pushBytes(tokenRaw);
    const tmp = new Uint8Array(10);
    writeUint64BE(tmp, 0, amtMicro);
    tmp[8] = (slip >> 8) & 0xFF;
    tmp[9] = slip & 0xFF;
    pushBytes(tmp);
    pushByte(ticker.length);
    pushBytes(ticker);
    pushByte(note.length);
    pushBytes(note);
  } else if (actionId === 2) {
    const walletRaw = encodeChainAddress(chainId, payloadObj.wallet);
    const ts = Number(payloadObj.timestamp) >>> 0;
    const claimBytes = utf8Enc.encode(String(payloadObj.claim || "").trim());
    const sigRaw = hexToBytes(String(payloadObj.signature_hex || ""));
    const expectedSigLen = chainId === 1 ? 64 : 65;
    if (sigRaw.length !== expectedSigLen) throw new Error(`Expected ${expectedSigLen}-byte signature`);
    const maxClaim = MAX_PAYLOAD_BYTES - (walletRaw.length + sigRaw.length + 6);
    if (claimBytes.length > maxClaim) {
      throw new Error(`Claim UTF-8 length (${claimBytes.length}B) exceeds ${maxClaim}B limit`);
    }
    pushByte(walletRaw.length);
    pushBytes(walletRaw);
    pushBytes([(ts >>> 24) & 0xFF, (ts >>> 16) & 0xFF, (ts >>> 8) & 0xFF, ts & 0xFF]);
    pushByte(claimBytes.length);
    pushBytes(claimBytes);
    pushBytes(sigRaw);
  } else if (actionId === 3) {
    const recRaw = encodeChainAddress(chainId, payloadObj.recipient);
    const amt = Number(payloadObj.amount_native ?? 0.05);
    if (!Number.isFinite(amt) || amt < 0 || amt > 1_000_000) throw new Error("Invalid tip amount");
    const amtMicro = Math.round(amt * 1_000_000);
    const memo = utf8Enc.encode(String(payloadObj.memo || "").trim()).slice(0, 64);
    pushByte(recRaw.length);
    pushBytes(recRaw);
    const tmp = new Uint8Array(8);
    writeUint64BE(tmp, 0, amtMicro);
    pushBytes(tmp);
    pushByte(memo.length);
    pushBytes(memo);
  } else if (actionId === 4) {
    const proto = Number(payloadObj.protocol_type ?? 1);
    if (![1, 2, 3].includes(proto)) throw new Error("protocol_type must be 1, 2, or 3");
    const price = Number(payloadObj.price_usdc ?? 0.01);
    if (!Number.isFinite(price) || price < 0 || price > 10_000) throw new Error("Invalid price_usdc");
    const epStr = String(payloadObj.endpoint || "").trim();
    if (!epStr.startsWith("https://") && !epStr.startsWith("mcp://")) {
      throw new Error("Endpoint must start with https:// or mcp://");
    }
    const ep = utf8Enc.encode(epStr);
    const tag = utf8Enc.encode(String(payloadObj.skill_tag || "agent-action").trim()).slice(0, 24);
    if (ep.length > MAX_PAYLOAD_BYTES - 11 - tag.length) throw new Error("Endpoint too long");
    pushByte(proto);
    const tmp = new Uint8Array(8);
    writeUint64BE(tmp, 0, Math.round(price * 1_000_000));
    pushBytes(tmp);
    pushByte(ep.length);
    pushBytes(ep);
    pushByte(tag.length);
    pushBytes(tag);
  }

  if (parts.length > MAX_PAYLOAD_BYTES) throw new Error("Payload exceeds 125-byte PIX-01 limit");

  const frame = new Uint8Array(DATA_BYTES);
  frame[0] = PIX_MAGIC[0];
  frame[1] = PIX_MAGIC[1];
  frame[2] = PIX_MAGIC[2];
  frame[3] = chainId;
  frame[4] = actionId;
  frame[5] = flags;
  frame[6] = parts.length;
  frame.set(parts, 7);

  const c = crc32(frame.subarray(0, DATA_BYTES - CRC_SIZE));
  frame[DATA_BYTES - 4] = (c >>> 24) & 0xFF;
  frame[DATA_BYTES - 3] = (c >>> 16) & 0xFF;
  frame[DATA_BYTES - 2] = (c >>> 8) & 0xFF;
  frame[DATA_BYTES - 1] = c & 0xFF;
  return frame;
}

export function unpackPix01Frame(frame) {
  if (frame.length !== DATA_BYTES) throw new Error("Invalid PIX-01 frame length");
  if (frame[0] !== PIX_MAGIC[0] || frame[1] !== PIX_MAGIC[1] || frame[2] !== PIX_MAGIC[2]) {
    throw new Error("No PIX-01 magic header found");
  }
  const expCrc =
    ((frame[DATA_BYTES - 4] << 24) |
      (frame[DATA_BYTES - 3] << 16) |
      (frame[DATA_BYTES - 2] << 8) |
      frame[DATA_BYTES - 1]) >>> 0;
  const actCrc = crc32(frame.subarray(0, DATA_BYTES - CRC_SIZE));
  if (expCrc !== actCrc) throw new Error("PIX-01 CRC32 integrity mismatch");

  const chainId = frame[3];
  const actionId = frame[4];
  const flags = frame[5];
  const payloadLen = frame[6];
  if (!CHAINS[chainId]) throw new Error(`Unknown chain_id: ${chainId}`);
  if (!ACTIONS[actionId]) throw new Error(`Action rejected by security whitelist: ${actionId}`);
  if (payloadLen > MAX_PAYLOAD_BYTES) throw new Error("Corrupted payload length");

  const p = frame.subarray(7, 7 + payloadLen);
  let pos = 0;
  let parsed = {};

  if (actionId === 1) {
    const alen = p[pos++];
    const tokenAddr = decodeChainAddress(chainId, p.subarray(pos, pos + alen)); pos += alen;
    const amtMicro = readUint64BE(p, pos); pos += 8;
    const slip = (p[pos] << 8) | p[pos + 1]; pos += 2;
    const tlen = p[pos++];
    const ticker = utf8Dec.decode(p.subarray(pos, pos + tlen)); pos += tlen;
    const nlen = p[pos++];
    const note = utf8Dec.decode(p.subarray(pos, pos + nlen)); pos += nlen;
    parsed = {
      token_address: tokenAddr,
      amount_native: Number((amtMicro / 1_000_000).toFixed(6)),
      slippage_bps: slip,
      ticker,
      note,
    };
  } else if (actionId === 2) {
    const alen = p[pos++];
    const wallet = decodeChainAddress(chainId, p.subarray(pos, pos + alen)); pos += alen;
    const ts = ((p[pos] << 24) | (p[pos + 1] << 16) | (p[pos + 2] << 8) | p[pos + 3]) >>> 0; pos += 4;
    const clen = p[pos++];
    const claim = utf8Dec.decode(p.subarray(pos, pos + clen)); pos += clen;
    const sigRaw = p.subarray(pos);
    parsed = {
      wallet,
      timestamp: ts,
      claim,
      signature_hex: bytesToHex(sigRaw),
      signature_valid: null, // verified asynchronously via crypto verifier
      demo_key: Boolean(flags & FLAG_DEMO_KEY),
      canonical_message: canonicalProofMessage(chainId, wallet, ts, claim),
    };
  } else if (actionId === 3) {
    const alen = p[pos++];
    const recipient = decodeChainAddress(chainId, p.subarray(pos, pos + alen)); pos += alen;
    const amtMicro = readUint64BE(p, pos); pos += 8;
    const mlen = p[pos++];
    const memo = utf8Dec.decode(p.subarray(pos, pos + mlen)); pos += mlen;
    parsed = {
      recipient,
      amount_native: Number((amtMicro / 1_000_000).toFixed(6)),
      memo,
    };
  } else if (actionId === 4) {
    const protoId = p[pos++];
    const protoMap = { 1: "x402", 2: "MCP", 3: "A2A" };
    const priceMicro = readUint64BE(p, pos); pos += 8;
    const eplen = p[pos++];
    const endpoint = utf8Dec.decode(p.subarray(pos, pos + eplen)); pos += eplen;
    const tlen = p[pos++];
    const skillTag = utf8Dec.decode(p.subarray(pos, pos + tlen)); pos += tlen;
    parsed = {
      protocol_type: protoMap[protoId] || `proto-${protoId}`,
      price_usdc: Number((priceMicro / 1_000_000).toFixed(6)),
      endpoint,
      skill_tag: skillTag,
    };
  }

  return {
    protocol: "PIX-01",
    chain_id: chainId,
    chain: CHAINS[chainId],
    action_id: actionId,
    action: ACTIONS[actionId],
    flags,
    demo_key: Boolean(flags & FLAG_DEMO_KEY),
    crc32: "0x" + actCrc.toString(16).padStart(8, "0"),
    payload_bytes: payloadLen,
    payload: parsed,
  };
}

// ─── Canvas DSP Encoder & Decoder (Exact Parity with Python) ─────────────────

function bytesToBits(bytes) {
  const bits = new Uint8Array(bytes.length * 8);
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    const base = i * 8;
    for (let k = 0; k < 8; k++) bits[base + k] = (b >> (7 - k)) & 1;
  }
  return bits;
}

function bitsToBytes(bits) {
  const out = new Uint8Array(bits.length >> 3);
  for (let i = 0; i < out.length; i++) {
    let v = 0;
    const base = i * 8;
    for (let k = 0; k < 8; k++) v = (v << 1) | bits[base + k];
    out[i] = v;
  }
  return out;
}

function quadMeanY(rgba, W, x0, x1, y0, y1) {
  let sum = 0;
  let count = 0;
  for (let y = y0; y < y1; y++) {
    let idx = (y * W + x0) * 4;
    for (let x = x0; x < x1; x++) {
      sum += 0.299 * rgba[idx] + 0.587 * rgba[idx + 1] + 0.114 * rgba[idx + 2];
      idx += 4;
      count++;
    }
  }
  return count > 0 ? sum / count : 0;
}

function addDeltaQuad(fbuf, W, x0, x1, y0, y1, delta) {
  for (let y = y0; y < y1; y++) {
    let idx = (y * W + x0) * 4;
    for (let x = x0; x < x1; x++) {
      fbuf[idx] = Math.min(255, Math.max(0, fbuf[idx] + delta));
      fbuf[idx + 1] = Math.min(255, Math.max(0, fbuf[idx + 1] + delta));
      fbuf[idx + 2] = Math.min(255, Math.max(0, fbuf[idx + 2] + delta));
      idx += 4;
    }
  }
}

export function encodeImageData(imageData, chain, action, payloadObj, demoKey = false, margin = 30.0) {
  const frame = packPix01Frame(chain, action, payloadObj, demoKey);
  const codeword = rsEncode(frame, RS_NSYM);
  const bits = bytesToBits(codeword);

  const W = imageData.width;
  const H = imageData.height;
  const orig = imageData.data;
  const fbuf = new Float32Array(orig.length);
  for (let i = 0; i < orig.length; i++) fbuf[i] = orig[i];

  const xs = new Int32Array(GRID_SIZE + 1);
  const ys = new Int32Array(GRID_SIZE + 1);
  for (let i = 0; i <= GRID_SIZE; i++) {
    xs[i] = Math.floor((i * W) / GRID_SIZE);
    ys[i] = Math.floor((i * H) / GRID_SIZE);
  }

  for (let rep = 0; rep < REPETITIONS; rep++) {
    const repOff = rep * TOTAL_BITS;
    for (let bitIdx = 0; bitIdx < TOTAL_BITS; bitIdx++) {
      const blk = BLOCK_PERM[repOff + bitIdx];
      const ty = Math.floor(blk / GRID_SIZE);
      const tx = blk % GRID_SIZE;
      const x0 = xs[tx], x2 = xs[tx + 1], x1 = (x0 + x2) >> 1;
      const y0 = ys[ty], y2 = ys[ty + 1], y1 = (y0 + y2) >> 1;
      const sign = bits[bitIdx] === 1 ? 1.0 : -1.0;

      for (let iter = 0; iter < 5; iter++) {
        const m00 = quadMeanY(fbuf, W, x0, x1, y0, y1);
        const m01 = quadMeanY(fbuf, W, x1, x2, y0, y1);
        const m10 = quadMeanY(fbuf, W, x0, x1, y1, y2);
        const m11 = quadMeanY(fbuf, W, x1, x2, y1, y2);
        const D = (m00 + m11) - (m01 + m10);
        if (sign * D >= margin) break;
        const need = sign * margin - D;
        const step = Math.max(-22.0, Math.min(22.0, need / 4.0));
        addDeltaQuad(fbuf, W, x0, x1, y0, y1, step);
        addDeltaQuad(fbuf, W, x1, x2, y1, y2, step);
        addDeltaQuad(fbuf, W, x1, x2, y0, y1, -step);
        addDeltaQuad(fbuf, W, x0, x1, y1, y2, -step);
      }
    }
  }

  const outData = new Uint8ClampedArray(orig.length);
  const heatData = new Uint8ClampedArray(orig.length);
  let mseSum = 0;
  for (let i = 0; i < orig.length; i += 4) {
    const r = Math.round(fbuf[i]);
    const g = Math.round(fbuf[i + 1]);
    const b = Math.round(fbuf[i + 2]);
    outData[i] = r;
    outData[i + 1] = g;
    outData[i + 2] = b;
    outData[i + 3] = 255;

    const dr = r - orig[i];
    const dg = g - orig[i + 1];
    const db = b - orig[i + 2];
    mseSum += dr * dr + dg * dg + db * db;

    // Amplified luminance delta heatmap (emerald = positive wave, amber = negative wave)
    const avgD = (dr + dg + db) / 3;
    const mag = Math.min(255, Math.abs(avgD) * 18);
    if (avgD >= 0) {
      heatData[i] = 16;
      heatData[i + 1] = Math.round(40 + mag * 0.84);
      heatData[i + 2] = Math.round(35 + mag * 0.52);
    } else {
      heatData[i] = Math.round(45 + mag * 0.82);
      heatData[i + 1] = Math.round(35 + mag * 0.55);
      heatData[i + 2] = 18;
    }
    heatData[i + 3] = 255;
  }

  const mse = mseSum / (W * H * 3);
  const psnrDb = mse <= 1e-12 ? 99.9 : Number((10 * Math.log10((255 * 255) / mse)).toFixed(2));

  return {
    encodedImageData: new ImageData(outData, W, H),
    heatmapImageData: new ImageData(heatData, W, H),
    psnrDb,
    codewordBytes: CODEWORD_BYTES,
    rsParityBytes: RS_NSYM,
    repetitions: REPETITIONS,
    parsed: unpackPix01Frame(frame),
  };
}

function buildNormalizedY512(rgba, W, H) {
  const N = 512;
  const srcY = new Float32Array(W * H);
  for (let i = 0, p = 0; i < srcY.length; i++, p += 4) {
    srcY[i] = 0.299 * rgba[p] + 0.587 * rgba[p + 1] + 0.114 * rgba[p + 2];
  }
  const out = new Float32Array(N * N);
  const scaleX = W / N;
  const scaleY = H / N;
  for (let y = 0; y < N; y++) {
    const sy = Math.min(H - 1, Math.max(0, (y + 0.5) * scaleY - 0.5));
    const y0 = Math.floor(sy);
    const y1 = Math.min(H - 1, y0 + 1);
    const fy = sy - y0;
    const row0 = y0 * W;
    const row1 = y1 * W;
    const outRow = y * N;
    for (let x = 0; x < N; x++) {
      const sx = Math.min(W - 1, Math.max(0, (x + 0.5) * scaleX - 0.5));
      const x0 = Math.floor(sx);
      const x1 = Math.min(W - 1, x0 + 1);
      const fx = sx - x0;
      const v0 = srcY[row0 + x0] * (1 - fx) + srcY[row0 + x1] * fx;
      const v1 = srcY[row1 + x0] * (1 - fx) + srcY[row1 + x1] * fx;
      out[outRow + x] = v0 * (1 - fy) + v1 * fy;
    }
  }
  return out;
}

function quadMeanYPlane(yPlane, stride, x0, x1, y0, y1) {
  let sum = 0;
  let count = 0;
  for (let y = y0; y < y1; y++) {
    const base = y * stride;
    for (let x = x0; x < x1; x++) {
      sum += yPlane[base + x];
      count++;
    }
  }
  return count > 0 ? sum / count : 0;
}

export function decodeImageData(imageData) {
  const origW = imageData.width;
  const origH = imageData.height;
  if (origW < 128 || origH < 128) throw new Error(`Image too small (${origW}x${origH}, min 128x128)`);

  const rgba = imageData.data;
  const dBlocks = new Float32Array(TOTAL_BLOCKS);

  if (origW % 128 !== 0 || origH % 128 !== 0) {
    // Bilinear normalization to exact 512x512 (8x8/block, 4x4/quadrant) eliminates phase aliasing
    const yPlane = buildNormalizedY512(rgba, origW, origH);
    for (let ty = 0; ty < GRID_SIZE; ty++) {
      const y0 = ty * 8, y1 = y0 + 4, y2 = y0 + 8;
      const rowOff = ty * GRID_SIZE;
      for (let tx = 0; tx < GRID_SIZE; tx++) {
        const x0 = tx * 8, x1 = x0 + 4, x2 = x0 + 8;
        const m00 = quadMeanYPlane(yPlane, 512, x0, x1, y0, y1);
        const m01 = quadMeanYPlane(yPlane, 512, x1, x2, y0, y1);
        const m10 = quadMeanYPlane(yPlane, 512, x0, x1, y1, y2);
        const m11 = quadMeanYPlane(yPlane, 512, x1, x2, y1, y2);
        dBlocks[rowOff + tx] = (m00 + m11) - (m01 + m10);
      }
    }
  } else {
    const xs = new Int32Array(GRID_SIZE + 1);
    const ys = new Int32Array(GRID_SIZE + 1);
    for (let i = 0; i <= GRID_SIZE; i++) {
      xs[i] = Math.floor((i * origW) / GRID_SIZE);
      ys[i] = Math.floor((i * origH) / GRID_SIZE);
    }
    for (let ty = 0; ty < GRID_SIZE; ty++) {
      const y0 = ys[ty], y2 = ys[ty + 1], y1 = (y0 + y2) >> 1;
      const rowOff = ty * GRID_SIZE;
      for (let tx = 0; tx < GRID_SIZE; tx++) {
        const x0 = xs[tx], x2 = xs[tx + 1], x1 = (x0 + x2) >> 1;
        const m00 = quadMeanY(rgba, origW, x0, x1, y0, y1);
        const m01 = quadMeanY(rgba, origW, x1, x2, y0, y1);
        const m10 = quadMeanY(rgba, origW, x0, x1, y1, y2);
        const m11 = quadMeanY(rgba, origW, x1, x2, y1, y2);
        dBlocks[rowOff + tx] = (m00 + m11) - (m01 + m10);
      }
    }
  }

  const bits = new Uint8Array(TOTAL_BITS);
  let totalConf = 0;
  for (let bitIdx = 0; bitIdx < TOTAL_BITS; bitIdx++) {
    let s = 0;
    for (let rep = 0; rep < REPETITIONS; rep++) {
      let v = dBlocks[BLOCK_PERM[rep * TOTAL_BITS + bitIdx]];
      if (v > 36.0) v = 36.0;
      else if (v < -36.0) v = -36.0;
      s += v;
    }
    bits[bitIdx] = s >= 0 ? 1 : 0;
    totalConf += Math.abs(s);
  }

  const rawCodeword = bitsToBytes(bits);
  const { data: frame, errorsCorrected } = rsDecode(rawCodeword, RS_NSYM);
  const parsed = unpackPix01Frame(frame);
  parsed.telemetry = {
    image_size: `${origW}x${origH}`,
    rs_errors_corrected: errorsCorrected,
    rs_max_correctable: RS_NSYM >> 1,
    avg_signal_confidence: Number((totalConf / TOTAL_BITS).toFixed(2)),
  };
  return parsed;
}
