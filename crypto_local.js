/**
 * PIX-01 Zero-Dependency Browser Cryptography Engine (ES6 / BigInt)
 * - RFC 8032 Ed25519 (Solana): sign & verify
 * - EIP-191 Secp256k1 + Keccak-256 (BSC / Base / Ethereum): sign & ecrecover verify
 * 100% client-side, zero external CDN dependencies, bit-exact compatible with PyNaCl & eth_account.
 */

import { CHAINS, CHAIN_IDS, b58Decode, b58Encode, bytesToHex, canonicalProofMessage, hexToBytes } from "./pix01.js?v=20261218";

const encUtf8 = new TextEncoder();

// ─── Pure JS SHA-512 (RFC 6234, BigInt 64-bit) ───────────────────────────────

const MASK64 = 0xffffffffffffffffn;
const SHA512_K = [
  0x428a2f98d728ae22n, 0x7137449123ef65cdn, 0xb5c0fbcfec4d3b2fn, 0xe9b5dba58189dbbcn,
  0x3956c25bf348b538n, 0x59f111f1b605d019n, 0x923f82a4af194f9bn, 0xab1c5ed5da6d8118n,
  0xd807aa98a3030242n, 0x12835b0145706fben, 0x243185be4ee4b28cn, 0x550c7dc3d5ffb4e2n,
  0x72be5d74f27b896fn, 0x80deb1fe3b1696b1n, 0x9bdc06a725c71235n, 0xc19bf174cf692694n,
  0xe49b69c19ef14ad2n, 0xefbe4786384f25e3n, 0x0fc19dc68b8cd5b5n, 0x240ca1cc77ac9c65n,
  0x2de92c6f592b0275n, 0x4a7484aa6ea6e483n, 0x5cb0a9dcbd41fbd4n, 0x76f988da831153b5n,
  0x983e5152ee66dfabn, 0xa831c66d2db43210n, 0xb00327c898fb213fn, 0xbf597fc7beef0ee4n,
  0xc6e00bf33da88fc2n, 0xd5a79147930aa725n, 0x06ca6351e003826fn, 0x142929670a0e6e70n,
  0x27b70a8546d22ffcn, 0x2e1b21385c26c926n, 0x4d2c6dfc5ac42aedn, 0x53380d139d95b3dfn,
  0x650a73548baf63den, 0x766a0abb3c77b2a8n, 0x81c2c92e47edaee6n, 0x92722c851482353bn,
  0xa2bfe8a14cf10364n, 0xa81a664bbc423001n, 0xc24b8b70d0f89791n, 0xc76c51a30654be30n,
  0xd192e819d6ef5218n, 0xd69906245565a910n, 0xf40e35855771202an, 0x106aa07032bbd1b8n,
  0x19a4c116b8d2d0c8n, 0x1e376c085141ab53n, 0x2748774cdf8eeb99n, 0x34b0bcb5e19b48a8n,
  0x391c0cb3c5c95a63n, 0x4ed8aa4ae3418acbn, 0x5b9cca4f7763e373n, 0x682e6ff3d6b2b8a3n,
  0x748f82ee5defb2fcn, 0x78a5636f43172f60n, 0x84c87814a1f0ab72n, 0x8cc702081a6439ecn,
  0x90befffa23631e28n, 0xa4506cebde82bde9n, 0xbef9a3f7b2c67915n, 0xc67178f2e372532bn,
  0xca273eceea26619cn, 0xd186b8c721c0c207n, 0xeada7dd6cde0eb1en, 0xf57d4f7fee6ed178n,
  0x06f067aa72176fban, 0x0a637dc5a2c898a6n, 0x113f9804bef90daen, 0x1b710b35131c471bn,
  0x28db77f523047d84n, 0x32caab7b40c72493n, 0x3c9ebe0a15c9bebcn, 0x431d67c49c100d4cn,
  0x4cc5d4becb3e42b6n, 0x597f299cfc657e2an, 0x5fcb6fab3ad6faecn, 0x6c44198c4a475817n,
];
const SHA512_IV = [
  0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n,
];

function rotr64(x, n) {
  return ((x >> n) | ((x << (64n - n)) & MASK64)) & MASK64;
}

export function sha512(data) {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  const bitLen = BigInt(bytes.length) * 8n;
  const rem = (bytes.length + 17) % 128;
  const padLen = rem === 0 ? 0 : 128 - rem;
  const padded = new Uint8Array(bytes.length + 17 + padLen);
  padded.set(bytes);
  padded[bytes.length] = 0x80;
  const dv = new DataView(padded.buffer);
  dv.setBigUint64(padded.length - 16, bitLen >> 64n, false);
  dv.setBigUint64(padded.length - 8, bitLen & MASK64, false);

  const H = SHA512_IV.slice();
  const W = new Array(80);
  for (let off = 0; off < padded.length; off += 128) {
    for (let i = 0; i < 16; i++) {
      W[i] = dv.getBigUint64(off + i * 8, false);
    }
    for (let i = 16; i < 80; i++) {
      const s0 = rotr64(W[i - 15], 1n) ^ rotr64(W[i - 15], 8n) ^ (W[i - 15] >> 7n);
      const s1 = rotr64(W[i - 2], 19n) ^ rotr64(W[i - 2], 61n) ^ (W[i - 2] >> 6n);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) & MASK64;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 80; i++) {
      const S1 = rotr64(e, 14n) ^ rotr64(e, 18n) ^ rotr64(e, 41n);
      const ch = (e & f) ^ ((~e & MASK64) & g);
      const t1 = (h + S1 + ch + SHA512_K[i] + W[i]) & MASK64;
      const S0 = rotr64(a, 28n) ^ rotr64(a, 34n) ^ rotr64(a, 39n);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) & MASK64;
      h = g; g = f; f = e; e = (d + t1) & MASK64;
      d = c; c = b; b = a; a = (t1 + t2) & MASK64;
    }
    H[0] = (H[0] + a) & MASK64; H[1] = (H[1] + b) & MASK64;
    H[2] = (H[2] + c) & MASK64; H[3] = (H[3] + d) & MASK64;
    H[4] = (H[4] + e) & MASK64; H[5] = (H[5] + f) & MASK64;
    H[6] = (H[6] + g) & MASK64; H[7] = (H[7] + h) & MASK64;
  }
  const out = new Uint8Array(64);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setBigUint64(i * 8, H[i], false);
  return out;
}

// ─── Pure JS Keccak-256 (Ethereum / EIP-191, 0x01 Domain Padding) ────────────

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROTC = [
  1n, 3n, 6n, 10n, 15n, 21n, 28n, 36n, 45n, 55n, 2n, 14n,
  27n, 41n, 56n, 8n, 25n, 43n, 62n, 18n, 39n, 61n, 20n, 44n,
];
const KECCAK_PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
  15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

function rotl64(x, n) {
  return (((x << n) & MASK64) | (x >> (64n - n))) & MASK64;
}

function keccakF1600(st) {
  const bc = new Array(5);
  for (let r = 0; r < 24; r++) {
    for (let i = 0; i < 5; i++) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1n);
      for (let j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    let t = st[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      bc[0] = st[j];
      st[j] = rotl64(t, KECCAK_ROTC[i]);
      t = bc[0];
    }
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) bc[i] = st[j + i];
      for (let i = 0; i < 5; i++) {
        st[j + i] ^= (~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5];
      }
    }
    st[0] ^= KECCAK_RC[r];
  }
}

export function keccak256(data) {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  const rate = 136; // 1088 bits for Keccak-256
  const st = new Array(25).fill(0n);
  const blockCount = Math.floor(bytes.length / rate) + 1;
  const padded = new Uint8Array(blockCount * rate);
  padded.set(bytes);
  padded[bytes.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;

  const dv = new DataView(padded.buffer);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      st[i] ^= dv.getBigUint64(off + i * 8, true);
    }
    keccakF1600(st);
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 4; i++) odv.setBigUint64(i * 8, st[i], true);
  return out;
}

// ─── Modular Arithmetic Helpers ──────────────────────────────────────────────

function mod(a, m) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m) {
  let result = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % m;
    e >>= 1n;
    b = (b * b) % m;
  }
  return result;
}

function modInv(a, m) {
  let t = 0n, newT = 1n;
  let r = m, newR = mod(a, m);
  while (newR !== 0n) {
    const q = r / newR;
    [t, newT] = [newT, t - q * newT];
    [r, newR] = [newR, r - q * newR];
  }
  if (r !== 1n) throw new Error("Non-invertible modular element");
  return t < 0n ? t + m : t;
}

function bytesToBigIntLE(bytes) {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

function bigIntToBytesLE(n, len) {
  const out = new Uint8Array(len);
  let v = n;
  for (let i = 0; i < len; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function bytesToBigIntBE(bytes) {
  let n = 0n;
  for (let i = 0; i < bytes.length; i++) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

function bigIntToBytesBE(n, len) {
  const out = new Uint8Array(len);
  let v = n;
  for (let i = len - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function concatBytes(...arrs) {
  const total = arrs.reduce((s, a) => s + a.length, 0);
  const out = new Uint8Array(total);
  let pos = 0;
  for (const a of arrs) {
    out.set(a, pos);
    pos += a.length;
  }
  return out;
}

// ─── RFC 8032 Ed25519 (Solana) ───────────────────────────────────────────────

const ED_P = (1n << 255n) - 19n;
const ED_L = (1n << 252n) + 27742317777372353535851937790883648493n;
const ED_D = mod(-121665n * modInv(121666n, ED_P), ED_P);
const ED_I = modPow(2n, (ED_P - 1n) / 4n, ED_P);
const ED_BY = mod(4n * modInv(5n, ED_P), ED_P);

function edRecoverX(y, signBit) {
  if (y >= ED_P) return null;
  const y2 = (y * y) % ED_P;
  const u = mod(y2 - 1n, ED_P);
  const v = mod(ED_D * y2 + 1n, ED_P);
  const v3 = (v * v % ED_P) * v % ED_P;
  const v7 = (v3 * v3 % ED_P) * v % ED_P;
  let x = (u * v3 % ED_P) * modPow((u * v7) % ED_P, (ED_P - 5n) / 8n, ED_P) % ED_P;
  const check = (v * x % ED_P) * x % ED_P;
  if (check !== u) {
    if (check === mod(-u, ED_P)) {
      x = (x * ED_I) % ED_P;
    } else {
      return null;
    }
  }
  if (x === 0n && signBit === 1) return null;
  if (Number(x & 1n) !== signBit) x = mod(-x, ED_P);
  return x;
}

const ED_BX = edRecoverX(ED_BY, 0);
const ED_BASE = [ED_BX, ED_BY, 1n, (ED_BX * ED_BY) % ED_P];
const ED_ZERO = [0n, 1n, 1n, 0n];

function edAdd(P, Q) {
  const [X1, Y1, Z1, T1] = P;
  const [X2, Y2, Z2, T2] = Q;
  const A = mod((Y1 - X1) * (Y2 - X2), ED_P);
  const B = mod((Y1 + X1) * (Y2 + X2), ED_P);
  const C = mod(2n * ED_D * T1 * T2, ED_P);
  const D = mod(2n * Z1 * Z2, ED_P);
  const E = mod(B - A, ED_P);
  const F = mod(D - C, ED_P);
  const G = mod(D + C, ED_P);
  const H = mod(B + A, ED_P);
  return [
    mod(E * F, ED_P),
    mod(G * H, ED_P),
    mod(F * G, ED_P),
    mod(E * H, ED_P),
  ];
}

function edMul(P, scalar) {
  let Q = ED_ZERO;
  let R = P;
  let k = scalar;
  while (k > 0n) {
    if (k & 1n) Q = edAdd(Q, R);
    R = edAdd(R, R);
    k >>= 1n;
  }
  return Q;
}

function edEncodePoint(P) {
  const zInv = modInv(P[2], ED_P);
  const x = (P[0] * zInv) % ED_P;
  const y = (P[1] * zInv) % ED_P;
  const out = bigIntToBytesLE(y, 32);
  if (x & 1n) out[31] |= 0x80;
  return out;
}

function edDecodePoint(bytes) {
  if (bytes.length !== 32) return null;
  const copy = new Uint8Array(bytes);
  const signBit = (copy[31] & 0x80) >> 7;
  copy[31] &= 0x7f;
  const y = bytesToBigIntLE(copy);
  const x = edRecoverX(y, signBit);
  if (x === null) return null;
  return [x, y, 1n, (x * y) % ED_P];
}

function edPointEquals(P, Q) {
  const x1z2 = mod(P[0] * Q[2], ED_P);
  const x2z1 = mod(Q[0] * P[2], ED_P);
  const y1z2 = mod(P[1] * Q[2], ED_P);
  const y2z1 = mod(Q[1] * P[2], ED_P);
  return x1z2 === x2z1 && y1z2 === y2z1;
}

export function ed25519KeypairFromSeed(seed32) {
  const h = sha512(seed32);
  const clamped = h.slice(0, 32);
  clamped[0] &= 248;
  clamped[31] &= 127;
  clamped[31] |= 64;
  const scalar = bytesToBigIntLE(clamped);
  const pubBytes = edEncodePoint(edMul(ED_BASE, scalar));
  return { scalar, prefix: h.slice(32, 64), publicKey: pubBytes };
}

export function ed25519Sign(seed32, messageBytes) {
  const { scalar, prefix, publicKey } = ed25519KeypairFromSeed(seed32);
  const r = mod(bytesToBigIntLE(sha512(concatBytes(prefix, messageBytes))), ED_L);
  const R = edEncodePoint(edMul(ED_BASE, r));
  const k = mod(bytesToBigIntLE(sha512(concatBytes(R, publicKey, messageBytes))), ED_L);
  const S = mod(r + k * scalar, ED_L);
  return concatBytes(R, bigIntToBytesLE(S, 32));
}

export function ed25519Verify(publicKey32, messageBytes, sig64) {
  if (publicKey32.length !== 32 || sig64.length !== 64) return false;
  const A = edDecodePoint(publicKey32);
  if (!A) return false;
  const Rbytes = sig64.slice(0, 32);
  const R = edDecodePoint(Rbytes);
  if (!R) return false;
  const S = bytesToBigIntLE(sig64.slice(32, 64));
  if (S >= ED_L) return false;
  const k = mod(bytesToBigIntLE(sha512(concatBytes(Rbytes, publicKey32, messageBytes))), ED_L);
  const lhs = edMul(ED_BASE, S);
  const rhs = edAdd(R, edMul(A, k));
  return edPointEquals(edMul(lhs, 8n), edMul(rhs, 8n));
}

// ─── Secp256k1 & EIP-191 (BSC / Base / Ethereum) ─────────────────────────────

const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_HALF_N = SECP_N >> 1n;
const SECP_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;
const SECP_G = [SECP_GX, SECP_GY, 1n];
const SECP_INF = [0n, 1n, 0n];

function secpDouble(P) {
  const [X1, Y1, Z1] = P;
  if (Z1 === 0n || Y1 === 0n) return SECP_INF;
  const Y1sq = mod(Y1 * Y1, SECP_P);
  const S = mod(4n * X1 * Y1sq, SECP_P);
  const M = mod(3n * X1 * X1, SECP_P);
  const X3 = mod(M * M - 2n * S, SECP_P);
  const Y3 = mod(M * (S - X3) - 8n * Y1sq * Y1sq, SECP_P);
  const Z3 = mod(2n * Y1 * Z1, SECP_P);
  return [X3, Y3, Z3];
}

function secpAdd(P, Q) {
  const [X1, Y1, Z1] = P;
  const [X2, Y2, Z2] = Q;
  if (Z1 === 0n) return Q;
  if (Z2 === 0n) return P;
  const Z1sq = mod(Z1 * Z1, SECP_P);
  const Z2sq = mod(Z2 * Z2, SECP_P);
  const U1 = mod(X1 * Z2sq, SECP_P);
  const U2 = mod(X2 * Z1sq, SECP_P);
  const S1 = mod(Y1 * Z2 * Z2sq, SECP_P);
  const S2 = mod(Y2 * Z1 * Z1sq, SECP_P);
  if (U1 === U2) {
    if (S1 !== S2) return SECP_INF;
    return secpDouble(P);
  }
  const H = mod(U2 - U1, SECP_P);
  const R = mod(S2 - S1, SECP_P);
  const H2 = mod(H * H, SECP_P);
  const H3 = mod(H * H2, SECP_P);
  const U1H2 = mod(U1 * H2, SECP_P);
  const X3 = mod(R * R - H3 - 2n * U1H2, SECP_P);
  const Y3 = mod(R * (U1H2 - X3) - S1 * H3, SECP_P);
  const Z3 = mod(H * Z1 * Z2, SECP_P);
  return [X3, Y3, Z3];
}

function secpMul(P, scalar) {
  let Q = SECP_INF;
  let R = P;
  let k = mod(scalar, SECP_N);
  while (k > 0n) {
    if (k & 1n) Q = secpAdd(Q, R);
    R = secpDouble(R);
    k >>= 1n;
  }
  return Q;
}

function secpToAffine(P) {
  if (P[2] === 0n) return null;
  const zInv = modInv(P[2], SECP_P);
  const zInv2 = mod(zInv * zInv, SECP_P);
  const zInv3 = mod(zInv2 * zInv, SECP_P);
  return [mod(P[0] * zInv2, SECP_P), mod(P[1] * zInv3, SECP_P)];
}

function toChecksumAddress(addrHex40) {
  const lower = addrHex40.toLowerCase();
  const hashHex = bytesToHex(keccak256(encUtf8.encode(lower)));
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    out += parseInt(hashHex[i], 16) >= 8 ? lower[i].toUpperCase() : lower[i];
  }
  return out;
}

function evmAddressFromAffinePub(x, y) {
  const pub64 = concatBytes(bigIntToBytesBE(x, 32), bigIntToBytesBE(y, 32));
  const h = keccak256(pub64);
  return toChecksumAddress(bytesToHex(h.slice(12, 32)));
}

function eip191Hash(msgText) {
  const msgBytes = encUtf8.encode(msgText);
  const prefix = encUtf8.encode(`\x19Ethereum Signed Message:\n${msgBytes.length}`);
  return keccak256(concatBytes(prefix, msgBytes));
}

function randomScalar(maxExclusive) {
  const buf = new Uint8Array(32);
  while (true) {
    crypto.getRandomValues(buf);
    const v = bytesToBigIntBE(buf);
    if (v >= 1n && v < maxExclusive) return v;
  }
}

export function evmPersonalSign(privScalar, msgText) {
  const z = bytesToBigIntBE(eip191Hash(msgText));
  const pubAff = secpToAffine(secpMul(SECP_G, privScalar));
  const address = evmAddressFromAffinePub(pubAff[0], pubAff[1]);

  while (true) {
    const k = randomScalar(SECP_N);
    const R = secpToAffine(secpMul(SECP_G, k));
    if (!R) continue;
    const r = mod(R[0], SECP_N);
    if (r === 0n) continue;
    let recid = Number(R[1] & 1n) + (R[0] >= SECP_N ? 2 : 0);
    let s = mod(modInv(k, SECP_N) * (z + r * privScalar), SECP_N);
    if (s === 0n) continue;
    // EIP-2 low-S normalization
    if (s > SECP_HALF_N) {
      s = SECP_N - s;
      recid ^= 1;
    }
    const v = 27 + recid;
    const sig = concatBytes(bigIntToBytesBE(r, 32), bigIntToBytesBE(s, 32), new Uint8Array([v]));
    return { address, signature: sig };
  }
}

export function evmRecoverPersonalSign(msgText, sig65) {
  if (sig65.length !== 65) return null;
  const r = bytesToBigIntBE(sig65.slice(0, 32));
  const s = bytesToBigIntBE(sig65.slice(32, 64));
  let v = sig65[64];
  if (v >= 27) v -= 27;
  if (v < 0 || v > 3 || r < 1n || r >= SECP_N || s < 1n || s >= SECP_N) return null;

  const x = r + (v >= 2 ? SECP_N : 0n);
  if (x >= SECP_P) return null;
  const rhs = mod(modPow(x, 3n, SECP_P) + 7n, SECP_P);
  let y = modPow(rhs, (SECP_P + 1n) / 4n, SECP_P);
  if (mod(y * y, SECP_P) !== rhs) return null;
  if (Number(y & 1n) !== (v & 1)) y = SECP_P - y;

  const z = bytesToBigIntBE(eip191Hash(msgText));
  const rInv = modInv(r, SECP_N);
  const u1 = mod(-z * rInv, SECP_N);
  const u2 = mod(s * rInv, SECP_N);
  const Q = secpToAffine(secpAdd(secpMul(SECP_G, u1), secpMul([x, y, 1n], u2)));
  if (!Q) return null;
  return evmAddressFromAffinePub(Q[0], Q[1]);
}

// ─── Public PIX-01 Protocol Helpers (Matching sdk/pix01.py 100%) ─────────────

export function createLocalDemoSignedProof(chain, claim, timestamp = null) {
  const chainKey = String(chain || "solana").toLowerCase();
  const chainId = CHAIN_IDS[chainKey];
  if (!chainId) throw new Error(`Unsupported chain: ${chain}`);
  const ts = timestamp !== null ? Number(timestamp) : Math.floor(Date.now() / 1000);
  const claimClean = String(claim || "").trim();
  if (!claimClean) throw new Error("Claim cannot be empty.");

  if (chainId === CHAIN_IDS.solana) {
    const seed = new Uint8Array(32);
    crypto.getRandomValues(seed);
    const kp = ed25519KeypairFromSeed(seed);
    const wallet = b58Encode(kp.publicKey);
    const msgText = canonicalProofMessage(chainId, wallet, ts, claimClean);
    const sig = ed25519Sign(seed, encUtf8.encode(msgText));
    return {
      chain: "solana",
      wallet,
      timestamp: ts,
      claim: claimClean,
      signature_hex: bytesToHex(sig),
      demo_key: true,
      canonical_message: msgText,
    };
  } else {
    const priv = randomScalar(SECP_N);
    const pubAff = secpToAffine(secpMul(SECP_G, priv));
    const wallet = evmAddressFromAffinePub(pubAff[0], pubAff[1]);
    const msgText = canonicalProofMessage(chainId, wallet, ts, claimClean);
    const { signature } = evmPersonalSign(priv, msgText);
    return {
      chain: CHAINS[chainId],
      wallet,
      timestamp: ts,
      claim: claimClean,
      signature_hex: bytesToHex(signature),
      demo_key: true,
      canonical_message: msgText,
    };
  }
}

export function verifyLocalSignedProof(chainId, wallet, timestamp, claim, signatureHex) {
  const msgText = canonicalProofMessage(Number(chainId), String(wallet).trim(), Number(timestamp), String(claim).trim());
  const cleanHex = String(signatureHex || "").trim().replace(/^0x/i, "");
  let sigBytes;
  try {
    sigBytes = hexToBytes(cleanHex);
  } catch (e) {
    return { valid: false, detail: `Malformed signature hex: ${e.message}` };
  }

  if (Number(chainId) === CHAIN_IDS.solana) {
    if (sigBytes.length !== 64) {
      return { valid: false, detail: `Invalid Ed25519 signature length (${sigBytes.length})` };
    }
    try {
      const pubBytes = b58Decode(String(wallet).trim());
      const ok = ed25519Verify(pubBytes, encUtf8.encode(msgText), sigBytes);
      return ok
        ? { valid: true, detail: "Ed25519 signature mathematically verified locally in browser" }
        : { valid: false, detail: "Ed25519 signature verification failed (tampered or mismatched signer)" };
    } catch (e) {
      return { valid: false, detail: `Ed25519 error: ${e.message}` };
    }
  } else {
    if (sigBytes.length !== 65) {
      return { valid: false, detail: `Invalid Secp256k1 signature length (${sigBytes.length})` };
    }
    try {
      const recovered = evmRecoverPersonalSign(msgText, sigBytes);
      if (recovered && recovered.toLowerCase() === String(wallet).trim().toLowerCase()) {
        return { valid: true, detail: `EIP-191 Secp256k1 recovered & verified locally (${recovered})` };
      }
      return { valid: false, detail: `EVM signer mismatch (recovered ${recovered || "null"})` };
    } catch (e) {
      return { valid: false, detail: `Secp256k1 error: ${e.message}` };
    }
  }
}
