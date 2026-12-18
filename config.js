/**
 * INVERSE ORDINALS ($PIX01) — Single-File Base Mainnet Launch Configuration
 *
 * After deploying on o1.exchange (Base):
 *   1. Paste your live Base ERC-20 Contract Address (0x...) into TOKEN_ADDRESS below.
 *   2. Optionally set CREATOR_WALLET (0x...) & your official X_URL.
 *   3. Re-upload the dist_static/ folder to GitHub Pages / Cloudflare Pages / Vercel (takes 15 seconds).
 *
 * Zero fabricated numbers: while TOKEN_ADDRESS is empty, the UI honestly displays PRE-LAUNCH STANDBY.
 */
window.PIX01_CONFIG = {
  TOKEN_NAME: "Inverse Ordinals",
  TOKEN_SYMBOL: "$PIX01",
  CHAIN: "base",
  LAUNCHPAD: "o1.exchange",
  BUY_TAX_PCT: 2.5,
  SELL_TAX_PCT: 2.5,
  TOKEN_ADDRESS: "0x08bd384e51865931a38e01f6cc3e680079c71c01",       // e.g. "0x..." — paste your Base o1 contract address after launch
  CREATOR_WALLET: "",      // optional Base 0x... address for live ETH balance readout
  X_URL: "https://x.com/PIX01Ordinals",
  GITHUB_URL: "https://github.com/tomatoGaGa/tomatoGaGa.github.io",
  BASE_RPCS: [
    "https://mainnet.base.org",
    "https://base-rpc.publicnode.com",
  ],
};
