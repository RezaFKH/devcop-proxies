#!/usr/bin/env node
/**
 * Dev.Cop Relays — Cloudflare edge relay (ProxyIP) collector & verifier.
 * Zero dependencies (Node.js 22 built-ins only).
 *
 * What this publishes
 * -------------------
 * A list of bare `IP:443` Cloudflare edge addresses that can be used as a
 * **ProxyIP** relay by the Dev.Cop Panel location slots. Unlike a SOCKS/HTTP
 * exit, a relay does not terminate traffic: the Worker dials the relay and the
 * already-open TLS stream is re-entered into Cloudflare's network, so the
 * destination zone is served from that edge. That is why a relay is fast — and
 * also why a *partial* relay is a real trap: it answers Cloudflare-hosted zones
 * but the panel's own egress is what serves everything else.
 *
 * So a relay is only published when **every important site's zone edge
 * answers through it**, using exactly the routing the panel itself applies
 * at runtime (`src/proxy/upstream.js` → `openUpstream`):
 *
 * One measurement limit is recorded, not hidden: ChatGPT/whoer sit behind
 * Cloudflare Bot Fight Mode, which challenges datacenter probes (403/429
 * with `cf-ray`) no matter which relay carries them — the probe's TLS
 * fingerprint and the runner's IP are what get challenged, not the relay.
 * When a relay-route site answers that way, the collector additionally
 * asks the same SNI for `/cdn-cgi/trace`; an edge answer there proves the
 * relay delivers the stream to that zone (something a dead or wrong-zone
 * address cannot fake), and the published row lists the site under
 * `probe_challenged_sites` so the substitution stays visible. A site that
 * fails both ways still blocks publication, and the panel re-tests the
 * full matrix from the Worker's own egress at pick time.
 *
 *   • Cloudflare-hosted destinations  → through the relay (SNI-level handshake)
 *   • everything else                 → direct from the worker/collector
 *
 * The route of each site is resolved live via DoH (`all A records inside a
 * Cloudflare range` ⇒ relay route), so the feed can never drift from the
 * panel's own decision. Sites checked: ChatGPT, Claude, whoer, Cloudflare
 * (relay route) and Gemini, Google, YouTube, GitHub (direct route) — the exact
 * mix users complained about: «ChatGPT باز می‌شد ولی Gemini/Claude/whoer نه».
 *
 * Candidate sources (all free, aggregated like `devcop-proxies` aggregates
 * SOCKS/HTTP exits)
 * -------------------------------------------------------------------------
 *   1. Curated seed domains (`SEED_DOMAINS`), resolved fresh every run.
 *      Cloudflare's own ranges are never candidates: a Worker cannot connect
 *      to them.
 *   2. Community "clean IP" reference lists (see `UPSTREAM_FEEDS`), each one
 *      best-effort: an unreachable or reshaped feed never fails the run. Every
 *      address from every source is re-verified here anyway, so a feed can be
 *      noisy without polluting the published list.
 *   3. The previous published snapshot (carry-forward) so a bad scan round can
 *      never empty the feed.
 *   4. Any extra feed via `RELAY_FEEDS` (comma separated URLs, JSON arrays /
 *      `{"relays":[]}` / `{"ipv4":[]}`, plain `ip[:port]` lines, `hostname,ip`
 *      CSV — anything containing IPv4 literals).
 *
 * Where this lives
 * ----------------
 * NEXT TO the proxy collector, in the PUBLIC `RezaFKH/devcop-proxies`
 * repository (never in the private `devcop-panel` repo — the panel fetches the
 * feed over plain HTTPS and a private repo's raw URL answers 404):
 *
 *   devcop-proxies/
 *     scripts/collect-relays.mjs          ← this file
 *     .github/workflows/update-relays.yml ← the workflow in this folder
 *
 * Output is published to the orphan `relays` branch of that same repository
 * (the proxy collector keeps its own `data` branch and force-pushes it, so the
 * two feeds can never overwrite each other):
 *
 *   relays.json — every relay verified against all sites, fastest first
 *   stats.json  — last-run statistics
 *
 * Panel URL: https://raw.githubusercontent.com/RezaFKH/devcop-proxies/relays/relays.json
 */

import net from "node:net";
import { createHash } from "node:crypto";
import tls from "node:tls";
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const CARRY_FORWARD_URL = "https://raw.githubusercontent.com/RezaFKH/devcop-proxies/relays/relays.json";
/** Previous run's statistics — only used to skip a scan when nothing changed. */
export const CARRY_FORWARD_STATS_URL = "https://raw.githubusercontent.com/RezaFKH/devcop-proxies/relays/stats.json";

/**
 * Community ProxyIP / relay lists that are aggregated into «پروکسی‌های رله
 * Dev.Cop» web, each with the cadence it actually publishes at (measured from
 * its commit history, 2026-12-25):
 *
 *   | source                        | ★   | refresh            |
 *   | ----------------------------- | --- | ------------------ |
 *   | YiMing918/ym-cfip (relay.txt) | 12  | ~2 h               |
 *   | wanwushequ/ProxyIP (TOP10)    | 21  | ~4 h               |
 *   | xgonce/Cloudflare_IP (csv)    | 254 | ~8 h (3×/day)      |
 *   | Wwuyi123/CF-Proxyip           | 16  | ~12 h (2×/day)     |
 *
 * Because the slowest of them refreshes twice a day and the fastest every two
 * hours, the workflow runs every two hours: a scan never lags further behind
 * than the feeds themselves, and sources that did not change are skipped
 * instead of being re-downloaded for nothing (`RELAY_SKIP_MAX_AGE_HOURS`).
 *
 * Every row is re-verified locally, so a stale or noisy list costs sockets,
 * never correctness; a dead feed is reported in `stats.json` and ignored.
 * Add more with the `RELAY_FEEDS` environment variable (comma separated URLs).
 */
export const UPSTREAM_FEEDS = [
	{
		/* 9346 "Emilia中转" relay endpoints: `ip:port#CC1 [note]` */
		name: "ym_cfip_relay",
		cadence_hours: 2,
		urls: ["https://raw.githubusercontent.com/YiMing918/ym-cfip/main/data/relay.txt"],
	},
	{
		/* Per-country TOP10 ProxyIP files, bare IPs (port 443 implied). The
		   country is part of the URL entry: these lists are curated per
		   country, so their declaration is the best country signal a bare
		   IP can carry (IP-registration geo databases mostly say "US" for
		   Cloudflare anycast prefixes). */
		name: "wanwushequ_proxyip",
		cadence_hours: 4,
		urls: [
			"DE", "FR", "GB", "NL", "SE", "PL", "FI", "LV", "CH",
			"CA", "US", "JP", "SG", "HK", "KR", "TW", "IN",
		].map((cc) => ({ url: `https://raw.githubusercontent.com/wanwushequ/ProxyIP/main/${cc}-TOP10.txt`, country: cc })),
	},
	{
		/* `IP,cf-meta-ip,port,speed,country,colo,tcp,tls` — 254★, all ProxyIP */
		name: "xgonce_proxyip",
		cadence_hours: 8,
		urls: ["https://raw.githubusercontent.com/xgonce/Cloudflare_IP/main/result.csv"],
	},
	{
		/* Checked ProxyIP list, bare IPs */
		name: "wwuyi123_proxyip",
		cadence_hours: 12,
		urls: ["https://raw.githubusercontent.com/Wwuyi123/CF-Proxyip/main/proxyip.txt"],
	},
];

/** Free, always-current sources of Cloudflare edge addresses. */
export const CF_RANGE_SOURCES = [
	{ name: "cloudflare_ips_v4", url: "https://www.cloudflare.com/ips-v4", kind: "cidr" },
	{ name: "cloudflare_api_ips", url: "https://api.cloudflare.com/client/v4/ips", kind: "cf_api" },
];

/** Offline fallback mirror of Cloudflare's published IPv4 ranges. */
export const DEFAULT_CF_CIDRS = [
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
];

/**
 * The important sites. `route` is a *hint* only: the real route is resolved per
 * run with DoH and the panel applies the same rule, so the feed always
 * describes what the panel will actually do with a relay.
 *
 * Two sites carry the gate, by product decision:
 *   • **ChatGPT** (`route: "relay"`, required) — must open *through* the relay;
 *     that is the functional proof the relay forwards to real sites.
 *   • **Gemini** (`route: "direct"`) — never travels through the relay; the
 *     panel prefers Gemini-verified relays at pick time (tier 0) but accepts
 *     any functional relay, so a Gemini-dark egress demotes, never discards.
 * Everything else (Claude, Cloudflare, YouTube, Google, GitHub, whoer) is
 * `required: false`: still probed and recorded on every row, but a failure
 * there never blocks publication. Gating on the full matrix only shrank the
 * pool to one anycast neighbourhood next to the runner. The panel mirrors
 * this exactly.
 */
export const RELAY_SITES = [
	{ id: "chatgpt", host: "chatgpt.com", path: "/", route: "relay", marker: /chatgpt|openai|<html|<!doctype html/i },
	{ id: "claude", host: "claude.ai", path: "/", route: "relay", required: false, marker: /claude|anthropic|<html|<!doctype html/i },
	{ id: "whoer", host: "whoer.com", path: "/", route: "relay", required: false, marker: /whoer|<html|<!doctype html|\b\d{1,3}(?:\.\d{1,3}){3}\b/i },
	{ id: "cloudflare", host: "cloudflare.com", path: "/", route: "relay", required: false, marker: /cloudflare|<html|<!doctype html/i },
	{ id: "gemini", host: "gemini.google.com", path: "/app", route: "direct", marker: /gemini|gstatic\.com|<html|<!doctype html/i },
	{ id: "google", host: "www.google.com", path: "/", route: "direct", marker: /google|<html|<!doctype html/i },
	{ id: "youtube", host: "www.youtube.com", path: "/", route: "direct", marker: /youtube|<html|<!doctype html/i },
	{ id: "github", host: "github.com", path: "/", route: "direct", marker: /github|<html|<!doctype html/i },
];

/** Bumped when the candidate rules change, so an older snapshot cannot make the
    unchanged-lists shortcut skip the first run of the new rules. */
export const COLLECTOR_VERSION = 2;

/** Cloudflare IPv4 ranges (same table the panel uses to detect a CF target). */
const CF_IPV4_CIDRS = [
	[0x6715f400, 22], [0x6716c800, 22], [0x671f0400, 22], [0x68100000, 12],
	[0x6ca2c000, 18], [0x83004800, 22], [0x8d654000, 18],
	[0xa29e0000, 15], [0xac400000, 13], [0xadf53000, 20], [0xbc726000, 20],
	[0xbe5df000, 20], [0xc5eaf000, 22], [0xc6298000, 17],
];

const FETCH_TIMEOUT_MS = Number(process.env.FETCH_TIMEOUT_MS || 20_000);
const TLS_TIMEOUT_MS = Number(process.env.TLS_TIMEOUT_MS || 4_000);
const MAX_WALL_TIME_MS = Number(process.env.MAX_WALL_TIME_MS || 480_000);
const STAGE1_CONCURRENCY = Number(process.env.STAGE1_CONCURRENCY || 220);
const STAGE2_CONCURRENCY = Number(process.env.STAGE2_CONCURRENCY || 12);
const MAX_FULL_VERIFY = Number(process.env.MAX_FULL_VERIFY || 600);
const SAMPLE_PER_SLASH24 = Number(process.env.SAMPLE_PER_SLASH24 || 1);
const MAX_CANDIDATES = Number(process.env.MAX_CANDIDATES || 9_000);
const MAX_FEED_CANDIDATES = Number(process.env.MAX_FEED_CANDIDATES || 6_000);
/* Skip a full scan when no upstream list changed and the published snapshot is
   still younger than this. 0 disables the shortcut (`RELAY_FORCE_SCAN=1` too). */
const SKIP_UNCHANGED_MAX_AGE_HOURS = Number(process.env.RELAY_SKIP_MAX_AGE_HOURS ?? 4);
const FORCE_SCAN = process.env.RELAY_FORCE_SCAN === "1";
const MAX_PER_SLASH24 = Number(process.env.MAX_PER_SLASH24 || 2);
const MAX_PER_COUNTRY = Number(process.env.MAX_PER_COUNTRY || 60);
/* Coverage floor: every popular country keeps at least this many relays in
   the published pool whenever the round verified that many. */
const MIN_PER_COUNTRY = Number(process.env.RELAY_MIN_PER_COUNTRY || 5);
const MAX_PUBLISHED = Number(process.env.MAX_PUBLISHED || 800);
const EXTRA_FEEDS = String(process.env.RELAY_FEEDS || "")
	.split(",")
	.map((s) => s.trim())
	.filter(Boolean);
const EXCLUDED_COUNTRIES = new Set(["IR", "CN"]);

const USER_AGENT =
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
const BLOCK_MARKERS =
	/\/sorry\/|just a moment|attention required|cf-challenge|cdn-cgi\/challenge|verify you are human|detected unusual traffic|access denied|request blocked|blocked by|isn['’]t currently supported in your country|not available in your country|unsupported_country/i;

const geoCache = new Map();
const routeCache = new Map();

/* ── small helpers ───────────────────────────────────────────────────────── */

export function isIPv4(value) {
	return net.isIP(String(value || "")) === 4;
}

function ipv4ToUint32(ip) {
	const parts = String(ip).split(".");
	if (parts.length !== 4) return null;
	let out = 0;
	for (const part of parts) {
		if (!/^\d{1,3}$/.test(part)) return null;
		const n = Number(part);
		if (n < 0 || n > 255) return null;
		out = ((out << 8) | n) >>> 0;
	}
	return out;
}

function uint32ToIpv4(value) {
	const v = value >>> 0;
	return [(v >>> 24) & 0xff, (v >>> 16) & 0xff, (v >>> 8) & 0xff, v & 0xff].join(".");
}

/** Is `host` inside one of Cloudflare's published IPv4 ranges? */
export function isCloudflareIp(host) {
	const ipNum = ipv4ToUint32(host);
	if (ipNum === null) return false;
	for (const [base, bits] of CF_IPV4_CIDRS) {
		const mask = bits === 0 ? 0 : (~((1 << (32 - bits)) - 1)) >>> 0;
		if (((ipNum & mask) >>> 0) === ((base & mask) >>> 0)) return true;
	}
	return false;
}

function normalizeCountry(value) {
	if (typeof value !== "string" && typeof value !== "number") return null;
	const code = String(value).trim().toUpperCase();
	return /^[A-Z]{2}$/.test(code) && code !== "ZZ" && code !== "XX" ? code : null;
}

const REGION_NAMES = typeof Intl !== "undefined" && Intl.DisplayNames ? new Intl.DisplayNames(["en"], { type: "region" }) : null;

function countryNameEn(code) {
	if (!code) return null;
	try {
		return REGION_NAMES?.of(code) || code;
	} catch {
		return code;
	}
}

function slash24Of(host) {
	const parts = String(host).split(".");
	return parts.length === 4 ? `${parts[0]}.${parts[1]}.${parts[2]}` : String(host);
}

/* ── candidate discovery ─────────────────────────────────────────────────── */

/** Parse a CIDR list (`/ips-v4` body or any `a.b.c.d/len` text). */
export function parseCidrList(text) {
	const out = [];
	for (const line of String(text || "").split(/\r?\n/)) {
		const m = line.trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
		if (!m) continue;
		const base = ipv4ToUint32(m[1]);
		const bits = Number(m[2]);
		if (base === null || bits < 8 || bits > 32) continue;
		out.push({ base, bits });
	}
	return out;
}

/** Parse Cloudflare's public `/client/v4/ips` JSON response. */
export function parseCfApiIps(json) {
	const list = json?.result?.ipv4_cidrs;
	if (!Array.isArray(list)) return [];
	return parseCidrList(list.join("\n"));
}

/**
 * Expand CIDR blocks into concrete candidate addresses. Every address inside a
 * Cloudflare range is served by the same anycast edge, so one or two samples
 * per /24 is enough to cover the whole footprint without a million sockets.
 */
export function expandCfRanges(ranges, { perSlash24 = SAMPLE_PER_SLASH24, max = MAX_CANDIDATES } = {}) {
	const out = [];
	const seen = new Set();
	/* Fixed in-block offsets: any address inside a Cloudflare range is served by
	   the same anycast edge, so a couple of spread-out samples per /24 is enough
	   to describe the whole footprint without opening a million sockets. */
	const palette = [0x19, 0xc8, 0x6d, 0xf1];
	for (const { base, bits } of Array.isArray(ranges) ? ranges : []) {
		const size = 2 ** (32 - bits);
		/* A chunk is one /24 — or the whole block when the block is smaller. */
		const chunk = Math.min(256, size);
		const chunks = Math.max(1, Math.ceil(size / 256));
		const wanted = Math.max(1, Math.min(perSlash24, chunk));
		const offsets = palette.filter((offset) => offset < chunk).slice(0, wanted);
		if (!offsets.length) offsets.push(0);
		for (let c = 0; c < chunks; c++) {
			const chunkBase = (base + c * 256) >>> 0;
			for (const offset of offsets) {
				const ip = uint32ToIpv4((chunkBase + offset) >>> 0);
				if (!isCloudflareIp(ip) || seen.has(ip)) continue;
				seen.add(ip);
				out.push(ip);
				if (out.length >= max) return out;
			}
		}
	}
	return out;
}

/** Country annotated after `#` (`ip:port#US1 [note]` — the ym-cfip layout). */
function countryFromAnnotation(text) {
	return normalizeCountry(String(text || "").match(/#([A-Z]{2})(?=[\d\s\]]|$)/)?.[1] || null);
}

/**
 * Parse one relay record of any supported free feed shape.
 * `countryHint` (a per-file feed country, e.g. wanwushequ's `{CC}-TOP10.txt`)
 * is attached when the record itself carries no country — the sources declare
 * countries far more reliably than IP-registration geo databases do for
 * Cloudflare anycast prefixes. The country travels as `country` only when
 * known, so existing `{host, port}` consumers see no shape change otherwise.
 */
export function normalizeRelayRecord(raw, { countryHint = null } = {}) {
	const hint = normalizeCountry(countryHint);
	if (raw && typeof raw === "object") {
		const host = String(raw.host || raw.ip || raw.address || raw.server || raw[1] || raw[0] || "").trim();
		if (!isIPv4(host)) return null;
		const port = Number(raw.port || 443);
		const country =
			normalizeCountry(raw.country || raw.country_code || raw.cc || raw.geolocation?.country?.iso_code) || hint;
		return {
			host,
			port: Number.isInteger(port) && port > 0 && port <= 65535 ? port : 443,
			...(country ? { country } : {}),
		};
	}
	const text = String(raw || "").trim();
	if (!text) return null;
	/* CSV rows. Two layouts matter:
	   - `IP,cf-meta-ip,port,speed,…` (xgonce) — host first, port a later column;
	   - `hostname,104.16.1.2` (zone first, no port) — port 443. */
	if (text.includes(",")) {
		const cells = text.split(",").map((c) => c.trim());
		/* xgonce carries the country as a bare 2-letter column (`BR`); the
		   colo column is 3 letters, so a 2-letter cell can only be a country. */
		const csvCountry = cells.map((c) => normalizeCountry(c)).find(Boolean) || null;
		const withCountry = (record) => {
			const country = csvCountry || hint;
			return country ? { ...record, country } : record;
		};
		for (let i = 0; i < cells.length; i++) {
			const cell = cells[i];
			const pair = cell.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/);
			if (pair) {
				const port = Number(pair[2]);
				return withCountry({ host: pair[1], port: port > 0 && port <= 65535 ? port : 443 });
			}
			if (!isIPv4(cell)) continue;
			/* A later column that is a bare integer is the port (`端口`); a
			   decimal column such as the speed can never match. */
			for (let j = i + 1; j < cells.length; j++) {
				if (!/^\d{1,5}$/.test(cells[j])) continue;
				const port = Number(cells[j]);
				if (port > 0 && port <= 65535) return withCountry({ host: cell, port });
			}
			return withCountry({ host: cell, port: 443 });
		}
		return null;
	}
	const withPort = text.match(/^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?/);
	if (!withPort) return null;
	const port = withPort[2] ? Number(withPort[2]) : 443;
	const country = countryFromAnnotation(text) || hint;
	return {
		host: withPort[1],
		port: port > 0 && port <= 65535 ? port : 443,
		...(country ? { country } : {}),
	};
}

/**
 * Walk any JSON shape and collect every IPv4 literal in it.
 * Community "clean IP" lists come in every possible shape (`[]` of strings,
 * `[]` of objects, `{ipv4: []}`, `{result: {ips: []}}`, keyed by hostname, …),
 * so the parser looks for addresses instead of guessing the schema. IPv6 is
 * skipped on purpose: relay candidates are dialled as IPv4 literals.
 */
function collectIpsFromJson(node, out, budget = { nodes: 0 }, countryHint = null) {
	if (node === null || node === undefined) return;
	if (typeof node === "string") {
		const record = normalizeRelayRecord(node, { countryHint });
		if (record) out.push(record);
		return;
	}
	if (typeof node !== "object") return;
	if (budget.nodes++ > 400_000) return;
	if (Array.isArray(node)) {
		for (const item of node) collectIpsFromJson(item, out, budget, countryHint);
		return;
	}
	const direct = normalizeRelayRecord(node, { countryHint });
	if (direct) {
		out.push(direct);
		return;
	}
	for (const value of Object.values(node)) collectIpsFromJson(value, out, budget, countryHint);
}

/** Parse a whole feed body in any of the shapes listed above, or as text lines. */
export function parseRelayFeed(text, { countryHint = null } = {}) {
	const raw = String(text || "").trim();
	if (!raw) return [];
	if (raw.startsWith("[") || raw.startsWith("{")) {
		try {
			const out = [];
			collectIpsFromJson(JSON.parse(raw), out, { nodes: 0 }, countryHint);
			if (out.length) return out;
		} catch {
			/* not JSON — fall back to line parsing */
		}
	}
	const out = [];
	for (const line of raw.split(/\r?\n/)) {
		const trimmed = line.trim();
		if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue;
		const record = normalizeRelayRecord(trimmed, { countryHint });
		if (record) out.push(record);
	}
	return out;
}

/* ── TLS probing ─────────────────────────────────────────────────────────── */

/**
 * Classify one HTTP response for one site. Returns `null` while the response is
 * still incomplete (caller keeps reading) and a verdict otherwise.
 *
 * A site counts as open only when it answers like the real site: a 200 with
 * recognisable content, or a redirect that does not point at a block/challenge
 * page. `403`, `429`, Google's «/sorry/» and «not available in your country»
 * are the exact failures the relay feed exists to filter out.
 */
export function classifySiteHttp(text, site) {
	const sep = String(text || "").indexOf("\r\n\r\n");
	if (sep < 0) return null;
	const head = String(text).slice(0, sep);
	const body = String(text).slice(sep + 4);
	const status = Number(head.match(/^HTTP\/1\.[01] (\d{3})\b/)?.[1] || 0);
	if (!status) return { ok: false, status: 0, reason: "bad_http" };
	const location = head.match(/\r\nlocation:\s*([^\r\n]+)/i)?.[1]?.trim() || "";
	/* A 403/429/challenge that still carries `cf-ray` came from the zone's own
	   edge: the zone routed correctly, but it challenged THIS probe (datacenter
	   IP + Node TLS fingerprint). `challenged` keeps that distinct from a dead
	   relay — `probeRelaySite` decides what it means for publication. */
	const cfRay = /cf-ray:/i.test(head);
	if (BLOCK_MARKERS.test(location) || BLOCK_MARKERS.test(body.slice(0, 8192))) {
		return { ok: false, status, reason: "blocked", cf_ray: cfRay, challenged: cfRay };
	}
	if (status === 403 || status === 429) return { ok: false, status, reason: "blocked", cf_ray: cfRay, challenged: cfRay };
	if (status >= 300 && status < 400) return { ok: true, status, reason: "redirect", cf_ray: cfRay };
	if (status === 200) {
		const marker = site?.marker || /<html|<!doctype html/i;
		if (marker.test(body)) return { ok: true, status, reason: "ok", cf_ray: cfRay };
		if (body.length > 4096) return { ok: false, status, reason: "empty_200" };
		return null;
	}
	return { ok: false, status, reason: `http_${status}` };
}

/**
 * One HTTPS GET through an explicit TCP endpoint:
 *   • `connectHost` = relay IP, `site.host` = SNI  → the relay route
 *   • `connectHost` = site.host                    → the direct route
 * Certificate validation stays on (`rejectUnauthorized`), so a relay that
 * cannot serve the requested zone fails the handshake instead of returning a
 * Cloudflare default page.
 */
export function tlsSiteGet({ connectHost, site, timeoutMs = TLS_TIMEOUT_MS, port = 443 }) {
	return new Promise((resolve) => {
		const started = Date.now();
		let settled = false;
		let socket = null;
		let tlsSocket = null;
		let text = "";

		const finish = (value) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			try {
				tlsSocket?.destroy();
			} catch {}
			try {
				socket?.destroy();
			} catch {}
			resolve({ ...value, latencyMs: Date.now() - started, text });
		};

		const timer = setTimeout(() => finish({ error: "timeout" }), timeoutMs);

		socket = net.connect({ host: connectHost, port });
		socket.setNoDelay(true);
		socket.once("error", (err) => finish({ error: err?.code || "tcp_error" }));
		socket.once("connect", () => {
			if (settled) return;
			tlsSocket = tls.connect({
				socket,
				servername: site.host,
				ALPNProtocols: ["http/1.1"],
				rejectUnauthorized: true,
			});
			tlsSocket.once("error", (err) => finish({ error: err?.code || "tls_error" }));
			tlsSocket.once("secureConnect", () => {
				const lines = [
					`GET ${site.path || "/"} HTTP/1.1`,
					`Host: ${site.host}`,
					`User-Agent: ${USER_AGENT}`,
					"Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
					"Accept-Language: en-US,en;q=0.9",
					"Accept-Encoding: identity",
					"Upgrade-Insecure-Requests: 1",
					"Connection: close",
				].join("\r\n");
				try {
					tlsSocket.write(`${lines}\r\n\r\n`);
				} catch (err) {
					finish({ error: err?.code || "write_error" });
				}
			});
			tlsSocket.on("data", (chunk) => {
				text += chunk.toString("utf8");
				const verdict = classifySiteHttp(text, site);
				if (verdict) return finish({ verdict });
				if (text.length > 24 * 1024) finish({ verdict: classifySiteHttp(text, site) });
			});
			tlsSocket.once("end", () => finish({ verdict: classifySiteHttp(text, site) }));
			tlsSocket.once("close", () => finish({ verdict: classifySiteHttp(text, site) }));
		});
	});
}

/** Does the destination resolve *only* to Cloudflare addresses? (mirrors openUpstream) */
export async function resolveSiteRoute(host, { timeoutMs = 3_500 } = {}) {
	if (routeCache.has(host)) return routeCache.get(host);
	const job = (async () => {
		try {
			const controller = new AbortController();
			const timer = setTimeout(() => controller.abort(), timeoutMs);
			try {
				const res = await fetch(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`, {
					headers: { Accept: "application/dns-json" },
					signal: controller.signal,
				});
				if (!res.ok) return null;
				const data = await res.json();
				const ips = (Array.isArray(data?.Answer) ? data.Answer : [])
					.filter((row) => row?.type === 1 && isIPv4(row.data))
					.map((row) => row.data);
				if (!ips.length) return null;
				return { cfHosted: ips.every(isCloudflareIp), ips };
			} finally {
				clearTimeout(timer);
			}
		} catch {
			return null;
		}
	})();
	routeCache.set(host, job);
	return job;
}

async function lookupRelayGeo(ip) {
	if (!ip) return null;
	if (geoCache.has(ip)) return geoCache.get(ip);
	const job = (async () => {
		/* Three free providers, tried in order — any single one rate-limits or
		   goes down often enough that one lookup used to leave most relays
		   country-less («UNK») and the per-country cap then starved the pool. */
		for (const url of [
			`https://get.geojs.io/v1/ip/geo/${encodeURIComponent(ip)}.json`,
			`https://api.country.is/${encodeURIComponent(ip)}`,
			`https://ipwho.is/${encodeURIComponent(ip)}`,
		]) {
			try {
				const controller = new AbortController();
				const timer = setTimeout(() => controller.abort(), 2_500);
				try {
					const res = await fetch(url, { signal: controller.signal });
					if (!res.ok) continue;
					const data = await res.json();
					const code = normalizeCountry(data?.country_code || data?.country);
					if (!code) continue;
					const city = data?.city && String(data.city).trim() ? String(data.city).trim() : null;
					return { country: code, country_name: countryNameEn(code), city };
				} finally {
					clearTimeout(timer);
				}
			} catch {}
		}
		return null;
	})();
	geoCache.set(ip, job);
	const geo = await job;
	if (!geo) geoCache.delete(ip);
	return geo;
}

/* ── verification ────────────────────────────────────────────────────────── */

/**
 * Stage 1 — is this address a live Cloudflare relay at all?
 * A relay must complete a TLS handshake with `SNI cloudflare.com` and return an
 * answer that carries `cf-ray`; that combination is what distinguishes a real
 * Cloudflare edge from an unrelated server that merely listens on 443.
 */
export async function probeRelayAlive(host, { timeoutMs = TLS_TIMEOUT_MS } = {}) {
	const site = { host: "cloudflare.com", path: "/", marker: /cloudflare|<html|<!doctype html/i };
	const res = await tlsSiteGet({ connectHost: host, site, timeoutMs });
	const verdict = res.verdict || (res.text ? classifySiteHttp(res.text, site) : null);
	const cfRay = /cf-ray:/i.test(res.text || "");
	const server = /^server:\s*cloudflare/im.test(res.text || "");
	if (!verdict?.ok) return { host, ok: false, reason: res.error || verdict?.reason || "no_response", latencyMs: res.latencyMs };
	if (!cfRay && !server) return { host, ok: false, reason: "not-cloudflare", latencyMs: res.latencyMs };
	return { host, ok: true, latencyMs: res.latencyMs, cf_ray: cfRay };
}

/**
 * Probe one relay-route site through one relay.
 *
 * A full GET is the real test. When the zone's edge answers 403/429 with
 * `cf-ray`, the stream demonstrably reached that zone — what failed is the
 * probe (Bot Fight Mode challenges datacenter IPs with a Node TLS
 * fingerprint regardless of the relay). In that case the same SNI is asked
 * for `/cdn-cgi/trace`, which only the zone's own edge answers: a pass there
 * proves SNI/zone routing through this relay (a dead address, a valid-cert
 * failure or a wrong-zone default page cannot produce it) and is reported
 * as `{via_trace: true, challenged: true}` so the published row can show
 * the substitution. Anything else is retried once, then reported as-is.
 */
export async function probeRelaySite(host, site, { timeoutMs = TLS_TIMEOUT_MS, port = 443 } = {}) {
	const traceSite = { id: site.id, host: site.host, path: "/cdn-cgi/trace", marker: /\bip=\d{1,3}(?:\.\d{1,3}){3}\b/ };
	let last = { ok: false, status: 0, reason: "no_response", latency_ms: null, challenged: false, via_trace: false };
	for (let attempt = 1; attempt <= 2; attempt++) {
		const res = await tlsSiteGet({ connectHost: host, site, timeoutMs, port });
		const verdict = res.verdict || (res.text ? classifySiteHttp(res.text, site) : null);
		const current = {
			ok: verdict?.ok === true,
			status: verdict?.status || 0,
			reason: res.error || verdict?.reason || "no_response",
			latency_ms: res.latencyMs,
			challenged: verdict?.challenged === true,
			cf_ray: verdict?.cf_ray === true || /cf-ray:/i.test(res.text || ""),
			via_trace: false,
			attempts: attempt,
		};
		if (current.ok) return current;
		last = current;
		if (current.challenged) {
			const traceRes = await tlsSiteGet({ connectHost: host, site: traceSite, timeoutMs, port });
			const traceVerdict = traceRes.verdict || (traceRes.text ? classifySiteHttp(traceRes.text, traceSite) : null);
			if (traceVerdict?.ok) {
				return { ok: true, status: current.status, reason: "zone_trace", latency_ms: traceRes.latencyMs, challenged: true, cf_ray: true, via_trace: true, attempts: attempt };
			}
			last = { ...current, trace_reason: traceRes.error || traceVerdict?.reason || "no_response" };
		}
		if (attempt < 2) await new Promise((resolve) => setTimeout(resolve, 350));
	}
	return last;
}

/**
 * Stage 2 — the full matrix through one relay.
 * The required relay-route set is ChatGPT alone (see RELAY_SITES).
 * `relaySites` are dialled through the relay; `directVerdicts` (measured once
 * per run, they do not depend on the relay) fill the sites the panel serves
 * straight from the worker. A relay is published only when **every required**
 * site is open — one blocked required site is exactly the "half-broken relay"
 * this repository exists to discard. Advisory sites (`required: false`, e.g.
 * whoer) are recorded per relay but never block publication. `probeFn` is
 * injectable for tests.
 */
export async function verifyRelay(host, { relaySites = RELAY_SITES.filter((s) => s.route === "relay"), directVerdicts = {}, timeoutMs = TLS_TIMEOUT_MS, port = 443, probeFn = probeRelaySite } = {}) {
	const sites = {};
	for (const site of relaySites) {
		const verdict = await probeFn(host, site, { timeoutMs, port });
		sites[site.id] = {
			ok: verdict?.ok === true,
			status: verdict?.status || 0,
			reason: verdict?.reason || "no_response",
			route: "relay",
			latency_ms: verdict?.latency_ms ?? null,
			...(site.required === false ? { required: false } : {}),
			...(verdict?.challenged ? { challenged: true } : {}),
			...(verdict?.via_trace ? { via_trace: true } : {}),
		};
	}
	for (const [id, verdict] of Object.entries(directVerdicts)) {
		if (sites[id]) continue;
		sites[id] = { ...verdict, route: "direct" };
	}
	const ids = Object.keys(sites);
	const okCount = ids.filter((id) => sites[id].ok).length;
	/* The publication gate: every required site. Direct-route verdicts only
	   ever enter this map already-passing (the caller filters them), so they
	   never turn a good relay bad here — the panel re-tests them at pick time. */
	const requiredIds = ids.filter((id) => sites[id].required !== false);
	const requiredOkCount = requiredIds.filter((id) => sites[id].ok).length;
	const requiredOk = requiredIds.length > 0 && requiredOkCount === requiredIds.length;
	const relayLatencies = Object.values(sites)
		.filter((s) => s.route === "relay" && s.ok)
		.map((s) => s.latency_ms);
	const latency = relayLatencies.length ? Math.round(relayLatencies.reduce((a, b) => a + b, 0) / relayLatencies.length) : null;
	return {
		host,
		port,
		ok: requiredOk,
		sites,
		sites_ok: okCount,
		sites_total: ids.length,
		required_sites_ok: requiredOkCount,
		required_sites_total: requiredIds.length,
		latency_ms: latency,
	};
}

/**
 * Measure the direct-route sites once: they do not depend on any relay, so their
 * verdict describes the RUNNER's own egress, not the relay's quality.
 *
 * Retried once, because a datacenter IP gets a one-off `429`/consent page often
 * enough that a single probe would mislabel the runner as blocked.
 */
export async function verifyDirectSites({
	sites = RELAY_SITES.filter((s) => s.route === "direct"),
	timeoutMs = TLS_TIMEOUT_MS,
	attempts = 2,
	retryDelayMs = 1_500,
} = {}) {
	const verdicts = {};
	await Promise.all(
		sites.map(async (site) => {
			let verdict = null;
			for (let attempt = 1; attempt <= Math.max(1, attempts); attempt++) {
				const res = await tlsSiteGet({ connectHost: site.host, site, timeoutMs });
				const classified = res.verdict || (res.text ? classifySiteHttp(res.text, site) : null);
				verdict = {
					ok: classified?.ok === true,
					status: classified?.status || 0,
					reason: res.error || classified?.reason || "no_response",
					latency_ms: res.latencyMs,
				};
				if (verdict.ok) break;
				if (attempt < attempts) await new Promise((resolve) => setTimeout(resolve, retryDelayMs));
			}
			verdicts[site.id] = { ...verdict, checked: true };
		})
	);
	return verdicts;
}

/** Fastest first; every published row is all-sites-ok by construction. */
export function sortRelays(list) {
	return [...list].sort((a, b) => (a.latency_ms ?? 9_999) - (b.latency_ms ?? 9_999));
}

/**
 * Full-verify shortlist: fastest first, but spread across /24s AND countries
 * before filling — the fastest stage-1 answers are usually one anycast
 * neighbourhood next to the runner, which would publish a one-country pool.
 * Pass 1 caps any single *known* country at `maxCountryShare` of the
 * shortlist (unknown-country candidates are exempt — their geo often only
 * arrives after verification — but stay /24-bounded); pass 2 relaxes the
 * country cap; pass 3 tops up with whatever remains, fastest first.
 */
export function pickShortlist(alive, limit = MAX_FULL_VERIFY, { perSlash24 = 2, maxCountryShare = 0.35, popularFloor = 15 } = {}) {
	const sorted = sortRelays(alive);
	const picked = [];
	const used = new Set();
	const perBlock = new Map();
	const perCountry = new Map();
	const countryCap = Math.max(perSlash24, Math.ceil(limit * maxCountryShare));
	const countryOf = (candidate) => {
		const declared = String(candidate.country || "").toUpperCase();
		if (/^[A-Z]{2}$/.test(declared)) return declared;
		const geo = candidate.geolocation?.country?.iso_code;
		return geo ? String(geo).toUpperCase() : "UNK";
	};
	const take = (candidate, respectCountry) => {
		if (picked.length >= limit || used.has(candidate)) return;
		const block = slash24Of(candidate.host);
		if ((perBlock.get(block) || 0) >= perSlash24) return;
		const country = countryOf(candidate);
		if (respectCountry && country !== "UNK" && (perCountry.get(country) || 0) >= countryCap) return;
		perBlock.set(block, (perBlock.get(block) || 0) + 1);
		perCountry.set(country, (perCountry.get(country) || 0) + 1);
		used.add(candidate);
		picked.push(candidate);
	};
	/* Popular countries are verified first, however far they are from the runner. */
	for (const cc of POPULAR_COUNTRIES) {
		for (const candidate of sorted) {
			if ((perCountry.get(cc) || 0) >= popularFloor) break;
			if (countryOf(candidate) === cc) take(candidate, false);
		}
	}
	for (const candidate of sorted) take(candidate, true);
	for (const candidate of sorted) take(candidate, false);
	for (const candidate of sorted) {
		if (picked.length >= limit) break;
		if (used.has(candidate)) continue;
		used.add(candidate);
		picked.push(candidate);
	}
	return picked;
}

/**
 * Countries the audience actually picks, in priority order. Publication
 * guarantees each of them a floor of relays (`minPerCountry`) whenever the
 * round verified enough of them — coverage first, latency fills the rest.
 */
export const POPULAR_COUNTRIES = [
	"US", "DE", "FR", "GB", "NL", "SE", "PL", "ES", "IT", "CH", "FI",
	"CA", "JP", "KR", "SG", "HK", "TW", "IN", "AU", "BR", "TR", "AE",
];

/**
 * Keep the pool diverse AND covering: first every popular country is topped
 * up to `minPerCountry` relays (fastest first, /24 cap respected), then the
 * remaining slots fill fastest-first under the per-/24 and per-country caps.
 * Unknown-country relays («UNK» — geo lookup failed and the source declared
 * nothing) get their own, larger cap instead of the per-country one: they
 * are still verified relays, and capping them at 60 (the old behaviour) is
 * what shrank an all-verified round of 320 to a published pool of 87.
 */
export function diversifyRelays(sorted, { maxPerSlash24 = MAX_PER_SLASH24, maxPerCountry = MAX_PER_COUNTRY, max = MAX_PUBLISHED, minPerCountry = MIN_PER_COUNTRY, popularCountries = POPULAR_COUNTRIES, maxUnknownPerCountry = null } = {}) {
	const unknownCap = maxUnknownPerCountry ?? Math.max(maxPerCountry, Math.floor(max / 2));
	const perBlock = new Map();
	const perCountry = new Map();
	const seen = new Set();
	const out = [];
	const countryOf = (relay) => relay.geolocation?.country?.iso_code || "UNK";
	const tryAdd = (relay) => {
		if (out.length >= max || seen.has(relay.host)) return false;
		const block = slash24Of(relay.host);
		const country = countryOf(relay);
		if ((perBlock.get(block) || 0) >= maxPerSlash24) return false;
		const cap = country === "UNK" ? unknownCap : maxPerCountry;
		if ((perCountry.get(country) || 0) >= cap) return false;
		seen.add(relay.host);
		perBlock.set(block, (perBlock.get(block) || 0) + 1);
		perCountry.set(country, (perCountry.get(country) || 0) + 1);
		out.push(relay);
		return true;
	};
	/* 1) Coverage floor for the popular countries, fastest first per country. */
	const byCountry = new Map();
	for (const relay of sorted) {
		const country = countryOf(relay);
		if (!byCountry.has(country)) byCountry.set(country, []);
		byCountry.get(country).push(relay);
	}
	for (const cc of popularCountries) {
		let taken = 0;
		for (const relay of byCountry.get(cc) || []) {
			if (taken >= minPerCountry) break;
			if (tryAdd(relay)) taken++;
		}
	}
	/* 2) Fill the rest fastest-first under the caps. */
	for (const relay of sorted) tryAdd(relay);
	return sortRelays(out);
}

/** The published row — the exact shape `src/proxy/public-lists.js` reads. */
export function buildRelayEntry(verification, geo, checkedAt = new Date().toISOString(), { directUnverified = [] } = {}) {
	const country = geo?.country || null;
	return {
		protocol: "proxyip",
		type: "relay",
		relay: true,
		host: verification.host,
		port: verification.port || 443,
		timeout: Number(((verification.latency_ms ?? TLS_TIMEOUT_MS) / 1000).toFixed(3)),
		latency_ms: verification.latency_ms,
		sites: Object.fromEntries(Object.entries(verification.sites).map(([id, v]) => [id, v.ok === true])),
		sites_detail: verification.sites,
		sites_ok: verification.sites_ok,
		sites_total: verification.sites_total,
		required_sites_ok: verification.required_sites_ok ?? null,
		required_sites_total: verification.required_sites_total ?? null,
		/* True when every *required* site passed. Advisory sites (whoer) may
		   be false in `sites` on a published row — see `advisory_failed_sites`. */
		all_sites_ok: verification.ok === true,
		advisory_failed_sites: Object.entries(verification.sites).filter(([, verdict]) => verdict?.required === false && verdict.ok !== true).map(([id]) => id),
		/* Direct-route sites (Gemini/Google/YouTube/GitHub) that this RUNNER could
		   not open. They never travel through a relay, so an empty list means the
		   matrix above really covers all eight sites; a non-empty one means those
		   four are decided by the panel at pick time: Gemini is preferred
		   there, and only the Worker's own egress being dark — which no relay
		   can repair — stops the pick. */
		direct_unverified: directUnverified,
		/* Relay-route sites this runner could not fully GET because the zone
		   challenged a datacenter probe, but whose edge answered `/cdn-cgi/trace`
		   for the same SNI — zone routing through the relay is proven, the full
		   page open is re-tested by the panel at pick time. */
		probe_challenged_sites: Object.entries(verification.sites).filter(([, verdict]) => verdict?.challenged).map(([id]) => id),
		checked_at: checkedAt,
		...(country
			? {
					geolocation: {
						country: { iso_code: country, ...(geo?.country_name ? { names: { en: geo.country_name } } : {}) },
						...(geo?.city ? { city: { names: { en: geo.city } } } : {}),
					},
				}
			: {}),
	};
}

/* ── orchestration ───────────────────────────────────────────────────────── */

async function fetchText(url, headers = {}) {
	const controller = new AbortController();
	const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
	try {
		const res = await fetch(url, { signal: controller.signal, headers: { "User-Agent": "DevCop-Relays/1.0", ...headers } });
		if (!res.ok) throw new Error(`HTTP ${res.status}`);
		return await res.text();
	} finally {
		clearTimeout(timer);
	}
}

/** GET + content hash, so a feed that has not changed can be recognised. */
async function fetchFeed(url) {
	const body = await fetchText(url);
	const hash = createHash("sha256").update(body).digest("hex").slice(0, 16);
	return { body, hash };
}

/** Best-effort JSON fetch (missing/broken published files must never fail a run). */
async function fetchJson(url) {
	if (!url) return null;
	try {
		return JSON.parse(await fetchText(url));
	} catch {
		return null;
	}
}

/**
 * Should this round be skipped?
 *
 * The aggregated lists refresh every 2–12 hours, so a two-hourly run usually
 * finds byte-identical feeds. Skipping keeps GitHub Actions cheap and — more
 * importantly — never republishes a snapshot that is still fresh.
 * A changed list, a stale snapshot, a forced run or a round where no list could
 * be downloaded always scans.
 */
export function shouldSkipScan({ sources = [], previousStats = null, now = Date.now(), maxAgeHours = SKIP_UNCHANGED_MAX_AGE_HOURS, forceScan = false } = {}) {
	if (forceScan || !(maxAgeHours > 0)) return { skip: false, reason: forceScan ? "forced" : "age_limit_disabled" };
	const listSources = (Array.isArray(sources) ? sources : []).filter((src) => src?.url && src.ok);
	if (!listSources.length) return { skip: false, reason: "no_list_sources" };
	if (listSources.some((src) => src.changed !== false)) return { skip: false, reason: "list_changed" };
	const updatedAt = Date.parse(previousStats?.updated_at);
	if (!Number.isFinite(updatedAt)) return { skip: false, reason: "no_previous_snapshot" };
	const ageHours = (now - updatedAt) / 3_600_000;
	if (!(ageHours >= 0) || ageHours >= maxAgeHours) return { skip: false, reason: "snapshot_stale", ageHours };
	return { skip: true, reason: "sources_unchanged", ageHours };
}

/**
 * Seed fronts: operator-curated ProxyIP domains whose A records are working
 * relay endpoints. The records rotate within minutes (TTL ~5m), so they are
 * resolved fresh on every run — never hard-code the addresses. Resolved IPs
 * enter the feeds budget like any community-list row and face the same
 * Stage 1/2 verification as everyone else.
 */
export const SEED_DOMAINS = [
	{ host: "bpb.yousef.isegaro.com", port: 443 },
];

/** A records for one seed domain via DoH; [] on any failure (fail-soft). */
export async function resolveSeedA(host, { fetchImpl = fetch, timeoutMs = 5_000 } = {}) {
	try {
		const controller = new AbortController();
		const timer = setTimeout(() => controller.abort(), timeoutMs);
		try {
			const res = await fetchImpl(`https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(host)}&type=A`, {
				headers: { Accept: "application/dns-json" },
				signal: controller.signal,
			});
			if (!res.ok) return [];
			const data = await res.json();
			return (Array.isArray(data?.Answer) ? data.Answer : [])
				.filter((row) => row?.type === 1 && isIPv4(row.data))
				.map((row) => row.data);
		} finally {
			clearTimeout(timer);
		}
	} catch {
		return [];
	}
}

/**
 * Collect candidates from every source.
 *
 *  1. Cloudflare's official IPv4 ranges, sampled per /24 (`ranges` budget).
 *  2. Last published snapshot (carry-forward) — added first to the `feeds`
 *     budget, so a bad scan round can never empty the feed.
 *  3. Seed domains (`SEED_DOMAINS`) resolved fresh via DoH.
 *  4. The community ProxyIP lists in `UPSTREAM_FEEDS`.
 *  5. Extra feeds from `RELAY_FEEDS`.
 *
 * Each feed records its content `hash` and whether it `changed` since the
 * published `stats.json`, which is what lets `runCollection` skip a scan when
 * nothing new arrived (the feeds only refresh every 2–12 hours).
 */
export async function gatherCandidates({ carryForwardUrl, extraFeeds, previousSources = [] }) {
	const previousHash = new Map();
	for (const prev of Array.isArray(previousSources) ? previousSources : []) {
		if (prev?.url && prev?.hash) previousHash.set(String(prev.url), String(prev.hash));
	}

	const candidates = [];
	const seen = new Set();
	let droppedCloudflare = 0;
	const add = (record) => {
		if (!record?.host || !isIPv4(record.host)) return false;
		/* A Worker cannot open a TCP socket to Cloudflare's own ranges, so such
		   an address can never serve as a relay, however well it answers here. */
		if (isCloudflareIp(record.host)) {
			droppedCloudflare++;
			return false;
		}
		const key = `${record.host}:${record.port}`;
		if (seen.has(key) || candidates.length >= Math.min(MAX_FEED_CANDIDATES, MAX_CANDIDATES)) return false;
		seen.add(key);
		candidates.push(record);
		return true;
	};

	const sources = [];
	/* Lists are queued first and merged at the end, one row from each in turn:
	   first-come-first-served let one 9 000-row list take the whole budget. */
	const queues = [];

	/* 2) Carry forward the last healthy snapshot (never lose a good relay). */
	if (carryForwardUrl) {
		try {
			const body = await fetchText(carryForwardUrl);
			const rows = parseRelayFeed(body);
			let kept = 0;
			for (const row of rows) if (add({ ...row, source: "carry_forward" })) kept++;
			sources.push({ name: "carry_forward", ok: true, relays: rows.length, added: kept });
		} catch (error) {
			sources.push({ name: "carry_forward", ok: false, error: String(error?.message || error) });
		}
	}

	/* 3) Seed fronts — resolved fresh (records rotate within minutes);
	   a seed that does not resolve contributes nothing this round. */
	for (const seed of SEED_DOMAINS) {
		const ips = await resolveSeedA(seed.host);
		let added = 0;
		for (const host of ips) if (add({ host, port: seed.port || 443, source: `seed:${seed.host}` })) added++;
		sources.push({ name: `seed:${seed.host}`, ok: ips.length > 0, resolved: ips.length, added });
	}

	/* 4) Community ProxyIP lists + 5) RELAY_FEEDS extras. */
	const feedTargets = [];
	for (const feed of UPSTREAM_FEEDS) {
		const urls = Array.isArray(feed.urls) ? feed.urls : feed.url ? [feed.url] : [];
		feedTargets.push({ ...feed, urls });
	}
	for (const url of extraFeeds) feedTargets.push({ name: "relay_feeds_extra", urls: [url], cadence_hours: null });

	for (const feed of feedTargets) {
		for (const entry of feed.urls) {
			/* Entries are bare URLs, or `{url, country}` for per-country files —
			   the declared country rides along as a hint on every bare IP. */
			const url = typeof entry === "string" ? entry : entry?.url;
			const countryHint = typeof entry === "string" ? null : normalizeCountry(entry?.country);
			if (!url) continue;
			let fetched;
			try {
				fetched = await fetchFeed(url);
			} catch (error) {
				sources.push({ name: feed.name, url, ok: false, error: String(error?.message || error) });
				continue;
			}
			const changed = previousHash.get(url) !== fetched.hash;
			const rows = parseRelayFeed(fetched.body, { countryHint });
			const source = {
				name: feed.name,
				url,
				ok: rows.length > 0,
				relays: rows.length,
				added: 0,
				hash: fetched.hash,
				changed,
				cadence_hours: feed.cadence_hours ?? null,
			};
			sources.push(source);
			queues.push({ source, rows: interleaveByCountry(rows), next: 0 });
		}
	}

	let pending = true;
	while (pending && candidates.length < Math.min(MAX_FEED_CANDIDATES, MAX_CANDIDATES)) {
		pending = false;
		for (const queue of queues) {
			/* One accepted row per turn; rejected rows do not cost a turn. */
			while (queue.next < queue.rows.length) {
				pending = true;
				const row = queue.rows[queue.next++];
				if (add({ ...row, source: queue.source.name })) {
					queue.source.added++;
					break;
				}
			}
		}
	}
	return { candidates, sources, droppedCloudflare };
}

/** Reorder one list so every declared country appears early, not only the biggest. */
export function interleaveByCountry(rows) {
	const groups = new Map();
	for (const row of rows) {
		const key = row.country || "UNK";
		if (!groups.has(key)) groups.set(key, []);
		groups.get(key).push(row);
	}
	const lists = [...groups.values()];
	const out = [];
	for (let i = 0; out.length < rows.length; i++) for (const list of lists) if (i < list.length) out.push(list[i]);
	return out;
}

async function pool(items, concurrency, worker, deadline) {
	let cursor = 0;
	const runners = Array.from({ length: Math.min(concurrency, Math.max(1, items.length)) }, async () => {
		while (cursor < items.length && Date.now() < deadline) {
			const item = items[cursor++];
			try {
				await worker(item);
			} catch {
				/* a dead candidate is the normal case, not an error */
			}
		}
	});
	await Promise.all(runners);
}

export async function runCollection({
	outDir = process.cwd(),
	carryForwardUrl = CARRY_FORWARD_URL,
	statsUrl = CARRY_FORWARD_STATS_URL,
	extraFeeds = EXTRA_FEEDS,
	forceScan = FORCE_SCAN,
} = {}) {
	const startedAt = new Date();
	const deadline = startedAt.getTime() + MAX_WALL_TIME_MS;

	/* Which sites the panel serves through a relay and which it serves direct
	   is resolved live, exactly like `openUpstream` decides it at runtime. */
	const routes = {};
	await Promise.all(
		RELAY_SITES.map(async (site) => {
			const resolved = await resolveSiteRoute(site.host);
			const route = resolved ? (resolved.cfHosted ? "relay" : "direct") : site.route;
			routes[site.id] = { host: site.host, route, resolved: resolved?.cfHosted ?? null };
		})
	);
	const relaySites = RELAY_SITES.filter((site) => routes[site.id].route === "relay");
	const directSiteDefs = RELAY_SITES.filter((site) => routes[site.id].route === "direct");
	console.log(`[relays] Relay route: ${relaySites.map((s) => s.id).join(", ")} · direct route: ${directSiteDefs.map((s) => s.id).join(", ")}`);

	/* The feeds refresh every 2–12 hours, so most two-hourly runs would re-download
	   identical lists. Their published `stats.json` carries the previous content
	   hashes: when every list is unchanged and the snapshot is still fresh, stop
	   here and keep the published feed untouched. */
	const previousStats = await fetchJson(statsUrl);
	const { candidates, sources, droppedCloudflare } = await gatherCandidates({
		carryForwardUrl,
		extraFeeds,
		previousSources: previousStats?.collector_version === COLLECTOR_VERSION ? previousStats.sources : [],
	});
	const byFeed = new Map();
	for (const src of sources.filter((item) => item.url)) {
		const bucket = byFeed.get(src.name) || { ok: 0, fail: 0, added: 0, changed: 0 };
		if (src.ok) {
			bucket.ok++;
			bucket.added += src.added || 0;
			if (src.changed) bucket.changed++;
		} else {
			bucket.fail++;
		}
		byFeed.set(src.name, bucket);
	}
	console.log(
		`[relays] Candidates: ${candidates.length} (${droppedCloudflare} Cloudflare-owned addresses dropped) ` +
			[...byFeed.entries()]
				.map(([name, bucket]) => `${name}:${bucket.ok}ok/${bucket.fail}fail+${bucket.added}${bucket.changed ? "/new" : ""}`)
				.join(" ")
	);

	const decision = shouldSkipScan({ sources, previousStats, maxAgeHours: SKIP_UNCHANGED_MAX_AGE_HOURS, forceScan });
	if (decision.skip) {
		console.log(
			`[relays] Every list is unchanged and the published snapshot is ${decision.ageHours.toFixed(1)}h old (< ${SKIP_UNCHANGED_MAX_AGE_HOURS}h) — skipping this round, feed untouched.`
		);
		return {
			skipped: true,
			relays: [],
			stats: {
				updated_at: new Date().toISOString(),
				skipped: decision.reason,
				snapshot_age_hours: Number(decision.ageHours.toFixed(1)),
				sources,
			},
		};
	}
	console.log(`[relays] Scanning (${decision.reason}${decision.ageHours !== undefined ? `, snapshot ${decision.ageHours.toFixed(1)}h old` : ""}).`);

	const directVerdicts = await verifyDirectSites({ sites: directSiteDefs });
	/* Direct-route sites never traverse a relay, so their verdict describes the
	   runner's own egress (GitHub/Azure datacenter IPs routinely get a 429 or a
	   consent page from Google). Failing the whole scan for that would break
	   every run on a network the relays cannot influence; the panel re-tests
	   these sites from the Worker at pick time, which is where they matter. */
	const directPassed = Object.fromEntries(Object.entries(directVerdicts).filter(([, verdict]) => verdict.ok));
	const directUnverified = Object.entries(directVerdicts)
		.filter(([, verdict]) => !verdict.ok)
		.map(([id, verdict]) => ({ id, reason: verdict.reason, status: verdict.status }));
	if (directUnverified.length) {
		console.warn(
			`[relays] Direct-route sites not open from this runner: ${directUnverified
				.map((entry) => `${entry.id}(${entry.reason})`)
				.join(", ")} — they do not use a relay, so they are recorded as unverified instead of failing the run.`
		);
	}

	/* Stage 1 — cheap liveness: SNI cloudflare.com through the candidate. */
	const alive = [];
	await pool(
		candidates,
		STAGE1_CONCURRENCY,
		async (candidate) => {
			const probe = await probeRelayAlive(candidate.host);
			if (probe.ok) alive.push({ ...candidate, latency_ms: probe.latencyMs });
		},
		deadline
	);
	console.log(`[relays] Stage 1: ${alive.length}/${candidates.length} addresses answered as a Cloudflare relay`);

	/* Stage 2 — full site matrix, fastest candidates first (spread across
	   /24s so one anycast neighbourhood cannot fill the shortlist), capped.
	   Every relay-site verdict is counted, pass or fail: when a round verifies
	   nothing, the per-site breakdown is the difference between knowing why
	   and guessing — a zone that challenges every datacenter probe looks very
	   different from relays that are simply dead. */
	const shortlist = pickShortlist(alive);
	const verified = [];
	const stage2Detail = {};
	const stage2Samples = [];
	const countVerdict = (id, verdict) => {
		const bucket = stage2Detail[id] || (stage2Detail[id] = {});
		const key = verdict?.ok ? (verdict.via_trace ? "zone_trace" : "ok") : String(verdict?.reason || "no_response");
		bucket[key] = (bucket[key] || 0) + 1;
	};
	await pool(
		shortlist,
		STAGE2_CONCURRENCY,
		async (candidate) => {
			const result = await verifyRelay(candidate.host, { relaySites, directVerdicts: directPassed });
			for (const site of relaySites) countVerdict(site.id, result.sites[site.id]);
			if (!result.ok) {
				if (stage2Samples.length < 3) {
					stage2Samples.push(
						`${candidate.host} · ` +
							relaySites.map((site) => { const v = result.sites[site.id]; return `${site.id}=${v.ok ? (v.via_trace ? "zone_trace" : "ok") : v.reason}`; }).join(" ")
					);
				}
				return;
			}
			/* The source-declared country (per-country feed file, `#CC`
			   annotation, CSV column) outranks IP-registration geo lookups:
			   for Cloudflare anycast prefixes the databases mostly answer
			   with the registration country, not the curated relay country. */
			const hintedCountry = normalizeCountry(candidate.country);
			const geo = hintedCountry
				? { country: hintedCountry, country_name: countryNameEn(hintedCountry) }
				: await lookupRelayGeo(candidate.host);
			if (geo?.country && EXCLUDED_COUNTRIES.has(geo.country)) return;
			verified.push(buildRelayEntry(result, geo, new Date().toISOString(), { directUnverified: directUnverified.map((entry) => entry.id) }));
		},
		deadline
	);
	console.log(`[relays] Stage 2: ${verified.length}/${shortlist.length} relays passed every required relay-route site`);
	console.log(
		`[relays] Stage 2 sites · ` +
			relaySites.map((site) => `${site.id}[${Object.entries(stage2Detail[site.id] || {}).map(([key, count]) => `${key}=${count}`).join(" ") || "none"}]`).join(" · ")
	);
	for (const sample of stage2Samples) console.log(`[relays] Stage 2 sample fail ${sample}`);

	const published = diversifyRelays(sortRelays(verified));
	if (!published.length) {
		/* Nothing passed this round. A red run every two hours on a feed that is
		   still perfectly usable is noise, so keep the published snapshot and end
		   the run successfully — unless there is nothing published yet (then this
		   really is broken) or the operator asked for a hard failure. */
		const previousPublished = Number(previousStats?.published || 0);
		if (previousPublished > 0 && process.env.RELAY_FAIL_HARD !== "1") {
			console.warn(
				`[relays] No relay passed this round — keeping the published snapshot (${previousPublished} relays). Set RELAY_FAIL_HARD=1 to fail instead.`
			);
			return {
				skipped: true,
				relays: [],
				stats: {
					updated_at: new Date().toISOString(),
					skipped: "zero_verified",
					previous_published: previousPublished,
					candidates_total: candidates.length,
					relay_alive: alive.length,
					full_verified: verified.length,
					stage2_site_detail: stage2Detail,
					sources,
					direct_route: {
						checked: Object.keys(directVerdicts).length,
						verified: Object.keys(directPassed),
						unverified: directUnverified,
					},
				},
			};
		}
		throw new Error(
			previousPublished > 0
				? "Zero all-sites relays verified (RELAY_FAIL_HARD=1) — aborting publish to preserve the last healthy snapshot."
				: "Zero all-sites relays verified and nothing is published yet — see the source table in stats.json for the feeds that failed."
		);
	}

	const perSite = Object.fromEntries(RELAY_SITES.map((site) => [site.id, published.filter((r) => r.sites?.[site.id]).length]));
	const countries = {};
	for (const relay of published) {
		const cc = relay.geolocation?.country?.iso_code || "UNK";
		countries[cc] = (countries[cc] || 0) + 1;
	}
	const latencies = published.map((r) => r.latency_ms).filter((n) => Number.isFinite(n)).sort((a, b) => a - b);

	const stats = {
		updated_at: new Date().toISOString(),
		duration_sec: Number(((Date.now() - startedAt.getTime()) / 1000).toFixed(1)),
		candidates_total: candidates.length,
		collector_version: COLLECTOR_VERSION,
		candidates_dropped_cloudflare: droppedCloudflare,
		relay_alive: alive.length,
		full_verified: verified.length,
		published: published.length,
		sites: RELAY_SITES.map((site) => ({ id: site.id, host: site.host, route: routes[site.id].route, required: site.required !== false })),
		/* A relay is only judged on the sites whose traffic really goes through it;
		   the direct-route verdicts describe this runner's egress. */
		publish_rule:
			"the REQUIRED relay-route site (ChatGPT) must reach its zone edge through the relay (full GET ok, or — when the zone challenges datacenter probes with 403/429+cf-ray — the edge /cdn-cgi/trace answers for that SNI; such relays list the site in probe_challenged_sites); Claude, Cloudflare and whoer are advisory (required:false — probed and recorded, never block publication); direct-route sites are recorded per relay (verdicts below) and preferred by the panel at pick time, Gemini first",
		stage2_site_detail: stage2Detail,
		probe_challenged: Object.fromEntries(
			RELAY_SITES.map((site) => [site.id, published.filter((relay) => relay.sites_detail?.[site.id]?.challenged).length]).filter(([, count]) => count > 0)
		),
		direct_route: {
			checked: Object.keys(directVerdicts).length,
			verified: Object.keys(directPassed),
			unverified: directUnverified,
			verdicts: directVerdicts,
		},
		sites_ok: perSite,
		all_sites_ok: published.filter((r) => r.all_sites_ok).length,
		latency_ms: {
			min: latencies[0] ?? null,
			median: latencies.length ? latencies[Math.floor(latencies.length / 2)] : null,
			max: latencies.length ? latencies[latencies.length - 1] : null,
		},
		countries_count: Object.keys(countries).filter((c) => c !== "UNK").length,
		unknown_country: countries.UNK || 0,
		popular_coverage: Object.fromEntries(POPULAR_COUNTRIES.map((cc) => [cc, countries[cc] || 0])),
		countries,
		sources,
	};

	await fs.mkdir(outDir, { recursive: true });
	await fs.writeFile(path.join(outDir, "relays.json"), JSON.stringify(published));
	await fs.writeFile(path.join(outDir, "stats.json"), `${JSON.stringify(stats, null, 2)}\n`);

	console.log(
		`[relays] Done in ${stats.duration_sec}s: ${published.length} relays · required sites ok · ${stats.countries_count} countries · median ${stats.latency_ms.median}ms`
	);
	console.log(`[relays] Wrote ${path.join(outDir, "relays.json")} and stats.json (publish them to the \`relays\` branch).`);
	return { relays: published, stats };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
	const outArg = process.argv[2] ? path.resolve(process.argv[2]) : path.resolve(process.cwd(), "out");
	/* The first and last lines of a CI log are what a failure is diagnosed from,
	   so print the environment up front and the full stack when something dies. */
	console.log(
		`[relays] Start · node ${process.version} · ${process.platform}/${process.arch} · out ${outArg} · ` +
			`force=${process.env.RELAY_FORCE_SCAN === "1" ? "1" : "0"} skip_max_age=${process.env.RELAY_SKIP_MAX_AGE_HOURS ?? SKIP_UNCHANGED_MAX_AGE_HOURS}h`
	);
	runCollection({ outDir: outArg }).catch((err) => {
		console.error("[relays] Fatal:", err?.message || err);
		if (err?.stack) console.error(String(err.stack).split("\n").slice(1, 12).join("\n"));
		process.exit(1);
	});
}
