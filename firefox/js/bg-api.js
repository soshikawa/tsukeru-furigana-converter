/*
Module: bg-api
Purpose: Execute backend workflows for furigana processing, dictionary data, audio proxying, and export.

Inputs:
- Text chunk payloads, settings, tab URLs, and action parameters.
- Network responses from EZFurigana API endpoints.

Outputs:
- Processed furigana HTML, lookup payloads, base64 data URLs, and structured rate-limit metadata for furigana retries.

Side Effects:
- Performs network fetches, enforces in-memory rate limiting, and tracks nonce rate-limit state for furigana requests.
- Reads/writes cached furigana fragments through `bg-cache`.

Failure Modes:
- Network/API failures, malformed responses, and rate-limit rejections.
- Missing required payload fields produce thrown errors.

Security Notes:
- Treat all backend responses as untrusted until sanitized by content scripts.
- Redacts non-web tab URLs before sending backend metadata.
- Keep endpoint configuration centralized to avoid host sprawl.
*/
// External network requests, furigana pipeline, and audio for the service worker.
import { sha256Hash, cacheGet, cacheSet, definitionCache, DEFINITION_CACHE_TTL } from './bg-cache.js';
import { kata2hira } from './utils.js';

export const API_BASE_URL = 'https://www.ezfurigana.com';

export const DEFAULT_SETTINGS = {
  jlptLevel: 5,
  furiganaType: 'hiragana',
  firstOccurrenceOnly: false,
  highlightMode: 'off',
  watchDynamic: false,
  removeCustomStyling: false,
};

const RATE_LIMIT_WINDOW_MS = 10_000;
const RATE_LIMIT_MAX_CHARS = 50_000;
const rateLimitBuckets = [];

function checkCharRateLimit(nextLen) {
  const now = Date.now();
  while (rateLimitBuckets.length && now - rateLimitBuckets[0].timestamp > RATE_LIMIT_WINDOW_MS) {
    rateLimitBuckets.shift();
  }
  const used = rateLimitBuckets.reduce((sum, entry) => sum + entry.len, 0);
  if (used + nextLen > RATE_LIMIT_MAX_CHARS) return false;
  rateLimitBuckets.push({ timestamp: now, len: nextLen });
  return true;
}

// Split a marker-embedded string into [{marker, text}] pairs.
// Mirrors the split() strategy used by content.js's applyBatchResult — no lookahead needed.
export function dismantlePayload(text) {
  const chunks = [];
  const prefix = '__TSUKERU_SPLIT_';
  let searchIndex = 0;

  while (searchIndex < text.length) {
    const markerStart = text.indexOf(prefix, searchIndex);
    if (markerStart === -1) break;

    const markerEnd = text.indexOf('__', markerStart + prefix.length) + 2;
    if (markerEnd < 2) break; // malformed marker

    const markerStr = text.substring(markerStart, markerEnd);
    const nextMarkerStart = text.indexOf(prefix, markerEnd);
    const textContent = nextMarkerStart === -1
      ? text.substring(markerEnd)
      : text.substring(markerEnd, nextMarkerStart);

    chunks.push({ marker: markerStr, text: textContent });
    searchIndex = nextMarkerStart === -1 ? text.length : nextMarkerStart;
  }

  return chunks;
}

export async function handleFuriganaRequest(payload) {
  const { textContent = '', settings = {}, tabUrl } = payload;

  // Settings suffix shared by all chunks (JLPT excluded — filtered client-side via CSS)
  const settingsSuffix = `|${settings.furiganaType || 'hiragana'}|${settings.firstOccurrenceOnly ? '1' : '0'}`;
  let nonceRateLimit = null;

  // ── Step 1: Dismantle the payload into per-node chunks ────────────────────
  const chunks = dismantlePayload(textContent);

  // No markers: unusual edge case — rate-check the whole payload and fetch raw.
  if (!chunks.length) {
    if (!checkCharRateLimit(textContent.length)) {
      const error = new Error(`Rate limit exceeded: max ${RATE_LIMIT_MAX_CHARS} characters per ${RATE_LIMIT_WINDOW_MS / 1000}s`);
      error.rateLimitType = 'char_rate';
      error.retryAfter = RATE_LIMIT_WINDOW_MS / 1000;
      throw error;
    }
    return fetchFromAPI(textContent, settings, tabUrl);
  }

  // ── Step 2: Check cache per chunk (trim for key; re-inject whitespace on hit) ─
  const missingChunks = [];
  for (const chunk of chunks) {
    const trimmed = chunk.text.trim();

    // Blank/whitespace-only segments: pass through as-is, nothing to annotate.
    if (!trimmed) {
      chunk.processedHtml = chunk.text;
      continue;
    }

    const secureHash = await sha256Hash(trimmed);
    const key = secureHash + settingsSuffix;
    const hit = await cacheGet(key);
    if (hit !== null) {
      chunk.processedHtml = chunk.text.replace(trimmed, () => hit);
    } else {
      missingChunks.push(chunk);
    }
  }

  // ── Step 3: Fetch only missing chunks from the backend ───────────────────
  if (missingChunks.length > 0) {
    const missingChars = missingChunks.reduce((sum, c) => sum + c.text.length, 0);
    if (!checkCharRateLimit(missingChars)) {
      const error = new Error(`Rate limit exceeded: max ${RATE_LIMIT_MAX_CHARS} characters per ${RATE_LIMIT_WINDOW_MS / 1000}s`);
      error.rateLimitType = 'char_rate';
      error.retryAfter = RATE_LIMIT_WINDOW_MS / 1000;
      throw error;
    }

    const missingPayload = missingChunks.map(c => c.marker + c.text).join('');
    const result = await fetchFromAPI(missingPayload, settings, tabUrl);
    if (result.nonceRateLimit) nonceRateLimit = result.nonceRateLimit;

    const parsedChunks = dismantlePayload(result.processedHTML);
    const parsedMap = new Map(parsedChunks.map(c => [c.marker, c.text]));

    for (const chunk of missingChunks) {
      const rawHtml = parsedMap.get(chunk.marker) ?? chunk.text;
      chunk.processedHtml = rawHtml;
      const trimmed = chunk.text.trim();
      if (trimmed) {
        await cacheSet(await sha256Hash(trimmed) + settingsSuffix, rawHtml.trim());
      }
    }
  }

  // ── Step 4: Reassemble with the exact current markers ────────────────────
  const finalHTML = chunks.map(c => c.marker + (c.processedHtml ?? c.text)).join('');
  return { processedHTML: finalHTML, ...(nonceRateLimit && { nonceRateLimit }) };
}

// ── Extension nonce ───────────────────────────────────────────────────────────
// A short-lived HMAC token issued by the backend that proves the caller went
// through the proper nonce-fetch flow. Included in every furigana request so
// the backend can distinguish genuine extension traffic from raw curl scrapers.
//
// Fail-open: if the nonce endpoint is unreachable, _extNonce stays null and
// requests proceed without a nonce until EXT_REQUIRE_NONCE=true is deployed.

let _extNonce = null;
let _extNonceExpiry = 0;
let _getExtNoncePromise = null; // coalesces concurrent callers to a single in-flight fetch
let _nonceRateLimitState = null;
const _EXT_NONCE_REFRESH_BEFORE_MS = 30_000; // refresh 30s before expiry
const _EXT_SESSION_ID = (typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function')
  ? crypto.randomUUID()
  : `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;

function _nonceLog(event, detail = {}) {
  console.info('[tsukeru][nonce]', event, detail);
}

function _resetExtNonce(reason) {
  _extNonce = null;
  _extNonceExpiry = 0;
  _nonceLog('nonce-reset', { reason, extSessionId: _EXT_SESSION_ID });
}

_resetExtNonce('service-worker-start');

async function _getExtNonce() {
  const now = Date.now();
  if (_extNonce && now < _extNonceExpiry - _EXT_NONCE_REFRESH_BEFORE_MS) {
    return _extNonce;
  }
  // Coalesce concurrent callers: if a fetch is already in-flight, await it.
  if (_getExtNoncePromise) return _getExtNoncePromise;

  _getExtNoncePromise = (async () => {
    _resetExtNonce('nonce-refresh-start');
    _nonceLog('nonce-fetch-start', { extSessionId: _EXT_SESSION_ID });
    try {
      const res = await fetch(`${API_BASE_URL}/api/extension/nonce`, {
        method: 'GET',
        headers: { 'x-extension-session-id': _EXT_SESSION_ID },
        credentials: 'omit',
        mode: 'cors',
        cache: 'no-store',
      });
      if (!res.ok) {
        if (res.status === 429) {
          const body = await res.json().catch(() => ({}));
          const retryAfterHeader = Number.parseInt(res.headers.get('Retry-After') || '', 10);
          const retryAfter = Number.isFinite(retryAfterHeader) && retryAfterHeader > 0
            ? Math.min(retryAfterHeader, 86400)
            : 60;
          _nonceRateLimitState = {
            rateLimitType: body?.rate_limit_type || 'nonce',
            retryAfter,
          };
        }
        _nonceLog('nonce-fetch-failed', { extSessionId: _EXT_SESSION_ID, status: res.status });
        return null;
      }
      const data = await res.json();
      if (!data?.nonce) {
        _nonceLog('nonce-fetch-failed', { extSessionId: _EXT_SESSION_ID, reason: 'missing_nonce_field' });
        return null;
      }
      _extNonce = data.nonce;
      _nonceRateLimitState = null;
      const expiresIn = Number(data.expires_in);
      _extNonceExpiry = Number.isFinite(expiresIn) && expiresIn > 0
        ? now + (expiresIn * 1000)
        : now + 60_000;
      _nonceLog('nonce-fetch-success', {
        extSessionId: _EXT_SESSION_ID,
        expiresInMs: Math.max(_extNonceExpiry - now, 0),
      });
      return _extNonce;
    } catch (err) {
      _nonceLog('nonce-fetch-failed', {
        extSessionId: _EXT_SESSION_ID,
        reason: 'network_exception',
        errorType: err?.name || 'error',
      });
      return null;
    } finally {
      _getExtNoncePromise = null;
    }
  })();

  return _getExtNoncePromise;
}

async function _getExtNonceForFurigana() {
  _nonceRateLimitState = null;
  const nonce = await _getExtNonce();
  const rateLimit = _nonceRateLimitState;
  _nonceRateLimitState = null;
  return { nonce, rateLimit };
}

// Low-level API fetch — sends raw textContent and returns { processedHTML }.
export async function fetchFromAPI(textContent, settings, tabUrl) {
  const apiUrl = API_BASE_URL;
  const endpoints = [`${apiUrl}/api/extension/furigana`, `${apiUrl}/furigana/html`];
  let lastError = null;
  const backendWebsiteUrl = getBackendWebsiteUrl(tabUrl);

  let nonceResult = await _getExtNonceForFurigana();
  let nonce = nonceResult.nonce;
  let nonceRateLimit = nonceResult.rateLimit;

  for (const endpoint of endpoints) {
    try {
      // Build FormData as a closure so the retry below can re-invoke it after
      // nonce is cleared, without duplicating the field list.
      const buildFormData = () => {
        const fd = new FormData();
        fd.append('input_mode', 'text');
        fd.append('engine', 'sudachi');
        // Always request jlpt_level=5 (max-render: backend annotates all words); JLPT filtering is CSS-driven client-side
        fd.append('jlpt_level', '5');
        fd.append('furigana_type', settings.furiganaType || DEFAULT_SETTINGS.furiganaType);
        fd.append('first_occurrence_only', settings.firstOccurrenceOnly ? 'on' : '');
        fd.append('raw_text', textContent);
        // Never leak local filesystem paths or other non-web URLs to the backend.
        fd.append('website_url', backendWebsiteUrl);
        fd.append('csrf_token', '');
        // Include nonce when available; backend verifies if present, ignores if absent
        // until EXT_REQUIRE_NONCE=true is deployed server-side.
        if (nonce) fd.append('ext_nonce', nonce);
        return fd;
      };

      let response = await fetch(endpoint, {
        method: 'POST',
        body: buildFormData(),
        headers: { 'x-extension-session-id': _EXT_SESSION_ID },
        credentials: 'omit',
        mode: 'cors',
      });

      // Nonce self-heal: a 403 on the extension endpoint almost always means the
      // cached nonce is stale (server key rotation, service-worker restart after a
      // redeploy, IP change). Clear the in-memory nonce and retry once without it.
      // EXT_REQUIRE_NONCE=false ensures a nonce-free request is accepted.
      // Only applies to the dedicated extension endpoint — the HTML fallback has no
      // CORS headers so a 403 there would produce a network error, not an HTTP 403.
      if (response.status === 403 && nonce && endpoint.includes('/api/extension/')) {
        _resetExtNonce('furigana-403');
        nonceResult = await _getExtNonceForFurigana();
        nonce = nonceResult.nonce;
        if (nonceResult.rateLimit) nonceRateLimit = nonceResult.rateLimit;
        _nonceLog('nonce-refresh-after-403', {
          extSessionId: _EXT_SESSION_ID,
          refreshed: Boolean(nonce),
        });
        response = await fetch(endpoint, {
          method: 'POST',
          body: buildFormData(),
          headers: { 'x-extension-session-id': _EXT_SESSION_ID },
          credentials: 'omit',
          mode: 'cors',
        });
      }

      if (!response.ok) {
        if (endpoint.includes('/api/extension/') && (response.status === 401 || response.status === 403)) {
          lastError = new Error(`Extension auth failed: ${response.status}`);
          console.error('Tsukeru extension auth failure', endpoint, response.status, response.statusText);
          break;
        }
        if (response.status === 429) {
          const body = await response.json().catch(() => ({}));
          const retryAfterHeader = Number.parseInt(response.headers.get('Retry-After') || '', 10);
          const retryAfter = Number.isFinite(retryAfterHeader) && retryAfterHeader > 0
            ? Math.min(retryAfterHeader, 86400)
            : 60;
          const error = new Error(body.error || 'Rate limit exceeded');
          error.rateLimitType = body.rate_limit_type || 'unknown';
          error.retryAfter = retryAfter;
          throw error;
        }
        lastError = new Error(`API request failed: ${response.status} ${response.statusText}`);
        console.error('Tsukeru backend error', endpoint, response.status, response.statusText);
        continue;
      }

      const contentType = response.headers.get('content-type') || '';
      let processedHTML = null;
      if (contentType.includes('application/json')) {
        const data = await response.json();
        if (data?.html) processedHTML = data.html;
        else { lastError = new Error('JSON response missing html field'); continue; }
      } else {
        const responseText = await response.text();
        processedHTML = extractProcessedHtml(responseText);
      }

      if (!processedHTML) { lastError = new Error('Could not read processed HTML from backend response.'); continue; }

      return { processedHTML, ...(nonceRateLimit && { nonceRateLimit }) };
    } catch (err) {
      lastError = err;
      console.error('Tsukeru fetch exception', endpoint, err);
      if (err.rateLimitType) {
        break;
      }
      continue;
    }
  }

  throw lastError || new Error('API request failed');
}

function getBackendWebsiteUrl(tabUrl = '') {
  return /^https?:\/\//i.test(tabUrl) ? tabUrl : '';
}

function extractElementInnerHtmlById(htmlText, id) {
  const escapedId = id.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const pattern = new RegExp(
    `<([a-zA-Z0-9:-]+)\\b[^>]*\\bid=["']${escapedId}["'][^>]*>([\\s\\S]*?)<\\/\\1>`,
    'i'
  );
  const match = htmlText.match(pattern);
  return match?.[2]?.trim() || '';
}

// Parse HTML fallback responses when backend does not return JSON.
// Service-worker environments can lack DOMParser, so include a regex fallback.
function extractProcessedHtml(htmlText) {
  if (typeof htmlText !== 'string' || !htmlText.trim()) return null;

  if (typeof DOMParser !== 'undefined') {
    try {
      const parser = new DOMParser();
      const doc = parser.parseFromString(htmlText, 'text/html');
      const preview = doc.querySelector('#normalPreview');
      if (preview && preview.innerHTML.trim()) return preview.innerHTML;
      const resultSection = doc.querySelector('#result');
      if (resultSection && resultSection.innerHTML.trim()) return resultSection.innerHTML;
      const bodyContent = doc.body?.innerHTML?.trim();
      if (bodyContent) return bodyContent;
    } catch (err) {
      console.error('Failed to parse backend response via DOMParser:', err);
    }
  }

  const preview = extractElementInnerHtmlById(htmlText, 'normalPreview');
  if (preview) return preview;

  const resultSection = extractElementInnerHtmlById(htmlText, 'result');
  if (resultSection) return resultSection;

  const bodyMatch = htmlText.match(/<body\b[^>]*>([\s\S]*?)<\/body>/i);
  const bodyContent = bodyMatch?.[1]?.trim();
  if (bodyContent) return bodyContent;

  const trimmed = htmlText.trim();
  return trimmed || null;
}

// ── Word-definition dictionary ───────────────────────────────────────────────
// The user picks the source in Settings (stored as `dictSource` in sync storage):
//   'wiktionary' (default) — Japanese Wiktionary, monolingual Japanese senses.
//   'tkgje'                — the EZFurigana word-definition endpoint (English,
//                            JMdict-style senses).
// The Wiktionary path itself has two interchangeable backends, chosen by
// WIKTIONARY_BACKEND:
//   'mediawiki' — ja.wiktionary.org Action API. Handles CJK titles + CORS
//                 natively, needs no infrastructure. Default.
//   'wiktapi'   — a WiktAPI instance (clean JSON). NOTE: the public
//                 api.wiktapi.dev currently 404s on CJK path segments; self-host
//                 and verify before switching.
// All sources are normalized to the shape content-tooltip.js expects:
//   { entries: [ { senses: [ { glosses: string[], pos: string[] } ], kana: string[] } ] }
// or { error: true } when nothing usable is found.
const WIKTIONARY_BACKEND = 'mediawiki';
const DEFAULT_DICT_SOURCE = 'auto';
const WIKT_EDITION = 'ja';
const WIKTAPI_BASE = 'https://api.wiktapi.dev';
const MEDIAWIKI_BASE = 'https://ja.wiktionary.org';
const DICTIONARY_MAX_SENSES = 10;

// Resolve the effective source. 'auto' (default) follows the UI language:
// Japanese → Wiktionary (monolingual JP senses), otherwise TKGJE (English senses).
// 'wiktionary' / 'tkgje' are explicit user overrides.
async function getDictSource() {
  try {
    const { dictSource, uiLanguage } = await chrome.storage.sync.get({
      dictSource: DEFAULT_DICT_SOURCE,
      uiLanguage: 'auto',
    });
    if (dictSource === 'tkgje') return 'tkgje';
    if (dictSource === 'wiktionary') return 'wiktionary';
    return resolveUiLang(uiLanguage) === 'ja' ? 'wiktionary' : 'tkgje';
  } catch (_) {
    return 'wiktionary';
  }
}

function resolveUiLang(uiLanguage) {
  if (uiLanguage === 'ja' || uiLanguage === 'en') return uiLanguage;
  const ui = (chrome.i18n?.getUILanguage?.() || '').toLowerCase();
  return ui.startsWith('ja') ? 'ja' : 'en';
}

export async function lookupDefinition(word) {
  const term = (word || '').trim();
  if (!term) throw new Error('No word provided');

  const now = Date.now();

  // Evict expired entries to prevent indefinite memory growth
  for (const [key, entry] of definitionCache.entries()) {
    if (now - entry.timestamp >= DEFINITION_CACHE_TTL) {
      definitionCache.delete(key);
    }
  }

  const source = await getDictSource();
  // Key the cache by source so switching TKGJE <-> Wiktionary never serves the
  // other source's entry for the same word.
  const cacheKey = `${source}|${term}`;
  const cached = definitionCache.get(cacheKey);
  if (cached && now - cached.timestamp < DEFINITION_CACHE_TTL) {
    return cached.data;
  }

  let data;
  if (source === 'tkgje') {
    data = await lookupViaTkgje(term);
  } else {
    data = WIKTIONARY_BACKEND === 'wiktapi'
      ? await lookupViaWiktApi(term)
      : await lookupViaMediaWiki(term);
  }

  // Public data, no nonce gate — cache every resolved result (including a
  // structured "not found") so repeated lookups don't re-hit the network.
  definitionCache.set(cacheKey, { data, timestamp: now });
  return data;
}

// TKGJE — the EZFurigana word-definition endpoint (English, JMdict-style senses).
// Already returns the normalized { entries: [...] } shape.
async function lookupViaTkgje(term) {
  const endpoints = [
    `${API_BASE_URL}/api/extension/word-definition?word=${encodeURIComponent(term)}`,
    `${API_BASE_URL}/api/word-definition/${encodeURIComponent(term)}`,
  ];
  let lastError = null;
  const nonce = await _getExtNonce();

  for (const endpoint of endpoints) {
    try {
      const url = new URL(endpoint);
      if (nonce) url.searchParams.set('ext_nonce', nonce);
      const response = await fetch(url.toString(), { method: 'GET', credentials: 'omit', mode: 'cors' });
      if (!response.ok) {
        lastError = new Error(`API request failed: ${response.status} ${response.statusText}`);
        continue;
      }
      return await response.json();
    } catch (err) {
      lastError = err;
      console.error('TKGJE definition fetch exception', endpoint, err);
      continue;
    }
  }

  throw lastError || new Error('Definition lookup failed');
}

// WiktAPI: clean JSON — { word, edition, entries:[{ pos, senses:[{glosses:[]}], forms:[], sounds:[] }] }.
async function lookupViaWiktApi(term) {
  const url = `${WIKTAPI_BASE}/v1/${WIKT_EDITION}/word/${encodeURIComponent(term)}?lang=${WIKT_EDITION}`;
  const response = await fetch(url, { method: 'GET', credentials: 'omit', mode: 'cors' });
  if (response.status === 404) return { error: true };
  if (!response.ok) throw new Error(`Dictionary request failed: ${response.status} ${response.statusText}`);

  const raw = await response.json();
  if (!raw || raw.error || !Array.isArray(raw.entries) || raw.entries.length === 0) {
    return { error: true };
  }

  const senses = [];
  const kana = new Set();
  for (const entry of raw.entries) {
    const pos = entry.pos ? [String(entry.pos)] : [];
    for (const sense of (entry.senses || [])) {
      const glosses = (sense.glosses || []).map((g) => String(g).trim()).filter(Boolean);
      if (glosses.length) senses.push({ glosses, pos });
      if (senses.length >= DICTIONARY_MAX_SENSES) break;
    }
    // Reading hints when the edition supplies kana forms.
    for (const form of (entry.forms || [])) {
      const r = (form?.form || '').trim();
      if (r && /^[぀-ゟ゠-ヿー]+$/.test(r)) kana.add(r);
    }
    if (senses.length >= DICTIONARY_MAX_SENSES) break;
  }

  if (!senses.length) return { error: true };
  return { entries: [{ senses, kana: [...kana] }] };
}

// ja.wiktionary Action API. Service workers lack DOMParser, so the rendered HTML
// is parsed with focused regexes scoped to the Japanese (日本語) L2 section.
async function lookupViaMediaWiki(term, depth = 0) {
  const url = `${MEDIAWIKI_BASE}/w/api.php?action=parse&page=${encodeURIComponent(term)}`
    + `&prop=text&format=json&formatversion=2&redirects=1&origin=*`;
  const response = await fetch(url, { method: 'GET', credentials: 'omit', mode: 'cors' });
  if (!response.ok) throw new Error(`Dictionary request failed: ${response.status} ${response.statusText}`);

  const json = await response.json();
  if (json?.error) return { error: true }; // e.g. missingtitle
  const html = json?.parse?.text;
  if (typeof html !== 'string' || !html) return { error: true };

  const senses = parseJaWiktionaryHtml(html);
  if (!senses.length) return { error: true };

  // ja.wiktionary often stores a kanji-spelled headword (e.g. 食べる) as a stub
  // that points to the kana entry (たべる) where the real senses live. Follow
  // that pointer once so dictionary-form verbs resolve to actual definitions.
  if (depth === 0) {
    const target = detectKanjiSpellingTarget(senses);
    if (target && target !== term) {
      const followed = await lookupViaMediaWiki(target, depth + 1);
      if (!followed.error) return followed;
    }
  }

  return { entries: [{ senses, kana: [] }] };
}

// A "kanji spelling of X" / "see X" stub points to the kana entry that holds the
// real senses. Gate on the structural POS marker (e.g. 和語の漢字表記) to avoid
// false redirects from normal definitions that merely mention 参照, then pull the
// kana target out of the gloss.
function detectKanjiSpellingTarget(senses) {
  for (const sense of senses) {
    if (!/(?:漢字表記|異体字|旧字体|新字体)/.test((sense.pos || []).join(''))) continue;
    const gloss = (sense.glosses[0] || '').trim();
    let m = gloss.match(/([぀-ゟ゠-ヿー]+)の(?:漢字表記|異体字|旧字体|新字体)/);
    if (m) return m[1];
    m = gloss.match(/([぀-ゟ゠-ヿー]+)\s*参照/);
    if (m) return m[1];
  }
  return null;
}

// Best-effort extraction of sense glosses from ja.wiktionary rendered HTML.
// Walks headings and <ol> lists in document order, attaching the nearest
// preceding heading (a Japanese POS label like 名詞/動詞) to each list's items.
function parseJaWiktionaryHtml(html) {
  const senses = [];

  // Scope to the Japanese (日本語) L2 section when present; cut at the next L2.
  let section = html;
  const jaIdx = html.search(/id="日本語"/);
  if (jaIdx !== -1) {
    const after = html.slice(jaIdx);
    const nextH2 = after.slice(1).search(/<h2\b/i);
    section = nextH2 >= 0 ? after.slice(0, nextH2 + 1) : after;
  }

  const tokenRe = /<h[1-6]\b[^>]*>([\s\S]*?)<\/h[1-6]>|<ol\b[^>]*>([\s\S]*?)<\/ol>/gi;
  let currentPos = '';
  let match;
  while ((match = tokenRe.exec(section)) !== null) {
    if (match[1] !== undefined) {
      const headText = stripWiktionaryTags(match[1]);
      if (headText && headText !== '日本語') currentPos = headText;
      continue;
    }
    // Drop nested sub-sense lists so top-level <li> captures don't bleed.
    const flat = match[2]
      .replace(/<ol\b[\s\S]*?<\/ol>/gi, '')
      .replace(/<ul\b[\s\S]*?<\/ul>/gi, '');
    const liRe = /<li\b[^>]*>([\s\S]*?)<\/li>/gi;
    let li;
    while ((li = liRe.exec(flat)) !== null) {
      const gloss = stripWiktionaryTags(li[1]);
      if (gloss) senses.push({ glosses: [gloss], pos: currentPos ? [currentPos] : [] });
      if (senses.length >= DICTIONARY_MAX_SENSES) return senses;
    }
  }

  return senses;
}

function stripWiktionaryTags(fragment) {
  return String(fragment)
    .replace(/<sup[^>]*class="[^"]*reference[^"]*"[\s\S]*?<\/sup>/gi, '') // [1] footnote refs
    .replace(/<[^>]+>/g, '')
    .replace(/&#(\d+);/g, (_, n) => { const c = Number(n); return c ? String.fromCodePoint(c) : ''; })
    .replace(/&#x([0-9a-f]+);/gi, (_, n) => { const c = parseInt(n, 16); return c ? String.fromCodePoint(c) : ''; })
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/gi, "'")
    .replace(/\[\d+\]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

export async function fetchExampleSentence(word) {
  const term = (word || '').trim();
  if (!term) throw new Error('No word provided');

  const nonce = await _getExtNonce();
  const url = new URL(`${API_BASE_URL}/api/example-sentence/${encodeURIComponent(term)}`);
  if (nonce) url.searchParams.set('ext_nonce', nonce);
  const response = await fetch(url.toString(), {
    method: 'GET',
    credentials: 'omit',
    mode: 'cors',
  });
  if (!response.ok) throw new Error(`API request failed: ${response.status} ${response.statusText}`);
  return await response.json();
}

export async function fetchKanjiBreakdown(word) {
  const term = (word || '').trim();
  if (!term) throw new Error('No word provided');

  const nonce = await _getExtNonce();
  const url = new URL(`${API_BASE_URL}/api/kanji-breakdown/${encodeURIComponent(term)}`);
  if (nonce) url.searchParams.set('ext_nonce', nonce);
  const response = await fetch(url.toString(), {
    method: 'GET',
    credentials: 'omit',
    mode: 'cors',
  });
  if (!response.ok) throw new Error(`API request failed: ${response.status} ${response.statusText}`);
  return await response.json();
}

export async function handlePlayAudio(word, reading) {
  const normalizedReading = kata2hira(reading || word || '');
  const enc = encodeURIComponent;
  const base = `${API_BASE_URL}/api/proxy-audio`;

  const urlsToTry = [];
  // 1. Standard kanji + kana (only when they differ — avoids duplicate for pure-kana words)
  if (word && normalizedReading && word !== normalizedReading) {
    urlsToTry.push(`${base}?kana=${enc(normalizedReading)}&kanji=${enc(word)}`);
  }
  // 2. Kana-only (fixes pure-kana words where JP101 leaves the kanji field blank)
  if (normalizedReading) {
    urlsToTry.push(`${base}?kana=${enc(normalizedReading)}&kanji=`);
  }
  // 3. Kanji-only fallback
  if (word) {
    urlsToTry.push(`${base}?kana=&kanji=${enc(word)}`);
  }

  let waitedOnRateLimit = false;
  for (const audioUrl of urlsToTry) {
    const response = await fetch(audioUrl);
    if (response.status === 429) {
      const body = await response.json().catch(() => ({}));
      const retryAfterHeader = Number.parseInt(response.headers.get('Retry-After') || '', 10);
      const retryAfter = Number.isFinite(retryAfterHeader) && retryAfterHeader > 0
        ? Math.min(retryAfterHeader, 86400)
        : 1;
      const rateLimitType = body?.rate_limit_type || 'audio_cold_fetch';
      const err = new Error(body?.error || 'Audio rate limited');
      err.rateLimitType = rateLimitType;
      err.retryAfter = retryAfter;
      // Wait at most 1 second once for a cold-fetch slot; beyond that, fall back to TTS.
      if (!waitedOnRateLimit && retryAfter <= 1) {
        waitedOnRateLimit = true;
        await new Promise(r => setTimeout(r, retryAfter * 1000));
        continue;
      }
      throw err;
    }
    if (!response.ok) continue;
    const blob = await response.blob();
    if (blob.size < 100) continue; // reject JP101's 52-byte empty placeholder audio
    const dataUrl = await new Promise((resolve, reject) => {
      const reader = new FileReader();
      reader.onloadend = () => resolve(reader.result);
      reader.onerror = () => reject(new Error('FileReader failed'));
      reader.readAsDataURL(blob);
    });
    return { dataUrl };
  }
  throw new Error('Audio not found');
}

export async function handlePlayAudioDirect(word, reading) {
  // Firefox compatibility alias retained for older content-script message paths.
  return handlePlayAudio(word, reading);
}

export async function handleFetchProxyAudio(url) {
  let parsedUrl;
  try {
    parsedUrl = new URL(url);
  } catch {
    throw new Error('Invalid URL');
  }
  if (parsedUrl.protocol !== 'https:') throw new Error('Disallowed audio protocol');
  if (parsedUrl.hostname !== 'www.ezfurigana.com' && !parsedUrl.hostname.endsWith('.ezfurigana.com')) {
    throw new Error('Disallowed audio host');
  }
  if (parsedUrl.port !== '' && parsedUrl.port !== '443') throw new Error('Disallowed audio port');

  const response = await fetch(parsedUrl.toString());
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  const blob = await response.blob();
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onloadend = () => resolve({ dataUrl: reader.result });
    reader.onerror = () => reject(new Error('FileReader failed'));
    reader.readAsDataURL(blob);
  });
}

export async function handleExportAnkiAudio(payload) {
  const response = await fetch(`${API_BASE_URL}/api/export-anki-zip`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ words: payload }),
    credentials: 'omit',
    mode: 'cors',
  });
  if (!response.ok) {
    if (response.status === 429) {
      const body = await response.json().catch(() => ({}));
      const retryAfterHeader = Number.parseInt(response.headers.get('Retry-After') || '', 10);
      const retryAfter = Number.isFinite(retryAfterHeader) && retryAfterHeader > 0
        ? Math.min(retryAfterHeader, 86400)
        : 60;
      const err = new Error(body?.error || 'Export rate limited');
      err.rateLimitType = body?.rate_limit_type || 'audio_export';
      err.retryAfter = retryAfter;
      throw err;
    }
    throw new Error(`Export failed: ${response.status} ${response.statusText}`);
  }
  const blob = await response.blob();
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onloadend = () => resolve({ dataUrl: reader.result });
    reader.onerror = () => reject(new Error('Failed to convert ZIP to Base64'));
    reader.readAsDataURL(blob);
  });
}
