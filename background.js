'use strict';

const STORAGE_KEY = 'gk_state_v1';
const SESSION_BOOT_KEY = 'gk_boot_checked_v1';
const AUTO_SNAPSHOT_ID = 'auto';
const BACKUP_ALARM_NAME = 'gk_periodic_backup';

const DEFAULT_STATE = {
  settings: {
    autoRestore: true,
    autoBackup: true,
    reloadTabsOnRestore: true,
    scope: 'google',
    autoSnapshotTargetId: AUTO_SNAPSHOT_ID
  },
  snapshots: [],
  meta: {
    lastAutoBackupAt: null,
    lastAutoBackupFingerprint: null,
    lastRestoreAt: null,
    lastRestoreReason: null,
    lastRestoreResult: null
  }
};

let isRestoring = false;
let lastRestoreAtMem = 0;
let autoBackupTimer = null;
let startupCheckPromise = null;
let bootCheckedMem = false;

function normalizeDomain(domain) {
  return String(domain || '').trim().toLowerCase().replace(/^\./, '');
}

function isGoogleDomain(domain) {
  const d = normalizeDomain(domain);
  if (!d) return false;
  if (/(^|\.)google\.[a-z]{2,3}(\.[a-z]{2,3})?$/.test(d)) return true;
  const suffixes = [
    'youtube.com',
    'youtu.be',
    'googlevideo.com',
    'ytimg.com',
    'googleusercontent.com',
    'googleapis.com',
    'gstatic.com',
    'gmail.com',
    'googlemail.com',
    'withgoogle.com',
    'googlesource.com',
    'android.com',
    'google.dev',
    'blogger.com',
    'blogspot.com'
  ];
  return suffixes.some((s) => d === s || d.endsWith('.' + s));
}

function normalizeSameSite(val, secure) {
  if (!val) return 'unspecified';
  const s = String(val).toLowerCase();
  if (s === 'no_restriction' || s === 'none') {
    return secure ? 'no_restriction' : 'lax';
  }
  if (s === 'lax') return 'lax';
  if (s === 'strict') return 'strict';
  if (s === 'unspecified') return 'unspecified';
  return 'unspecified';
}

function serializeCookie(c) {
  const name = String(c.name || '');
  const domain = String(c.domain || '');
  const hostOnly = typeof c.hostOnly === 'boolean' ? c.hostOnly : !domain.startsWith('.');
  const isHostPrefix = name.startsWith('__Host-');
  const isSecurePrefix = name.startsWith('__Secure-');
  const secure = Boolean(c.secure) || isHostPrefix || isSecurePrefix;
  const path = isHostPrefix ? '/' : (c.path || '/');
  const session = typeof c.session === 'boolean' ? c.session : typeof c.expirationDate !== 'number';

  const out = {
    name,
    value: String(c.value ?? ''),
    domain,
    hostOnly: isHostPrefix ? true : hostOnly,
    path,
    secure,
    httpOnly: Boolean(c.httpOnly),
    sameSite: normalizeSameSite(c.sameSite, secure),
    session
  };

  if (!session && typeof c.expirationDate === 'number' && Number.isFinite(c.expirationDate)) {
    out.expirationDate = c.expirationDate;
  }

  if (c.partitionKey && typeof c.partitionKey === 'object' && c.partitionKey.topLevelSite) {
    out.partitionKey = { topLevelSite: String(c.partitionKey.topLevelSite) };
    if (typeof c.partitionKey.hasCrossSiteAncestor === 'boolean') {
      out.partitionKey.hasCrossSiteAncestor = c.partitionKey.hasCrossSiteAncestor;
    }
  }

  return out;
}

function cookieUniqueKey(c) {
  const pk = c.partitionKey && c.partitionKey.topLevelSite ? c.partitionKey.topLevelSite : '';
  const anc = c.partitionKey && c.partitionKey.hasCrossSiteAncestor ? '1' : '0';
  return `${c.name}\0${c.domain}\0${c.path || '/'}\0${pk}\0${anc}`;
}

function dedupeCookies(cookies) {
  const map = new Map();
  for (const raw of cookies) {
    if (!raw || !raw.name || !raw.domain) continue;
    const item = serializeCookie(raw);
    map.set(cookieUniqueKey(item), item);
  }
  return Array.from(map.values());
}

function filterActiveCookies(cookies) {
  const nowSec = Date.now() / 1000;
  return cookies.filter((c) => c.session || typeof c.expirationDate !== 'number' || c.expirationDate > nowSec);
}

function filterCookiesByScope(cookies, scope) {
  const active = filterActiveCookies(cookies);
  if (scope === 'all') {
    return dedupeCookies(active);
  }
  return dedupeCookies(active.filter((c) => isGoogleDomain(c.domain)));
}

function cookiesFingerprint(cookies) {
  const parts = cookies
    .map((c) => `${c.domain}|${c.name}|${c.value}|${c.path}|${c.partitionKey?.topLevelSite || ''}`)
    .sort();
  let hash = 2166136261;
  for (let i = 0; i < parts.length; i++) {
    const s = parts[i];
    for (let j = 0; j < s.length; j++) {
      hash ^= s.charCodeAt(j);
      hash = Math.imul(hash, 16777619);
    }
    hash ^= 10;
    hash = Math.imul(hash, 16777619);
  }
  return `${cookies.length}:${(hash >>> 0).toString(16)}`;
}

function analyzeGoogleSession(cookies) {
  const active = filterActiveCookies(cookies);
  const googleCookies = active.filter((c) => isGoogleDomain(c.domain));

  const hasAny = (names, domainRegex) =>
    googleCookies.some(
      (c) =>
        names.includes(c.name) &&
        Boolean(c.value) &&
        (!domainRegex || domainRegex.test(normalizeDomain(c.domain)))
    );

  const hasSID = hasAny(['SID', '__Secure-1PSID', '__Secure-3PSID'], /(^|\.)google\.[a-z.]+$/);
  const hasHSID = hasAny(['HSID', 'SSID', 'SAPISID', '__Secure-1PAPISID', '__Secure-3PAPISID'], /(^|\.)google\.[a-z.]+$/);
  const hasAccountsLSID = hasAny(['LSID', '__Host-1PLSID', '__Host-3PLSID'], /^accounts\.google\.com$/);
  const hasGoogleOSID = hasAny(['OSID', '__Secure-OSID'], /(^|\.)google\.com$/);
  const hasYouTubeAuth = hasAny(['SID', '__Secure-1PSID', '__Secure-3PSID', 'LOGIN_INFO'], /^youtube\.com$/);

  const isLoggedIn = (hasSID && hasHSID) || hasAccountsLSID || hasYouTubeAuth || hasGoogleOSID;
  const domains = new Set(googleCookies.map((c) => normalizeDomain(c.domain)));

  return {
    isLoggedIn,
    hasSID,
    hasHSID,
    hasAccountsLSID,
    hasYouTubeAuth,
    googleCookieCount: googleCookies.length,
    totalCookieCount: active.length,
    domainCount: domains.size
  };
}

async function getAllCookiesSafe() {
  try {
    return await chrome.cookies.getAll({ partitionKey: {} });
  } catch (_) {
    return await chrome.cookies.getAll({});
  }
}

function buildCookieUrl(c) {
  const host = normalizeDomain(c.domain);
  const isSecure =
    Boolean(c.secure) ||
    String(c.name || '').startsWith('__Secure-') ||
    String(c.name || '').startsWith('__Host-');
  const proto = isSecure ? 'https://' : 'http://';
  const rawPath = c.path || '/';
  const path = rawPath.startsWith('/') ? rawPath : '/' + rawPath;
  return proto + host + path;
}

async function removeCookieSafe(c) {
  const details = {
    url: buildCookieUrl(c),
    name: c.name
  };
  if (c.storeId) details.storeId = c.storeId;
  if (c.partitionKey && typeof c.partitionKey === 'object' && c.partitionKey.topLevelSite) {
    try {
      await chrome.cookies.remove({ ...details, partitionKey: c.partitionKey });
      return;
    } catch (_) {}
  }
  try {
    await chrome.cookies.remove(details);
  } catch (_) {}
}

async function setSingleCookieSafe(rawCookie) {
  const c = serializeCookie(rawCookie);
  const nowSec = Date.now() / 1000;
  if (!c.session && typeof c.expirationDate === 'number' && c.expirationDate <= nowSec) {
    return { ok: false, expired: true };
  }
  if (!c.name || !normalizeDomain(c.domain)) {
    return { ok: false, error: 'Invalid cookie name or domain' };
  }

  const details = {
    url: buildCookieUrl(c),
    name: c.name,
    value: c.value,
    path: c.path,
    secure: c.secure,
    httpOnly: c.httpOnly,
    sameSite: c.sameSite
  };

  if (!c.hostOnly) {
    details.domain = c.domain;
  }
  if (!c.session && typeof c.expirationDate === 'number') {
    details.expirationDate = c.expirationDate;
  }

  if (c.partitionKey && c.partitionKey.topLevelSite) {
    try {
      const res = await chrome.cookies.set({ ...details, partitionKey: c.partitionKey });
      if (res) return { ok: true };
    } catch (_) {}
  }

  try {
    const res = await chrome.cookies.set(details);
    if (res) return { ok: true };
    return { ok: false, error: 'Rejected: ' + c.name };
  } catch (err) {
    return { ok: false, error: String(err?.message || err) };
  }
}

function mergeState(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  return {
    settings: {
      ...DEFAULT_STATE.settings,
      ...(src.settings && typeof src.settings === 'object' ? src.settings : {})
    },
    snapshots: Array.isArray(src.snapshots) ? src.snapshots : [],
    meta: {
      ...DEFAULT_STATE.meta,
      ...(src.meta && typeof src.meta === 'object' ? src.meta : {})
    }
  };
}

async function loadState() {
  const res = await chrome.storage.local.get(STORAGE_KEY);
  return mergeState(res[STORAGE_KEY]);
}

async function saveState(state) {
  await chrome.storage.local.set({ [STORAGE_KEY]: state });
}

function pickAutoRestoreSnapshot(state) {
  if (!state.snapshots.length) return null;
  const targetId = state.settings.autoSnapshotTargetId || AUTO_SNAPSHOT_ID;
  const preferred = state.snapshots.find((s) => s.id === targetId && Array.isArray(s.cookies) && s.cookies.length > 0);
  if (preferred) return preferred;

  const autoSnap = state.snapshots.find((s) => s.id === AUTO_SNAPSHOT_ID && Array.isArray(s.cookies) && s.cookies.length > 0);
  if (autoSnap) return autoSnap;

  const sorted = state.snapshots
    .filter((s) => Array.isArray(s.cookies) && s.cookies.length > 0)
    .slice()
    .sort((a, b) => (b.updatedAt || 0) - (a.updatedAt || 0));
  return sorted[0] || null;
}

async function detectGoogleAccountsSafe(timeoutMs = 2000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetch(
      'https://accounts.google.com/ListAccounts?gpsia=1&source=ChromiumBrowser&json=standard',
      {
        method: 'POST',
        credentials: 'include',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded'
        },
        body: ' ',
        signal: controller.signal
      }
    );
    if (!resp.ok) return [];
    let text = await resp.text();
    text = text.replace(/^\)\]\}'\s*\n?/, '').trim();
    const parsed = JSON.parse(text);
    if (!Array.isArray(parsed) || !Array.isArray(parsed[1])) return [];

    const accounts = [];
    for (const entry of parsed[1]) {
      if (!Array.isArray(entry)) continue;
      const name = typeof entry[2] === 'string' ? entry[2].trim() : '';
      const email = typeof entry[3] === 'string' ? entry[3].trim() : '';
      const validFlag = entry[9];
      if (email && email.includes('@') && validFlag !== 0) {
        accounts.push({ name, email });
      }
    }
    return accounts;
  } catch (_) {
    return [];
  } finally {
    clearTimeout(timer);
  }
}

async function reloadMatchingTabs(snapshotScope, targetDomainSet) {
  try {
    const tabs = await chrome.tabs.query({});
    for (const tab of tabs) {
      if (!tab.id || !tab.url || !/^https?:\/\//i.test(tab.url)) continue;
      let hostname = '';
      let pathname = '';
      try {
        const u = new URL(tab.url);
        hostname = u.hostname.toLowerCase();
        pathname = u.pathname;
      } catch (_) {
        continue;
      }
      if (hostname === 'accounts.google.com' && pathname.includes('/challenge/')) {
        continue;
      }
      const match =
        isGoogleDomain(hostname) ||
        (snapshotScope === 'all' && targetDomainSet.has(normalizeDomain(hostname)));
      if (match) {
        try {
          await chrome.tabs.reload(tab.id);
        } catch (_) {}
      }
    }
  } catch (_) {}
}

async function updateBadge(status, state) {
  try {
    if (status && status.isLoggedIn) {
      await chrome.action.setBadgeText({ text: 'OK' });
      await chrome.action.setBadgeBackgroundColor({ color: '#16a34a' });
      return;
    }
    const hasBackup = Boolean(pickAutoRestoreSnapshot(state));
    if (hasBackup) {
      await chrome.action.setBadgeText({ text: '!' });
      await chrome.action.setBadgeBackgroundColor({ color: '#d97706' });
    } else {
      await chrome.action.setBadgeText({ text: '' });
    }
  } catch (_) {}
}

async function refreshBadgeFromBrowser() {
  const [cookies, state] = await Promise.all([getAllCookiesSafe(), loadState()]);
  const status = analyzeGoogleSession(cookies);
  await updateBadge(status, state);
  return { status, state };
}

async function restoreSnapshotInternal(snapshot, options = {}) {
  if (!snapshot || !Array.isArray(snapshot.cookies) || snapshot.cookies.length === 0) {
    return { ok: false, error: 'Снимок пуст' };
  }

  isRestoring = true;
  try {
    const scope = snapshot.scope === 'all' ? 'all' : 'google';
    const cookiesToSet = dedupeCookies(snapshot.cookies);
    const targetDomainSet = new Set(cookiesToSet.map((c) => normalizeDomain(c.domain)));

    const existing = await getAllCookiesSafe();
    const toRemove = existing.filter((c) => {
      const d = normalizeDomain(c.domain);
      return isGoogleDomain(d) || targetDomainSet.has(d);
    });

    const CHUNK = 25;
    for (let i = 0; i < toRemove.length; i += CHUNK) {
      await Promise.all(toRemove.slice(i, i + CHUNK).map((c) => removeCookieSafe(c)));
    }

    let restored = 0;
    let failed = 0;
    let skippedExpired = 0;
    const errors = [];

    for (let i = 0; i < cookiesToSet.length; i += CHUNK) {
      const results = await Promise.all(cookiesToSet.slice(i, i + CHUNK).map((c) => setSingleCookieSafe(c)));
      for (const r of results) {
        if (r.ok) restored++;
        else if (r.expired) skippedExpired++;
        else {
          failed++;
          if (r.error && errors.length < 5) errors.push(r.error);
        }
      }
    }

    const state = await loadState();
    state.meta.lastRestoreAt = Date.now();
    state.meta.lastRestoreReason = options.reason || 'manual';
    state.meta.lastRestoreResult = {
      restored,
      failed,
      skippedExpired,
      snapshotName: snapshot.name || 'Снимок'
    };
    await saveState(state);

    const postCookies = await getAllCookiesSafe();
    const postStatus = analyzeGoogleSession(postCookies);
    await updateBadge(postStatus, state);

    if (options.reloadTabs) {
      await reloadMatchingTabs(scope, targetDomainSet);
    }

    return {
      ok: restored > 0,
      restored,
      failed,
      skippedExpired,
      errors,
      status: postStatus,
      state
    };
  } finally {
    lastRestoreAtMem = Date.now();
    isRestoring = false;
  }
}

async function captureAndSaveSnapshot({ name, scope, overwriteId, isAuto = false, detectAccounts = true }) {
  const state = await loadState();
  const effectiveScope = scope === 'all' ? 'all' : state.settings.scope || 'google';
  const allCookies = await getAllCookiesSafe();
  const captured = filterCookiesByScope(allCookies, effectiveScope);
  const status = analyzeGoogleSession(allCookies);

  if (captured.length === 0) {
    return { ok: false, error: 'Не найдено активных cookies. Сначала войдите в аккаунт Google.' };
  }

  let accountsHint = [];
  if (detectAccounts && status.isLoggedIn) {
    accountsHint = await detectGoogleAccountsSafe(1800);
  }

  const now = Date.now();
  const domainCount = new Set(captured.map((c) => normalizeDomain(c.domain))).size;
  const fingerprint = cookiesFingerprint(captured);

  if (isAuto) {
    const idx = state.snapshots.findIndex((s) => s.id === AUTO_SNAPSHOT_ID);
    const prev = idx >= 0 ? state.snapshots[idx] : null;
    if (prev && prev.fingerprint === fingerprint) {
      return { ok: true, unchanged: true, state, status };
    }
    const autoSnap = {
      id: AUTO_SNAPSHOT_ID,
      name: 'Авто-снимок (живая сессия)',
      isAuto: true,
      scope: effectiveScope,
      createdAt: prev ? prev.createdAt : now,
      updatedAt: now,
      cookieCount: captured.length,
      domainCount,
      fingerprint,
      accountsHint: accountsHint.length ? accountsHint : (prev?.accountsHint || []),
      cookies: captured
    };
    if (idx >= 0) state.snapshots[idx] = autoSnap;
    else state.snapshots.unshift(autoSnap);

    state.meta.lastAutoBackupAt = now;
    state.meta.lastAutoBackupFingerprint = fingerprint;
    await saveState(state);
    await updateBadge(status, state);
    return { ok: true, snapshot: autoSnap, state, status };
  }

  const targetId = overwriteId || `snap_${now}_${Math.random().toString(36).slice(2, 6)}`;
  const idx = state.snapshots.findIndex((s) => s.id === targetId);
  const prev = idx >= 0 ? state.snapshots[idx] : null;

  const formattedTime = new Date(now).toLocaleString('ru-RU', {
    day: '2-digit',
    month: '2-digit',
    hour: '2-digit',
    minute: '2-digit'
  });

  const cleanName = (name && String(name).trim()) || (prev ? prev.name : `Google аккаунты (${formattedTime})`);

  const snap = {
    id: targetId,
    name: cleanName,
    isAuto: false,
    scope: effectiveScope,
    createdAt: prev ? prev.createdAt : now,
    updatedAt: now,
    cookieCount: captured.length,
    domainCount,
    fingerprint,
    accountsHint: accountsHint.length ? accountsHint : (prev?.accountsHint || []),
    cookies: captured
  };

  if (idx >= 0) state.snapshots[idx] = snap;
  else state.snapshots.push(snap);

  if (!state.settings.autoSnapshotTargetId) {
    state.settings.autoSnapshotTargetId = AUTO_SNAPSHOT_ID;
  }

  await saveState(state);
  await updateBadge(status, state);

  const warning =
    !status.isLoggedIn && effectiveScope === 'google'
      ? 'Активный вход в Google не обнаружен — сохранены текущие базовые cookies'
      : null;

  return { ok: true, snapshot: snap, warning, state, status };
}

async function runAutoBackup(reason = 'auto') {
  if (isRestoring) return { skipped: 'restoring' };
  if (Date.now() - lastRestoreAtMem < 12000 && reason === 'cookie-change') {
    return { skipped: 'cooldown' };
  }

  const state = await loadState();
  if (!state.settings.autoBackup) return { skipped: 'disabled' };

  const allCookies = await getAllCookiesSafe();
  const status = analyzeGoogleSession(allCookies);
  if (!status.isLoggedIn) {
    return { skipped: 'logged_out' };
  }

  const existingAuto = state.snapshots.find((s) => s.id === AUTO_SNAPSHOT_ID);
  const captured = filterCookiesByScope(allCookies, state.settings.scope || 'google');
  if (
    existingAuto &&
    Array.isArray(existingAuto.cookies) &&
    existingAuto.cookies.length >= 12 &&
    captured.length < Math.floor(existingAuto.cookies.length * 0.35) &&
    !status.hasSID
  ) {
    return { skipped: 'suspicious_drop' };
  }

  return await captureAndSaveSnapshot({
    isAuto: true,
    scope: state.settings.scope || 'google',
    detectAccounts: !existingAuto
  });
}

function scheduleDebouncedAutoBackup() {
  if (autoBackupTimer) clearTimeout(autoBackupTimer);
  autoBackupTimer = setTimeout(() => {
    autoBackupTimer = null;
    runAutoBackup('cookie-change').catch(() => {});
  }, 6000);
}

async function ensureAlarms() {
  try {
    const existing = await chrome.alarms.get(BACKUP_ALARM_NAME);
    if (!existing) {
      chrome.alarms.create(BACKUP_ALARM_NAME, { periodInMinutes: 5 });
    }
  } catch (_) {}
}

async function getBootChecked() {
  if (bootCheckedMem) return true;
  try {
    if (chrome.storage && chrome.storage.session) {
      const s = await chrome.storage.session.get(SESSION_BOOT_KEY);
      if (s && s[SESSION_BOOT_KEY]) {
        bootCheckedMem = true;
        return true;
      }
    }
  } catch (_) {}
  return false;
}

async function setBootChecked() {
  bootCheckedMem = true;
  try {
    if (chrome.storage && chrome.storage.session) {
      await chrome.storage.session.set({ [SESSION_BOOT_KEY]: true });
    }
  } catch (_) {}
}

async function performStartupCheck(trigger) {
  await ensureAlarms();
  const alreadyChecked = await getBootChecked();
  if (alreadyChecked && trigger !== 'onStartup') {
    await refreshBadgeFromBrowser();
    return;
  }
  await setBootChecked();

  const state = await loadState();
  const cookies = await getAllCookiesSafe();
  const status = analyzeGoogleSession(cookies);

  if (state.settings.autoRestore && !status.isLoggedIn) {
    const target = pickAutoRestoreSnapshot(state);
    if (target) {
      await restoreSnapshotInternal(target, {
        reason: 'auto-startup',
        reloadTabs: Boolean(state.settings.reloadTabsOnRestore)
      });

      await new Promise((r) => setTimeout(r, 1500));
      const checkAfter = analyzeGoogleSession(await getAllCookiesSafe());
      if (!checkAfter.isLoggedIn) {
        await restoreSnapshotInternal(target, {
          reason: 'auto-startup-retry',
          reloadTabs: Boolean(state.settings.reloadTabsOnRestore)
        });
      }
      return;
    }
  } else if (status.isLoggedIn && state.settings.autoBackup) {
    await runAutoBackup('startup');
  }

  await refreshBadgeFromBrowser();
}

function ensureStartupCheck(trigger = 'wake') {
  if (!startupCheckPromise) {
    startupCheckPromise = performStartupCheck(trigger).finally(() => {
      startupCheckPromise = null;
    });
  }
  return startupCheckPromise;
}

function parseImportJson(jsonText) {
  const parsed = JSON.parse(String(jsonText || '').trim());
  const now = Date.now();

  if (parsed && typeof parsed === 'object' && !Array.isArray(parsed) && Array.isArray(parsed.snapshots)) {
    const importedSnaps = [];
    for (const s of parsed.snapshots) {
      if (!s || !Array.isArray(s.cookies) || s.cookies.length === 0) continue;
      const cookies = dedupeCookies(s.cookies);
      if (!cookies.length) continue;
      importedSnaps.push({
        id: s.id === AUTO_SNAPSHOT_ID ? AUTO_SNAPSHOT_ID : `snap_${now}_${Math.random().toString(36).slice(2, 6)}`,
        name: String(s.name || 'Импортированный снимок'),
        isAuto: s.id === AUTO_SNAPSHOT_ID || Boolean(s.isAuto),
        scope: s.scope === 'all' ? 'all' : 'google',
        createdAt: typeof s.createdAt === 'number' ? s.createdAt : now,
        updatedAt: typeof s.updatedAt === 'number' ? s.updatedAt : now,
        cookieCount: cookies.length,
        domainCount: new Set(cookies.map((c) => normalizeDomain(c.domain))).size,
        fingerprint: cookiesFingerprint(cookies),
        accountsHint: Array.isArray(s.accountsHint) ? s.accountsHint : [],
        cookies
      });
    }
    if (!importedSnaps.length) {
      throw new Error('В снимках из файла нет корректных cookies.');
    }
    return importedSnaps;
  }

  const cookieArray = Array.isArray(parsed)
    ? parsed
    : parsed && Array.isArray(parsed.cookies)
    ? parsed.cookies
    : null;

  if (!cookieArray || cookieArray.length === 0) {
    throw new Error('Файл не содержит списка cookies или снимков.');
  }

  const cookies = dedupeCookies(cookieArray);
  if (!cookies.length) {
    throw new Error('Не найдено корректных cookies в файле.');
  }

  const hasNonGoogle = cookies.some((c) => !isGoogleDomain(c.domain));
  return [
    {
      id: `snap_${now}_${Math.random().toString(36).slice(2, 6)}`,
      name: String((parsed && parsed.name) || `Импорт (${new Date(now).toLocaleDateString('ru-RU')})`),
      isAuto: false,
      scope: hasNonGoogle ? 'all' : 'google',
      createdAt: now,
      updatedAt: now,
      cookieCount: cookies.length,
      domainCount: new Set(cookies.map((c) => normalizeDomain(c.domain))).size,
      fingerprint: cookiesFingerprint(cookies),
      accountsHint: [],
      cookies
    }
  ];
}

chrome.runtime.onInstalled.addListener(() => {
  (async () => {
    const state = await loadState();
    await saveState(state);
    await ensureAlarms();
    const cookies = await getAllCookiesSafe();
    const status = analyzeGoogleSession(cookies);
    if (status.isLoggedIn && state.settings.autoBackup) {
      await runAutoBackup('onInstalled');
    } else {
      await updateBadge(status, state);
    }
  })().catch(() => {});
});

chrome.runtime.onStartup.addListener(() => {
  ensureStartupCheck('onStartup').catch(() => {});
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === BACKUP_ALARM_NAME) {
    runAutoBackup('alarm').catch(() => {});
  }
});

chrome.cookies.onChanged.addListener((changeInfo) => {
  if (isRestoring) return;
  if (Date.now() - lastRestoreAtMem < 12000) return;
  const c = changeInfo && changeInfo.cookie;
  if (!c) return;
  if (isGoogleDomain(c.domain)) {
    scheduleDebouncedAutoBackup();
  }
});

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  (async () => {
    const type = msg && msg.type;
    const payload = (msg && msg.payload) || {};

    if (type === 'GK_PING') {
      return { ok: true };
    }

    if (type === 'GET_STATUS') {
      const [cookies, state] = await Promise.all([getAllCookiesSafe(), loadState()]);
      const status = analyzeGoogleSession(cookies);
      await updateBadge(status, state);
      const compactSnapshots = state.snapshots.map((s) => ({
        id: s.id,
        name: s.name,
        isAuto: Boolean(s.isAuto),
        scope: s.scope || 'google',
        createdAt: s.createdAt,
        updatedAt: s.updatedAt,
        cookieCount: s.cookieCount || (s.cookies ? s.cookies.length : 0),
        domainCount: s.domainCount || 0,
        accountsHint: Array.isArray(s.accountsHint) ? s.accountsHint : []
      }));
      return {
        ok: true,
        status,
        settings: state.settings,
        meta: state.meta,
        snapshots: compactSnapshots
      };
    }

    if (type === 'DETECT_ACCOUNTS') {
      const accounts = await detectGoogleAccountsSafe(2500);
      return { ok: true, accounts };
    }

    if (type === 'SAVE_SNAPSHOT') {
      const res = await captureAndSaveSnapshot({
        name: payload.name,
        scope: payload.scope,
        overwriteId: payload.overwriteId,
        isAuto: false,
        detectAccounts: true
      });
      if (res.ok && payload.pinAsAuto && res.snapshot) {
        const state = await loadState();
        state.settings.autoSnapshotTargetId = res.snapshot.id;
        await saveState(state);
      }
      return res;
    }

    if (type === 'RESTORE_SNAPSHOT') {
      const state = await loadState();
      const target = payload.id
        ? state.snapshots.find((s) => s.id === payload.id)
        : pickAutoRestoreSnapshot(state);
      if (!target) {
        return { ok: false, error: 'Нет сохранённого снимка. Сначала нажмите «Сохранить вход».' };
      }
      return await restoreSnapshotInternal(target, {
        reason: 'manual',
        reloadTabs: Boolean(state.settings.reloadTabsOnRestore)
      });
    }

    if (type === 'DELETE_SNAPSHOT') {
      const state = await loadState();
      state.snapshots = state.snapshots.filter((s) => s.id !== payload.id);
      if (state.settings.autoSnapshotTargetId === payload.id) {
        state.settings.autoSnapshotTargetId = AUTO_SNAPSHOT_ID;
      }
      await saveState(state);
      await refreshBadgeFromBrowser();
      return { ok: true };
    }

    if (type === 'SET_AUTO_TARGET') {
      const state = await loadState();
      state.settings.autoSnapshotTargetId = payload.id || AUTO_SNAPSHOT_ID;
      await saveState(state);
      return { ok: true };
    }

    if (type === 'UPDATE_SETTINGS') {
      const state = await loadState();
      state.settings = { ...state.settings, ...(payload.patch || {}) };
      await saveState(state);
      if (state.settings.autoBackup) {
        runAutoBackup('setting-change').catch(() => {});
      }
      return { ok: true, settings: state.settings };
    }

    if (type === 'EXPORT_DATA') {
      const state = await loadState();
      const mode = payload.mode || 'all_snapshots';
      if (mode === 'single_snapshot' && payload.snapshotId) {
        const snap = state.snapshots.find((s) => s.id === payload.snapshotId);
        if (!snap) return { ok: false, error: 'Снимок не найден' };
        return {
          ok: true,
          filename: `google-keeper-${snap.id}.json`,
          data: {
            format: 'google-keeper-winpe-v1',
            exportedAt: new Date().toISOString(),
            snapshots: [snap]
          }
        };
      }
      if (mode === 'live_cookies') {
        const cookies = filterCookiesByScope(await getAllCookiesSafe(), state.settings.scope || 'google');
        return {
          ok: true,
          filename: `google-cookies-live-${new Date().toISOString().slice(0, 10)}.json`,
          data: {
            format: 'google-keeper-winpe-v1',
            exportedAt: new Date().toISOString(),
            snapshots: [
              {
                id: `export_${Date.now()}`,
                name: 'Текущая сессия',
                isAuto: false,
                scope: state.settings.scope || 'google',
                createdAt: Date.now(),
                updatedAt: Date.now(),
                cookieCount: cookies.length,
                domainCount: new Set(cookies.map((c) => normalizeDomain(c.domain))).size,
                cookies
              }
            ]
          }
        };
      }
      return {
        ok: true,
        filename: `google-keeper-backup-${new Date().toISOString().slice(0, 10)}.json`,
        data: {
          format: 'google-keeper-winpe-v1',
          exportedAt: new Date().toISOString(),
          snapshots: state.snapshots
        }
      };
    }

    if (type === 'IMPORT_DATA') {
      const imported = parseImportJson(payload.jsonText);
      const state = await loadState();
      for (const imp of imported) {
        if (imp.id === AUTO_SNAPSHOT_ID) {
          const idx = state.snapshots.findIndex((s) => s.id === AUTO_SNAPSHOT_ID);
          if (idx >= 0) state.snapshots[idx] = imp;
          else state.snapshots.unshift(imp);
        } else {
          state.snapshots.push(imp);
        }
      }
      await saveState(state);

      let restoreResult = null;
      if (payload.autoRestoreNow && imported[0]) {
        restoreResult = await restoreSnapshotInternal(imported[0], {
          reason: 'import',
          reloadTabs: Boolean(state.settings.reloadTabsOnRestore)
        });
      } else {
        await refreshBadgeFromBrowser();
      }
      return { ok: true, importedCount: imported.length, restoreResult };
    }

    if (type === 'CLEAR_GOOGLE_COOKIES') {
      const existing = await getAllCookiesSafe();
      const googleCookies = existing.filter((c) => isGoogleDomain(c.domain));
      for (let i = 0; i < googleCookies.length; i += 25) {
        await Promise.all(googleCookies.slice(i, i + 25).map((c) => removeCookieSafe(c)));
      }
      await refreshBadgeFromBrowser();
      return { ok: true, removed: googleCookies.length };
    }

    if (type === 'OPEN_URL') {
      if (payload.url && /^https?:\/\//i.test(payload.url)) {
        await chrome.tabs.create({ url: payload.url });
      }
      return { ok: true };
    }

    return { ok: false, error: 'Неизвестная команда' };
  })()
    .then((res) => sendResponse(res))
    .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));

  return true;
});

ensureStartupCheck('wake').catch(() => {});
