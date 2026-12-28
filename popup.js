'use strict';

const $ = (id) => document.getElementById(id);

let currentState = null;
let detectedAccounts = [];
let toastTimer = null;

function hasExtensionRuntime() {
  return typeof chrome !== 'undefined' && chrome.runtime && typeof chrome.runtime.sendMessage === 'function';
}

function sendMsg(type, payload = {}) {
  return new Promise((resolve) => {
    if (!hasExtensionRuntime()) {
      resolve({ ok: false, error: 'Превью в браузере (вне контекста расширения)' });
      return;
    }
    try {
      chrome.runtime.sendMessage({ type, payload }, (resp) => {
        if (chrome.runtime.lastError) {
          resolve({ ok: false, error: chrome.runtime.lastError.message });
          return;
        }
        resolve(resp || { ok: false, error: 'Пустой ответ от background' });
      });
    } catch (err) {
      resolve({ ok: false, error: String(err?.message || err) });
    }
  });
}

function showToast(text, kind = 'info') {
  const el = $('toast');
  el.textContent = text;
  el.className = `toast ${kind}`;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.className = 'toast hidden';
  }, 4500);
}

function formatTime(ts) {
  if (!ts) return '—';
  try {
    return new Date(ts).toLocaleString('ru-RU', {
      day: '2-digit',
      month: '2-digit',
      hour: '2-digit',
      minute: '2-digit'
    });
  } catch (_) {
    return '—';
  }
}

function renderStatus(data) {
  const status = data.status || {};
  const meta = data.meta || {};
  const card = $('statusCard');
  const ind = $('statusIndicator');
  const title = $('statusTitle');
  const metaEl = $('statusMeta');
  const chipsEl = $('accountsChips');
  const noteEl = $('lastRestoreNote');

  card.classList.remove('logged-in', 'logged-out');
  ind.classList.remove('online', 'offline');

  if (status.isLoggedIn) {
    card.classList.add('logged-in');
    ind.classList.add('online');
    title.textContent = 'Вход в Google активен';
    metaEl.textContent = `Google cookies: ${status.googleCookieCount || 0} · доменов: ${status.domainCount || 0}`;
  } else {
    card.classList.add('logged-out');
    ind.classList.add('offline');
    title.textContent = 'Аккаунт Google не активен (сброшен)';
    metaEl.textContent =
      data.snapshots && data.snapshots.length
        ? 'Нажмите «Восстановить», чтобы сразу вернуться в аккаунт'
        : 'Войдите в Google в браузере и нажмите «Сохранить вход»';
  }

  chipsEl.innerHTML = '';
  const shownEmails = new Set();
  for (const acc of detectedAccounts) {
    if (!acc.email || shownEmails.has(acc.email)) continue;
    shownEmails.add(acc.email);
    const chip = document.createElement('span');
    chip.className = 'acct-chip';
    chip.textContent = acc.name ? `${acc.name} (${acc.email})` : acc.email;
    chipsEl.appendChild(chip);
  }

  if (meta.lastRestoreAt && meta.lastRestoreResult) {
    const r = meta.lastRestoreResult;
    const reasonText = meta.lastRestoreReason && meta.lastRestoreReason.startsWith('auto')
      ? 'Авто-вход'
      : 'Восстановление';
    noteEl.textContent = `${reasonText}: ${formatTime(meta.lastRestoreAt)} · загружено ${r.restored} cookies (${r.snapshotName})`;
    noteEl.classList.remove('hidden');
  } else {
    noteEl.classList.add('hidden');
  }
}

function renderSettings(settings) {
  $('chkAutoRestore').checked = Boolean(settings.autoRestore);
  $('chkAutoBackup').checked = Boolean(settings.autoBackup);
  $('chkReloadTabs').checked = Boolean(settings.reloadTabsOnRestore);
  if (settings.scope === 'all') {
    $('scopeAll').checked = true;
  } else {
    $('scopeGoogle').checked = true;
  }
}

function renderSnapshots(snapshots, settings) {
  const listEl = $('snapshotsList');
  const countEl = $('snapshotsCount');
  countEl.textContent = String(snapshots.length);
  listEl.innerHTML = '';

  if (!snapshots.length) {
    const empty = document.createElement('div');
    empty.className = 'empty-box';
    empty.textContent = 'Пока нет сохранённых снимков. Войдите в Google и нажмите «Сохранить вход».';
    listEl.appendChild(empty);
    return;
  }

  const targetId = settings.autoSnapshotTargetId || 'auto';
  const sorted = snapshots.slice().sort((a, b) => {
    if (a.isAuto && !b.isAuto) return -1;
    if (!a.isAuto && b.isAuto) return 1;
    return (b.updatedAt || 0) - (a.updatedAt || 0);
  });

  for (const snap of sorted) {
    const isTarget = snap.id === targetId || (snapshots.length === 1 && !snapshots.some((s) => s.id === targetId));
    const item = document.createElement('div');
    item.className = 'snap-item' + (isTarget ? ' is-target' : '');

    const top = document.createElement('div');
    top.className = 'snap-top';

    const nameEl = document.createElement('div');
    nameEl.className = 'snap-name';
    nameEl.textContent = snap.name || 'Снимок';
    nameEl.title = snap.name || '';

    const badges = document.createElement('div');
    badges.className = 'snap-badges';

    if (snap.isAuto) {
      const b = document.createElement('span');
      b.className = 'mini-badge auto';
      b.textContent = 'Авто';
      badges.appendChild(b);
    }
    if (isTarget) {
      const b = document.createElement('span');
      b.className = 'mini-badge target';
      b.textContent = 'Для авто-входа';
      badges.appendChild(b);
    }

    top.appendChild(nameEl);
    top.appendChild(badges);

    const hintEmails = Array.isArray(snap.accountsHint)
      ? snap.accountsHint.map((a) => a.email).filter(Boolean).join(', ')
      : '';

    const sub = document.createElement('div');
    sub.className = 'snap-sub';
    const scopeLabel = snap.scope === 'all' ? 'Все сайты' : 'Google';
    sub.textContent =
      `Обновлён: ${formatTime(snap.updatedAt)} · ${snap.cookieCount} cookies (${scopeLabel})` +
      (hintEmails ? ` · ${hintEmails}` : '');

    const actions = document.createElement('div');
    actions.className = 'snap-actions';

    const btnLogin = document.createElement('button');
    btnLogin.className = 'act-btn login';
    btnLogin.textContent = '⚡ Войти';
    btnLogin.addEventListener('click', () => restoreById(snap.id));
    actions.appendChild(btnLogin);

    if (!isTarget) {
      const btnPin = document.createElement('button');
      btnPin.className = 'act-btn';
      btnPin.textContent = '★ Для авто-входа';
      btnPin.addEventListener('click', async () => {
        const res = await sendMsg('SET_AUTO_TARGET', { id: snap.id });
        if (res.ok) {
          showToast(`Для авто-входа выбран: ${snap.name}`, 'ok');
          await refreshUI(false);
        }
      });
      actions.appendChild(btnPin);
    }

    if (!snap.isAuto) {
      const btnUpd = document.createElement('button');
      btnUpd.className = 'act-btn';
      btnUpd.textContent = '↻ Обновить';
      btnUpd.title = 'Перезаписать текущими cookies';
      btnUpd.addEventListener('click', async () => {
        const res = await sendMsg('SAVE_SNAPSHOT', { overwriteId: snap.id, name: snap.name });
        if (res.ok) {
          showToast(res.warning || `Снимок «${snap.name}» обновлён`, res.warning ? 'info' : 'ok');
          await refreshUI(false);
        } else {
          showToast(res.error || 'Ошибка обновления', 'err');
        }
      });
      actions.appendChild(btnUpd);
    }

    const btnExp = document.createElement('button');
    btnExp.className = 'act-btn';
    btnExp.textContent = '📥 JSON';
    btnExp.addEventListener('click', async () => {
      const res = await sendMsg('EXPORT_DATA', { mode: 'single_snapshot', snapshotId: snap.id });
      if (res.ok) {
        downloadJson(res.filename, res.data);
        showToast('Файл снимка сохранён', 'ok');
      } else {
        showToast(res.error || 'Ошибка экспорта', 'err');
      }
    });
    actions.appendChild(btnExp);

    const btnDel = document.createElement('button');
    btnDel.className = 'act-btn del';
    btnDel.textContent = '🗑';
    btnDel.title = 'Удалить снимок';
    btnDel.addEventListener('click', async () => {
      const res = await sendMsg('DELETE_SNAPSHOT', { id: snap.id });
      if (res.ok) {
        showToast('Снимок удалён', 'info');
        await refreshUI(false);
      }
    });
    actions.appendChild(btnDel);

    item.appendChild(top);
    item.appendChild(sub);
    item.appendChild(actions);
    listEl.appendChild(item);
  }
}

async function refreshUI(alsoDetectAccounts = false) {
  const res = await sendMsg('GET_STATUS');
  if (!res.ok) {
    $('statusTitle').textContent = 'Откройте как расширение Chrome';
    $('statusMeta').textContent = res.error || 'Нет связи с фоновым сервисом';
    return;
  }
  currentState = res;
  renderStatus(res);
  renderSettings(res.settings);
  renderSnapshots(res.snapshots, res.settings);

  const hasRestoreTarget = res.snapshots && res.snapshots.length > 0;
  $('btnRestoreNow').disabled = !hasRestoreTarget;

  if (alsoDetectAccounts && res.status && res.status.isLoggedIn) {
    const det = await sendMsg('DETECT_ACCOUNTS');
    if (det.ok && Array.isArray(det.accounts)) {
      detectedAccounts = det.accounts;
      renderStatus(currentState);
    }
  }
}

async function restoreById(id) {
  $('btnRestoreNow').disabled = true;
  const res = await sendMsg('RESTORE_SNAPSHOT', { id });
  if (res.ok) {
    showToast(`Готово! Восстановлено ${res.restored} cookies`, 'ok');
  } else {
    showToast(res.error || 'Не удалось восстановить cookies', 'err');
  }
  await refreshUI(true);
}

function downloadJson(filename, dataObj) {
  const json = JSON.stringify(dataObj, null, 2);
  const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename || 'google-keeper-backup.json';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

const isTabMode = new URLSearchParams(location.search).has('tab');

function activateTab(tabName) {
  const tabs = document.querySelectorAll('.tab');
  tabs.forEach((t) => t.classList.toggle('active', t.dataset.tab === tabName));
  document.querySelectorAll('.tab-panel').forEach((p) => {
    p.classList.toggle('active', p.id === 'tab-' + tabName);
  });
}

function openExtensionTab(hash = '') {
  if (hasExtensionRuntime() && chrome.tabs && chrome.tabs.create) {
    const url = chrome.runtime.getURL('popup.html?tab=1' + hash);
    chrome.tabs.create({ url });
    return;
  }
  window.open(location.pathname + '?tab=1' + hash, '_blank');
}

function setupTabs() {
  if (isTabMode) {
    document.body.classList.add('is-tab');
  }
  const tabs = document.querySelectorAll('.tab');
  tabs.forEach((tab) => {
    tab.addEventListener('click', () => activateTab(tab.dataset.tab));
  });
  const initialHash = (location.hash || '').replace('#', '');
  if (initialHash === 'backup' || initialHash === 'settings' || initialHash === 'main') {
    activateTab(initialHash);
  }
}

function setupEvents() {
  setupTabs();

  $('btnOpenTab').addEventListener('click', () => {
    const activeTab = document.querySelector('.tab.active')?.dataset?.tab || 'main';
    openExtensionTab('#' + activeTab);
  });

  $('btnDetectAccounts').addEventListener('click', async () => {
    showToast('Проверяю активные аккаунты Google...', 'info');
    await refreshUI(true);
  });

  $('btnSaveNow').addEventListener('click', async () => {
    const customName = $('snapshotNameInput').value.trim();
    const res = await sendMsg('SAVE_SNAPSHOT', { name: customName });
    if (res.ok) {
      $('snapshotNameInput').value = '';
      showToast(
        res.warning || `Сохранено (${res.snapshot.cookieCount} cookies)`,
        res.warning ? 'info' : 'ok'
      );
      await refreshUI(true);
    } else {
      showToast(res.error || 'Не удалось сохранить', 'err');
    }
  });

  $('btnRestoreNow').addEventListener('click', async () => {
    await restoreById(null);
  });

  document.querySelectorAll('.chip-link').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await sendMsg('OPEN_URL', { url: btn.dataset.url });
    });
  });

  const bindToggle = (elId, key) => {
    $(elId).addEventListener('change', async (e) => {
      await sendMsg('UPDATE_SETTINGS', { patch: { [key]: e.target.checked } });
      showToast('Настройка сохранена', 'info');
    });
  };
  bindToggle('chkAutoRestore', 'autoRestore');
  bindToggle('chkAutoBackup', 'autoBackup');
  bindToggle('chkReloadTabs', 'reloadTabsOnRestore');

  document.querySelectorAll('input[name="scopeMode"]').forEach((radio) => {
    radio.addEventListener('change', async (e) => {
      if (e.target.checked) {
        await sendMsg('UPDATE_SETTINGS', { patch: { scope: e.target.value } });
        showToast('Режим захвата обновлён', 'info');
      }
    });
  });

  $('btnExportFile').addEventListener('click', async () => {
    const mode = currentState && currentState.snapshots && currentState.snapshots.length ? 'all_snapshots' : 'live_cookies';
    const res = await sendMsg('EXPORT_DATA', { mode });
    if (res.ok) {
      downloadJson(res.filename, res.data);
      showToast('Резервная копия скачана в .json', 'ok');
    } else {
      showToast(res.error || 'Ошибка экспорта', 'err');
    }
  });

  $('btnCopyJson').addEventListener('click', async () => {
    const mode = currentState && currentState.snapshots && currentState.snapshots.length ? 'all_snapshots' : 'live_cookies';
    const res = await sendMsg('EXPORT_DATA', { mode });
    if (!res.ok) {
      showToast(res.error || 'Ошибка экспорта', 'err');
      return;
    }
    const text = JSON.stringify(res.data, null, 2);
    try {
      await navigator.clipboard.writeText(text);
      showToast('JSON скопирован в буфер обмена', 'ok');
    } catch (_) {
      $('jsonPasteBox').value = text;
      $('jsonPasteBox').select();
      showToast('JSON вставлен в поле ниже — скопируйте вручную (Ctrl+C)', 'info');
    }
  });

  $('fileImportInput').addEventListener('click', (e) => {
    if (!isTabMode && hasExtensionRuntime() && chrome.tabs && chrome.tabs.create) {
      e.preventDefault();
      openExtensionTab('#backup');
    }
  });

  $('fileImportInput').addEventListener('change', async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      const autoRestoreNow = $('chkImportAutoRestore').checked;
      const res = await sendMsg('IMPORT_DATA', { jsonText: text, autoRestoreNow });
      if (res.ok) {
        showToast(
          autoRestoreNow
            ? `Импортировано снимков: ${res.importedCount}. Вход восстановлен!`
            : `Импортировано снимков: ${res.importedCount}`,
          'ok'
        );
        await refreshUI(true);
      } else {
        showToast(res.error || 'Ошибка чтения файла', 'err');
      }
    } catch (err) {
      showToast('Некорректный JSON файл: ' + String(err?.message || err), 'err');
    } finally {
      e.target.value = '';
    }
  });

  $('btnImportText').addEventListener('click', async () => {
    const text = $('jsonPasteBox').value.trim();
    if (!text) {
      showToast('Вставьте JSON в текстовое поле', 'err');
      return;
    }
    const autoRestoreNow = $('chkImportAutoRestore').checked;
    const res = await sendMsg('IMPORT_DATA', { jsonText: text, autoRestoreNow });
    if (res.ok) {
      $('jsonPasteBox').value = '';
      showToast(
        autoRestoreNow
          ? `Импортировано снимков: ${res.importedCount}. Вход восстановлен!`
          : `Импортировано снимков: ${res.importedCount}`,
        'ok'
      );
      await refreshUI(true);
    } else {
      showToast(res.error || 'Ошибка импорта JSON', 'err');
    }
  });

  $('btnClearGoogleTest').addEventListener('click', async () => {
    const res = await sendMsg('CLEAR_GOOGLE_COOKIES');
    if (res.ok) {
      detectedAccounts = [];
      showToast(`Сброшено ${res.removed} cookies Google. Теперь нажмите «Восстановить»!`, 'info');
      await refreshUI(false);
    }
  });
}

document.addEventListener('DOMContentLoaded', () => {
  setupEvents();
  refreshUI(true);
});
