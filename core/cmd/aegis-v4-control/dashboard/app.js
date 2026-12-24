'use strict';
(() => {
  let token = '';
  const $ = id => document.getElementById(id);
  const message = text => { $('message').textContent = text; };
  const setEnabled = enabled => {
    ['refresh', 'issue', 'refresh-routers', 'discover', 'refresh-compat', 'refresh-audit'].forEach(id => {
      if ($(id)) $(id).disabled = !enabled;
    });
  };
  const pill = (label, cls) => {
    const s = document.createElement('span');
    s.className = 'pill ' + (cls || 'neutral');
    s.textContent = label;
    return s;
  };
  const statusClass = st => {
    if (st === 'FULLY_VALIDATED' || st === 'VERIFIED' || st === 'HEALTHY') return 'ok';
    if (st === 'BLOCKED' || st === 'UNSUPPORTED' || st === 'CONFLICTING' || st === 'DOWN') return 'danger';
    return 'warn';
  };
  async function request(path, options = {}) {
    const headers = {Authorization: 'Bearer ' + token, ...options.headers};
    const res = await fetch(path, {...options, headers, credentials: 'omit', redirect: 'error', cache: 'no-store'});
    if (!res.ok) {
      const txt = await res.text();
      throw new Error(txt || ('Request failed (HTTP ' + res.status + ')'));
    }
    return res.json();
  }

  function renderRouterCard(r) {
    const card = document.createElement('div');
    card.className = 'router-card';
    const fields = (r.identity && r.identity.fields) || {};
    const compat = r.compatibility || {};
    const mfg = (fields.manufacturer && fields.manufacturer.value) || 'Unknown vendor';
    const model = (fields.product_model && fields.product_model.value) || 'Unknown model';
    const rev = (fields.hardware_revision && fields.hardware_revision.value) || 'Unknown rev';
    const fw = ((fields.firmware_name && fields.firmware_name.value) || 'Unknown FW') + ' ' + ((fields.firmware_version && fields.firmware_version.value) || '');

    const head = document.createElement('div');
    head.className = 'heading';
    const title = document.createElement('strong');
    title.textContent = mfg + ' ' + model + ' (' + (r.address || r.id) + ')';
    const badges = document.createElement('div');
    badges.className = 'row';
    const conf = (r.identity && r.identity.overall_confidence) || 'UNKNOWN';
    const st = compat.status || 'DISCOVERABLE';
    badges.append(pill('Confidence: ' + conf, statusClass(conf)), pill('Compat: ' + st, statusClass(st)));
    head.append(title, badges);
    card.append(head);

    const meta = document.createElement('p');
    meta.textContent = 'Hardware rev: ' + rev + ' · Firmware: ' + fw.trim() +
      ' · Evidence level: ' + String(compat.evidence_level || 0) +
      ' · Install eligible: ' + (compat.install_eligible ? 'yes' : 'no') +
      ' · Auto-install: ' + (compat.auto_install_allowed ? 'allowed' : 'disabled');
    card.append(meta);

    if (r.health_assessment) {
      const hp = document.createElement('p');
      hp.textContent = 'Agent health: ' + r.health_assessment.summary_state +
        ' (budget_ok=' + String(r.health_assessment.within_resource_budget) + ')';
      card.append(hp);
    }

    const histCount = Array.isArray(r.discovery_history) ? r.discovery_history.length : 0;
    const instCount = Array.isArray(r.install_history) ? r.install_history.length : 0;
    const histLine = document.createElement('p');
    histLine.textContent = 'Discovery snapshots: ' + histCount + ' · Install/rollback records: ' + instCount;
    card.append(histLine);

    if (Array.isArray(compat.block_reasons) && compat.block_reasons.length) {
      const blk = document.createElement('p');
      blk.textContent = 'Restrictions / Blocks: ' + compat.block_reasons.join('; ');
      card.append(blk);
    }
    const nextAct = document.createElement('p');
    nextAct.textContent = 'Next action: ' + ((r.plan && r.plan.recommendation) || (Array.isArray(compat.reasons) && compat.reasons.join(' ')) || 'Manual verification required');
    card.append(nextAct);

    const actions = document.createElement('div');
    actions.className = 'row';
    const planBtn = document.createElement('button');
    planBtn.className = 'secondary';
    planBtn.textContent = 'Generate / Inspect Plan';
    planBtn.addEventListener('click', async () => {
      try {
        await request('/v4/routers/' + r.id + '/plan', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({})});
        message('Plan evaluated by backend.');
        await refreshRouters();
      } catch (e) { message(e.message); }
    });
    actions.append(planBtn);

    // CRITICAL UI GATE: Never show Install button for unsupported, unverified, blocked, or unauthorized routers.
    if (compat.install_eligible && compat.auto_install_allowed && r.plan && r.plan.decision === 'AUTHORIZED_PLAN_READY') {
      const authWrap = document.createElement('div');
      authWrap.className = 'row';
      const chk = document.createElement('input');
      chk.type = 'checkbox';
      chk.ariaLabel = 'Confirm owner reviewed plan';
      const authBtn = document.createElement('button');
      authBtn.textContent = 'Authorize & Install Plan';
      authBtn.addEventListener('click', async () => {
        if (!chk.checked) { message('Confirm plan review before authorizing install.'); return; }
        try {
          await request('/v4/routers/' + r.id + '/authorize-install', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({plan_digest: r.plan.plan_digest, actor: 'dashboard-owner', confirm: true})
          });
          await request('/v4/routers/' + r.id + '/install', {
            method: 'POST', headers: {'Content-Type': 'application/json'},
            body: JSON.stringify({plan_digest: r.plan.plan_digest, confirm: true})
          });
          message('Install request submitted to backend.');
          await refreshRouters();
        } catch (e) { message(e.message); await refreshRouters(); }
      });
      authWrap.append(chk, authBtn);
      actions.append(authWrap);
    }
    card.append(actions);
    return card;
  }

  async function refreshRouters() {
    try {
      const list = await request('/v4/routers');
      $('routers').replaceChildren();
      if (!Array.isArray(list) || !list.length) {
        const p = document.createElement('p');
        p.textContent = 'No routers discovered yet.';
        $('routers').append(p);
        return;
      }
      list.forEach(r => $('routers').append(renderRouterCard(r)));
    } catch (e) { message(e.message); }
  }

  async function refreshCompat() {
    try {
      const reg = await request('/v4/compatibility/registry');
      $('compat-registry').replaceChildren();
      const devs = (reg && Array.isArray(reg.devices)) ? reg.devices : [];
      if (!devs.length) {
        const p = document.createElement('p');
        p.textContent = 'Registry contains 0 validated router profiles. Automatic installation remains disabled.';
        $('compat-registry').append(p);
        return;
      }
      devs.forEach(d => {
        const p = document.createElement('p');
        p.textContent = d.manufacturer + ' ' + d.model + ' rev ' + d.revision + ' (' + d.firmware + ') — approval: ' + (d.approval_status || 'UNAPPROVED');
        $('compat-registry').append(p);
      });
    } catch (e) { message(e.message); }
  }

  async function refreshAudit() {
    try {
      const evs = await request('/v4/audit');
      $('audit-log').replaceChildren();
      if (!Array.isArray(evs) || !evs.length) {
        const p = document.createElement('p');
        p.textContent = 'No audit events recorded yet.';
        $('audit-log').append(p);
        return;
      }
      evs.slice(-15).reverse().forEach(ev => {
        const p = document.createElement('p');
        p.textContent = '[' + ev.timestamp + '] ' + ev.component + '.' + ev.action + ' -> ' + ev.outcome + (ev.device_id ? (' (' + ev.device_id + ')') : '');
        $('audit-log').append(p);
      });
    } catch (e) { message(e.message); }
  }

  async function refresh() {
    try {
      const entries = await request('/v4/devices');
      if (!Array.isArray(entries)) throw new Error('Unexpected device response');
      $('devices').replaceChildren();
      if (!entries.length) { const p = document.createElement('p'); p.textContent = 'No devices enrolled.'; $('devices').append(p); }
      entries.forEach(d => {
        const row = document.createElement('div'); row.className = 'device';
        const text = document.createElement('div'), title = document.createElement('strong'), detail = document.createElement('p');
        title.textContent = (d.role === 'router' ? 'Home router' : 'Client') + (d.revoked ? ' · revoked' : ' · ' + (d.trust_state || 'enrolled'));
        detail.textContent = String(d.id || 'Unknown ID'); text.append(title, detail); row.append(text);
        if (!d.revoked && /^[0-9a-f]{32}$/.test(d.id)) {
          const revoke = document.createElement('button'); revoke.className = 'secondary'; revoke.textContent = 'Revoke';
          revoke.addEventListener('click', async () => {
            if (!window.confirm('Revoke this device? Status-enabled connections may take time to disconnect.')) return;
            revoke.disabled = true;
            try { await request('/v4/devices/' + d.id + '/revoke', {method: 'POST'}); message('Device revoked in registry.'); await refresh(); }
            catch (e) { message(e.message); revoke.disabled = false; }
          }); row.append(revoke);
        }
        $('devices').append(row);
      });
    } catch (e) { message(e.message); }
  }

  $('unlock').addEventListener('click', async () => {
    const candidate = $('token').value.trim(); $('token').value = '';
    if (!/^[A-Za-z0-9_-]{43}$/.test(candidate)) { message('Enter a valid administrator token.'); return; }
    token = candidate; setEnabled(true); message('Checking credentials…');
    try {
      await request('/v4/devices');
      message('Unlocked. Keep this page private.');
      await Promise.all([refresh(), refreshRouters(), refreshCompat(), refreshAudit()]);
    } catch (e) { token = ''; setEnabled(false); message(e.message); }
  });
  $('lock').addEventListener('click', () => {
    token = ''; setEnabled(false);
    ['devices', 'routers', 'compat-registry', 'audit-log'].forEach(id => $(id).replaceChildren());
    $('enrollment').hidden = true; $('issued').textContent = ''; message('Locked');
  });
  $('refresh').addEventListener('click', refresh);
  $('refresh-routers').addEventListener('click', refreshRouters);
  $('refresh-compat').addEventListener('click', refreshCompat);
  $('refresh-audit').addEventListener('click', refreshAudit);
  $('discover').addEventListener('click', async () => {
    const ip = $('router-ip').value.trim();
    if (!ip) { message('Enter a local private router IP.'); return; }
    try {
      await request('/v4/routers/discover', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({router_ip: ip})});
      message('Router discovery recorded; compatibility evaluated by backend.');
      await Promise.all([refreshRouters(), refreshAudit()]);
    } catch (e) { message(e.message); }
  });
  $('clear').addEventListener('click', () => { $('issued').textContent = ''; $('enrollment').hidden = true; });
  $('issue').addEventListener('click', async () => {
    $('issue').disabled = true;
    try {
      const result = await request('/v4/enrollment', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({role: $('role').value})});
      $('issued').textContent = String(result.token); $('enrollment').hidden = false; message('Enrollment token generated.');
    } catch (e) { message(e.message); } finally { $('issue').disabled = !token; }
  });
})();
