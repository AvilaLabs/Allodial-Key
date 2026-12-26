'use strict';
{
  const $ = (id) => document.getElementById(id);
  // Everything from a message goes in as text, never as markup.
  const el = (tag, props = {}, ...children) => {
    const e = Object.assign(document.createElement(tag), props);
    e.append(...children.filter((c) => c != null));
    return e;
  };
  const icons = { open: 'readable here', held: 'needs the device', off: 'closed' };
  let state = { messages: [], held: [], addresses: {}, watch: { state: 'unset' } };
  let folder = 'inbox', current = null, words = '';

  const call = async (name, body = {}) => {
    let r;
    try {
      r = await fetch('/api/' + name, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
    } catch {
      throw new Error('The program behind this page has stopped. Start inbox.app again.');
    }
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || 'refused');
    return data;
  };
  const alertText = (text) => { $('alert').textContent = text || ''; $('alert').hidden = !text; };
  const run = async (button, name, body) => {
    if (button) button.disabled = true;
    try {
      state = await call(name, body);
      draw();
      return true;
    } catch (e) {
      alertText(e.message);
      return false;
    } finally {
      if (button) button.disabled = false;
    }
  };

  // -- the lists -----------------------------------------------------------------
  const sender = (from) => from.replace(/\s*<[^<>]*>\s*$/, '').replace(/^"(.*)"$/, '$1') || from || '(no sender)';
  const day = (s) => {
    const today = new Date(), pad = (n) => String(n).padStart(2, '0');
    const now = `${today.getFullYear()}-${pad(today.getMonth() + 1)}-${pad(today.getDate())}`;
    return s.startsWith(now) ? s.slice(11) : s.slice(0, 10);
  };
  const shown = () => state.messages.filter((m) => m.trash === (folder === 'trash')
    && (m.from + ' ' + m.subject + ' ' + m.to).toLowerCase().includes(words));

  const draw = () => {
    const kept = state.messages.filter((m) => !m.trash);
    const unread = kept.filter((m) => m.unread).length;
    $('domain').textContent = state.domain || 'Inbox';
    document.title = (unread ? `(${unread}) ` : '') + (state.domain || 'Inbox');
    alertText(state.error && 'Could not reach the inbox: ' + state.error);

    $('folders').replaceChildren(...[['inbox', 'Mail', unread], ['trash', 'Deleted', 0]].map(([id, name, n]) => {
      const b = el('button', { onclick: () => { folder = id; draw(); } }, el('span', { textContent: name }),
        el('span', { textContent: n || '' }));
      b.setAttribute('aria-current', folder === id);
      return b;
    }));
    const names = Object.entries(state.addresses).filter(([, p]) => p !== 'off').sort();
    $('addresses').replaceChildren(...names.map(([name, policy]) => el('li', { className: policy },
      el('button', { onclick: () => askAddress(name, policy) }, el('span', { textContent: name + '@' }),
        el('span', { textContent: icons[policy] })))));
    $('room').textContent = state.quota ? `${Math.ceil(state.used / 1048576)} of ${state.quota / 1048576} MB used` : '';
    const w = state.watch;
    $('watch').className = 'quiet' + (w.state === 'changed' ? ' bad' : '');
    $('watch').textContent = { unset: 'Domain not watched yet', same: 'Domain points where it did',
      changed: 'The domain has changed', unasked: 'Domain could not be checked' }[w.state];

    $('held').replaceChildren(...(folder === 'inbox' ? state.held : []).map((m) => {
      const b = el('button', { textContent: 'Approve on the device' });
      b.onclick = () => waitForDevice(b, 'release', { ids: [m.id] }, `Let in the message from ${m.from}`);
      return el('div', { className: 'waiting' }, el('b', { textContent: `Held: says it is from ${m.from}` }),
        `Came ${m.when}. It can't be read until you approve it. `, b);
    }));
    const list = shown();
    $('list').replaceChildren(...list.map((m) => {
      const b = el('button', { onclick: () => open(m.id), className: m.unread ? 'unread' : '' },
        el('div', { className: 'top' }, el('span', { className: 'who', textContent: sender(m.from), title: m.from }),
          el('time', { textContent: day(m.when) })),
        el('div', { className: 'what', textContent: m.subject || '(no subject)' }));
      b.setAttribute('aria-current', current === m.id);
      return el('li', {}, b);
    }));
    $('empty').hidden = list.length > 0 || (folder === 'inbox' && state.held.length > 0);
    $('empty').textContent = words ? 'Nothing matches.' : folder === 'trash' ? 'Nothing deleted in the last seven days.'
      : names.length ? 'No mail yet.' : 'No addresses yet. Add one to start getting mail.';
    if (current && !state.messages.some((m) => m.id === current)) close();
  };

  // -- the reader ------------------------------------------------------------------
  const close = () => {
    current = null;
    document.body.classList.remove('reading');
    $('reader').replaceChildren(el('p', { className: 'nothing', textContent: 'Choose a message to read it.' }));
  };
  // web addresses in the text become links that show in full where they go
  const linked = (text) => {
    const out = el('pre');
    let at = 0;
    for (const m of text.matchAll(/https?:\/\/[^\s<>"']+[^\s<>"'.,;:!?)\]]/g)) {
      out.append(text.slice(at, m.index), el('a', { href: m[0], textContent: m[0], target: '_blank', rel: 'noopener noreferrer' }));
      at = m.index + m[0].length;
    }
    out.append(text.slice(at));
    return out;
  };
  const open = async (id) => {
    let m;
    try { m = await call('open', { id }); } catch (e) { return alertText(e.message); }
    current = id;
    const row = state.messages.find((x) => x.id === id);
    row.unread = false;
    draw();
    const head = Object.fromEntries(m.headers);
    let formatted = false;
    const show = () => {
      if (formatted) {
        const f = el('iframe', { src: '/page?id=' + id, title: 'The message with its own layout' });
        f.setAttribute('sandbox', '');
        holder.replaceChildren(f);
      } else holder.replaceChildren(linked(m.text || '(no text)'));
      if (toggle) toggle.textContent = formatted ? 'Show as text' : 'Show its layout';
    };
    const holder = el('section', { className: 'message' });
    const toggle = m.page ? el('button', { onclick: () => { formatted = !formatted; show(); } }) : null;
    const act = el('button', { textContent: row.trash ? 'Put back' : 'Delete' });
    act.onclick = async () => { if (await run(act, row.trash ? 'restore' : 'delete', { id })) close(), draw(); };
    $('reader').replaceChildren(
      el('h2', { textContent: head.Subject || '(no subject)' }),
      el('p', { className: 'meta', textContent: `From ${head.From || 'nobody'}, sender not checked` }),
      el('p', { className: 'meta', textContent: `To ${(head['Delivered-To'] || head.To).replace(/[<>]/g, '')}, ${row.when}` }),
      el('div', { className: 'tools' }, el('button', { className: 'back', textContent: 'Back', onclick: () => { close(); draw(); } }),
        toggle, act, ...m.attachments.map((a, n) => el('a', { href: `/attachment?id=${id}&n=${n}`, download: a.name,
          textContent: `${a.name} (${a.size < 1024 ? a.size + ' bytes' : Math.round(a.size / 1024) + ' KB'})` }))),
      holder);
    show();
    document.body.classList.add('reading');
    $('reader').scrollTop = 0;
  };

  // -- what needs the owner ------------------------------------------------------------
  const ask = $('ask');
  const waitForDevice = async (button, name, body, what) => {
    ask.replaceChildren(el('h2', { textContent: what }), el('p', { textContent: state.software
      ? 'Signing with the test key on this computer.' : 'Look at the device. Check that it shows the same, step through every page, and accept.' }));
    ask.oncancel = (e) => e.preventDefault();
    if (!ask.open) ask.showModal();
    const ok = await run(button, name, body);
    ask.oncancel = null;
    if (ok) return ask.close();
    const why = $('alert').textContent;
    ask.replaceChildren(el('h2', { textContent: 'Not done' }), el('p', { textContent: why }),
      el('div', { className: 'row' }, el('button', { textContent: 'Close', onclick: () => ask.close() })));
  };
  const askAddress = (name, policy) => {
    const input = el('input', { value: name || '', placeholder: 'keys', autocomplete: 'off', spellcheck: false, readOnly: !!name });
    const choice = (value, title, text) => el('label', { className: 'choice' },
      el('input', { type: 'radio', name: 'policy', value, checked: value === (policy || 'held') }), title, el('small', { textContent: text }));
    const set = (value) => {
      const n = input.value.trim().toLowerCase();
      if (!/^[a-z0-9]([a-z0-9._-]{0,30}[a-z0-9])?$/.test(n)) return input.focus();
      waitForDevice(null, 'address', { name: n, policy: value }, `${n}@${state.domain}, ${icons[value]}`);
    };
    ask.replaceChildren(el('h2', { textContent: name ? `${name}@${state.domain}` : 'Add an address' }),
      name ? '' : el('label', {}, `The part before @${state.domain}`, input),
      choice('held', 'Needs the device', 'For accounts that matter. Each message waits until you approve it.'),
      choice('open', 'Readable here', 'For everyday mail. This computer reads it at once.'),
      el('div', { className: 'row' }, el('button', { textContent: 'Cancel', onclick: () => ask.close() }),
        name ? el('button', { textContent: 'Close this address', onclick: () => set('off') }) : null,
        el('button', { className: 'main', textContent: 'Approve on the device', onclick: () => set(ask.querySelector(':checked').value) })));
    ask.showModal();
    if (!name) input.focus();
  };
  const askWatch = () => {
    const w = state.watch, unset = w.state === 'unset';
    const lines = w.state === 'same' || unset ? Object.entries(w.records || {}).map(([k, v]) => `${k}: ${v.join(', ') || 'nothing'}`) : w.changes;
    ask.replaceChildren(el('h2', { textContent: $('watch').textContent }),
      el('p', { textContent: unset ? 'Whoever controls the domain gets its mail. This computer can remember where it points now and tell you if that changes.'
        : w.state === 'changed' ? 'If you did not do this, someone else may be getting your mail. Check the account the domain is held at.'
        : w.state === 'unasked' ? 'The resolvers could not be reached, so it is not known.' : 'It is checked every hour.' }),
      ...lines.map((t) => el('p', { textContent: t })));
    const keep = el('button', { textContent: unset ? 'Remember where it points' : 'This was me, keep the new ones', className: 'main' });
    keep.onclick = async () => { if (await run(keep, 'watch', { accept: true })) askWatch(); else ask.close(); };
    ask.append(el('div', { className: 'row' }, el('button', { textContent: 'Close', onclick: () => ask.close() }),
      unset || w.state === 'changed' ? keep : null));
    if (!ask.open) ask.showModal();
  };

  $('add').onclick = () => askAddress();
  $('watch').onclick = askWatch;
  $('fetch').onclick = (e) => run(e.currentTarget, 'fetch');
  $('search').oninput = (e) => { words = e.target.value.trim().toLowerCase(); draw(); };
  close();
  run(null, 'state');
  setInterval(() => { if (!ask.open) run(null, 'state'); }, 15000);
}
