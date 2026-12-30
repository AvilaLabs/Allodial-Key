'use strict';
{
  const $ = (id) => document.getElementById(id);
  // Everything from a message goes in as text, never as markup.
  const el = (tag, props = {}, ...children) => {
    const e = Object.assign(document.createElement(tag), props);
    e.append(...children.filter((c) => c != null));
    return e;
  };
  const POLICIES = [['held', 'Held for the device'], ['open', 'Read on this computer'], ['off', 'Closed, mail refused']];
  let state = null, words = '', busy = false, shown = '';

  // The key came after the # of the link, which no server sees; it is kept for this tab only, out of the address and
  // the history.
  const found = /^#key=([0-9a-f]{64})$/.exec(location.hash);
  if (found) {
    sessionStorage.setItem('key', found[1]);
    history.replaceState(null, '', '/');
  }

  const call = async (name, body = {}) => {
    let r;
    try {
      r = await fetch('/api/' + name, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Key': sessionStorage.getItem('key') || '' }, body: JSON.stringify(body) });
    } catch {
      throw new Error('The program behind this page has stopped. Start it again with python3 -m inbox.app.');
    }
    if (r.status === 403) throw new Error('Open the inbox again from where it was started: this page has no key for it.');
    const data = await r.json();
    if (!r.ok) throw new Error(data.error || 'refused');
    return data;
  };
  const say = (text) => { $('alert').textContent = text || ''; $('alert').hidden = !text; };
  const run = async (name, body, button) => {
    if (button) button.disabled = true;
    try {
      state = await call(name, body);
      say(state.error && 'Could not reach the inbox: ' + state.error);
      return true;
    } catch (e) {
      say(e.message);
      return false;
    } finally {
      if (button) button.disabled = false;
    }
  };

  // While the device waits, show the very text it shows.
  const asOwner = async (name, body) => {
    if (busy) return false;
    busy = true;
    const text = el('code', { textContent: 'Asking the device' });
    $('device').replaceChildren(state.software ? 'Signing with the test key on this computer' : 'Accept on the device only if it shows this', text);
    $('device').hidden = false;
    const poll = setInterval(async () => {
      try { const s = (await call('state')).showing; if (s) text.textContent = s; } catch { /* the request itself will say */ }
    }, 400);
    const ok = await run(name, body);
    clearInterval(poll);
    $('device').hidden = true;
    busy = false;
    draw(true);
    return ok;
  };

  // -- the list ------------------------------------------------------------------------
  const sender = (from) => from.replace(/\s*<[^<>]*>\s*$/, '').replace(/^"(.*)"$/, '$1') || from || '(no sender)';
  // of a long domain the end is kept, which says whose it is
  const tail = (d) => (d.length > 24 ? '…' + d.slice(-23) : d);
  const day = (when) => {
    const [y, m, d] = when.slice(0, 10).split('-').map(Number), date = new Date(y, m - 1, d), now = new Date();
    const ago = Math.round((new Date(now.getFullYear(), now.getMonth(), now.getDate()) - date) / 864e5);
    return ago === 0 ? 'Today' : ago === 1 ? 'Yesterday' : date.toLocaleDateString('en-GB',
      { weekday: ago < 7 ? 'long' : undefined, day: 'numeric', month: 'long', year: y === now.getFullYear() ? undefined : 'numeric' });
  };
  const mails = (trash, at) => {
    const out = [];
    let last = null;
    for (const m of state.messages) {
      if (m.trash !== trash || !`${m.from} ${m.subject} ${m.to}`.toLowerCase().includes(words)) continue;
      if (day(m.when) !== last) out.push(el('h2', { className: 'day', textContent: last = day(m.when) }));
      const a = el('a', { className: 'mail' + (m.unread ? ' unread' : ''), href: '#/m/' + m.id },
        el('span', { className: 'who', title: m.from }, el('span', { textContent: sender(m.from) }),
          el('small', { textContent: m.proven ? tail(m.proven) : 'not proven', title: m.proven ? 'Really from ' + m.proven : 'Not proven: ' + m.why })),
        el('span', { className: 'what', textContent: m.subject || '(no subject)' }));
      if (at === '/m/' + m.id) a.setAttribute('aria-current', 'page');
      out.push(a);
    }
    return out.length ? out : [el('p', { className: 'none', textContent: words ? 'Nothing matches' : trash ? 'Nothing deleted' : 'No mail yet' })];
  };
  // deleted on the server and not here: perhaps by somebody who did not want it seen
  const gone = () => (!state.gone.length ? [] : [el('p', { textContent: 'These were deleted from another program or computer, and this one doesn’t have them.' }),
    ...state.gone.map((m) => {
      const again = el('button', { className: 'main', textContent: 'Bring back' });
      again.onclick = async () => { if (await run('restore', { id: m.id }, again)) draw(true); };
      return el('div', { className: 'held' }, el('div', {}, `${day(m.when)}, ${m.when.slice(11)}`, el('small', { textContent: size(m.size) })), again);
    })]);
  const back = (to = '#/') => el('a', { className: 'plain back', href: to, textContent: 'Back' });
  const page = (title, ...rest) => el('div', { className: 'page' }, back(), el('h1', { textContent: title }), ...rest);

  const due = () => state.warnings.map(([, text]) => el('p', { className: 'bad', textContent: text }));
  const home = () => {
    const n = state.held.length, unread = state.messages.filter((m) => m.unread && !m.trash).length;
    if (!Object.values(state.addresses).some((p) => p !== 'off')) {
      return el('div', { className: 'home' }, el('h1', { textContent: 'Add an address to start getting mail' }),
        el('p', { className: 'waiting' }, el('a', { className: 'main', href: '#/addresses', textContent: 'Add an address' })));
    }
    return el('div', { className: 'home' },
      el('h1', { textContent: n ? `${n} held for the device` : unread ? `${unread} unread` : 'Nothing new' }),
      n ? el('p', { textContent: 'Where a message comes from is only a claim, unless it is proven.' }) : null,
      n ? el('div', { className: 'waiting' }, ...state.held.map((m) => el('div', { className: 'held' },
        el('div', {}, m.from, el('small', { textContent: `${day(m.when)}, ${m.when.slice(11)}` })),
        el('button', { className: 'main', textContent: 'Release', onclick: () => asOwner('release', { ids: [m.id] }) }))),
        el('button', { className: 'plain', textContent: n > 1 ? `Delete all ${n} unread` : 'Delete it unread', onclick: () => asOwner('discard',
          { last: state.held.map((m) => m.id).sort().pop() }) })) : null,
      state.gone.length ? el('p', {}, el('a', { href: '#/deleted', textContent: `${state.gone.length} deleted from another program or computer` })) : null,
      ...due());
  };

  // -- one message -----------------------------------------------------------------------
  const linked = (text) => {      // web addresses become links that show in full where they go
    // this page is in the ordinary browser: with an inbox kept behind Tor, one click there would tell who reads it
    if (state.private) return el('pre', { textContent: text });
    const out = el('pre');
    let at = 0;
    for (const m of text.matchAll(/https?:\/\/[^\s<>"']+[^\s<>"'.,;:!?)\]]/g)) {
      out.append(text.slice(at, m.index), el('a', { href: m[0], textContent: m[0], target: '_blank', rel: 'noopener noreferrer' }));
      at = m.index + m[0].length;
    }
    out.append(text.slice(at));
    return out;
  };
  const size = (n) => (n < 1024 ? n + ' bytes' : n < 1048576 ? Math.round(n / 1024) + ' KB' : (n / 1048576).toFixed(1) + ' MB');
  const message = async (id) => {
    const m = await call('open', { id }), here = state.messages.find((x) => x.id === id);
    if (!here) throw new Error('This message is no longer here.');
    here.unread = false;
    const head = Object.fromEntries(m.headers), body = el('div', {}, linked(m.text || '(no text)'));
    const from = here.trash ? '#/deleted' : '#/';
    let layout = false;
    const flip = m.page && el('button', { className: 'plain', textContent: 'Show layout', onclick: async () => {
      const src = layout ? '' : (await call('ticket', { kind: 'page', id })).path;
      layout = !layout;
      flip.textContent = layout ? 'Show text' : 'Show layout';
      const frame = el('iframe', { src, title: 'The message with its own layout' });
      frame.setAttribute('sandbox', '');
      body.replaceChildren(layout ? frame : linked(m.text || '(no text)'));
    } });
    const act = el('button', { className: 'plain', textContent: here.trash ? 'Put back' : 'Delete' });
    act.onclick = async () => { if (await run(here.trash ? 'restore' : 'delete', { id }, act)) location.hash = from; };
    return el('article', {}, el('div', { className: 'tools' }, back(from), act, flip || null),
      el('h1', { textContent: head.Subject || '(no subject)' }),
      el('div', { className: 'from' }, head.From || 'No sender',
        el('small', { textContent: here.proven ? `Really from ${here.proven}` : `Not proven: ${here.why}` }), el('small', { textContent:
        `To ${(head['Delivered-To'] || head.To).replace(/[<>]/g, '')}. ${day(here.when)}, ${here.when.slice(11)}` })),
      body,
      m.attachments.length ? el('div', { className: 'files' }, ...m.attachments.map((a, n) => el('a',
        { href: '#/m/' + id, onclick: async (e) => {
          e.preventDefault();
          el('a', { href: (await call('ticket', { kind: 'attachment', id, n })).path, download: a.name }).click();
        } }, a.name, el('small', { textContent: size(a.size) })))) : null);
  };

  // -- the addresses and the domain ----------------------------------------------------------
  const choice = (value, from = POLICIES) => {
    const s = el('select', {}, ...from.map(([v, t]) => el('option', { value: v, textContent: t })));
    s.value = value;
    return s;
  };
  const addresses = () => {
    const rows = Object.entries(state.addresses).sort().map(([name, policy]) => {
      const pick = choice(policy), save = el('button', { className: 'main', textContent: 'Save', hidden: true });
      pick.setAttribute('aria-label', `Mail to ${name}`);
      pick.onchange = () => { save.hidden = pick.value === policy; };
      save.onclick = () => asOwner('address', { name, policy: pick.value });
      return el('div', { className: 'set' }, el('b', { textContent: `${name}@${state.domain}` }), pick, save);
    });
    const name = el('input', { id: 'name', placeholder: 'name', required: true, pattern: '[a-z0-9]([a-z0-9._\\-]{0,30}[a-z0-9])?', autocomplete: 'off',
      autocapitalize: 'none', spellcheck: false, title: 'Lower-case letters, numbers, dots and dashes' });
    name.setAttribute('aria-label', 'New address');
    const pick = choice('held', POLICIES.slice(0, 2));
    pick.setAttribute('aria-label', 'What happens to its mail');
    const form = el('form', {}, name, el('span', { textContent: '@' + state.domain }), pick, el('button', { className: 'main', textContent: 'Add' }));
    form.onsubmit = (e) => { e.preventDefault(); asOwner('address', { name: name.value, policy: pick.value }); };
    return page('Addresses', el('p', { textContent: 'Mail to a held address can’t be read until the device releases it. Use one for accounts that matter.' }), ...rows, form);
  };
  const domain = () => {
    const w = state.watch, unset = w.state === 'unset', changed = w.state === 'changed';
    const keep = el('button', { className: 'main', textContent: unset ? 'Remember these records' : 'I changed it, remember the new records' });
    keep.onclick = async () => { await run('watch', { accept: true }, keep); draw(true); };
    const words = {
      unset: `Whoever controls ${state.domain} can take its mail. This computer can remember where the domain points now and warn if that changes.`,
      same: 'The domain points where it did. It is checked every few hours.',
      changed: 'The domain points somewhere else. If this was not you, someone may be taking your mail. Check the account the domain is held at.',
      unasked: 'The domain could not be checked.' }[w.state];
    const lines = changed || w.state === 'unasked' ? w.changes.map((t) => el('p', { textContent: t }))
      : [el('dl', {}, ...Object.entries(w.records || {}).flatMap(([k, v]) => [el('dt', { textContent: k }), el('dd', { textContent: [].concat(v).join(', ') || 'none' })]))];
    return page(changed ? 'The domain has changed' : 'Domain', ...due(), el('p', { textContent: words, className: changed ? 'bad' : '' }), ...lines,
      unset || changed ? keep : null,
      ...state.notes.map((textContent) => el('p', { textContent })), el('p', { textContent: `${size(state.used)} of ${size(state.quota)} used on the server.` }));
  };

  // -- the page -----------------------------------------------------------------------------
  const draw = async (force) => {
    if (!state) return;
    const at = location.hash.slice(1) || '/', reading = at.startsWith('/m/'), changed = state.watch.state === 'changed';
    const ends = state.warnings[0]?.[0], trouble = changed || ends;
    const waits = state.held.length, unread = state.messages.filter((m) => m.unread && !m.trash).length + waits;
    document.body.dataset.at = at;
    document.body.classList.toggle('waits', waits > 0 || !state.messages.length);
    $('domain').textContent = state.domain;
    document.title = (unread ? `(${unread}) ` : '') + 'Inbox';      // the browser writes titles down
    $('nav').replaceChildren(...[['/', waits ? `Held (${waits})` : 'Held', 'M7 11V8a5 5 0 0 1 10 0v3M5 11h14v9H5z'],
      ['/addresses', 'Addresses', 'M12 15.5a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zm3.5-7V13c0 3 4.5 2.5 4.5-1a8 8 0 1 0-3.2 6.4'],
      ['/domain', changed ? 'Domain has changed' : ends ? (ends === 'domain' ? 'Renew the domain' : 'Renew the certificate') : 'Domain', 'M12 20a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM4 12h16M12 4c5 5 5 11 0 16-5-5-5-11 0-16z'],
      ['/deleted', 'Deleted', 'M5 7h14M10 7V4.5h4V7M7 7l.8 12.5h8.4L17 7']].map(([to, name, d]) => {
      const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg'), path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
      svg.setAttribute('viewBox', '0 0 24 24');
      path.setAttribute('d', d);
      svg.append(path);
      const a = el('a', { href: '#' + to, className: to === '/domain' && trouble ? 'bad' : '' }, svg, name);
      if (to === at) a.setAttribute('aria-current', 'page');
      return a;
    }));
    // a page someone is reading or filling in is not redrawn under them
    if (force || shown !== at || !(reading || at === '/addresses')) {
      const moved = shown !== at;
      shown = at;
      let view;
      try {
        view = reading ? await message(at.slice(3)) : at === '/addresses' ? addresses() : at === '/domain' ? domain()
          : at === '/deleted' ? page('Deleted', el('p', { textContent: 'Deleted mail stays for seven days.' }), ...gone(), ...mails(true, at)) : home();
      } catch (e) {
        view = page('Not here', el('p', { textContent: e.message }));
      }
      if (shown !== at) return;       // moved on meanwhile
      $('main').replaceChildren(view);
      if (moved) $('main').scrollTop = 0, scrollTo(0, 0);
    }
    $('list').replaceChildren(...mails(false, at));
  };

  addEventListener('hashchange', () => draw());
  addEventListener('keydown', (e) => { if (e.key === 'Escape' && shown.startsWith('/m/')) location.hash = '#/'; });
  $('fetch').onclick = async (e) => { await run('fetch', {}, e.currentTarget); draw(); };
  $('search').oninput = (e) => { words = e.target.value.trim().toLowerCase(); $('list').replaceChildren(...mails(false, shown)); };
  const refresh = async () => { if (!busy) { await run('state'); draw(); } };
  refresh();
  setInterval(refresh, 15000);
}
