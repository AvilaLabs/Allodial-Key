// The window that is there while a page waits for a passkey.  It says what worker.js tells it, and closing it is a no.
const main = document.getElementById('page')
const worker = chrome.runtime.connect({ name: location.hash.slice(1) })
setInterval(() => worker.postMessage({ do: 'here' }), 20000)       // or the browser stops worker.js, and nobody answers the page
const element = (tag, text = '', set = {}) => Object.assign(document.createElement(tag), { textContent: text }, set)
const button = (text, act, soft = '') => element('button', text, { type: 'button', className: soft, onclick: () => {
  main.querySelectorAll('button').forEach(b => { b.disabled = true })
  act()
} })
const tell = (what, more = {}) => () => worker.postMessage({ do: what, ...more })
const other = () => button('Use something else', tell('other'), 'soft')
const done = () => button('Close', () => window.close())

// a page chooses the name of an account, so it is one line that says whose words it is
const short = text => { const all = [...text.replace(/\s+/g, ' ')]; return all.length > 48 ? all.slice(0, 47).join('') + '\u2026' : all.join('') }

function show(title, parts, ...buttons) {
  const box = element('div', '', { className: 'choices' })
  box.append(...buttons)
  main.replaceChildren(element('h1', title), ...parts.map(p => typeof p === 'string' ? element('p', p) : p), box)
  if (others.length) {
    const more = element('div', '', { className: 'choices' })
    more.append(...others.map(o => button(o.site, tell('turn', { id: o.id }), 'soft')))
    main.append(element('p', others.length > 1 ? 'Pages in other tabs ask too' : 'A page in another tab asks too'), more)
  }
  main.querySelector('h1').tabIndex = -1
  main.querySelector('h1').focus()      // so that Enter does nothing by accident
}

const SAYS = {
  wait: () => ['One moment', [], other()],
  device: m => m.phase === 'seed' ? ['Look at the other window', [element('p', m.site, { className: 'address' }),
      'The Allodial Key app asks for the password of your seed there. Never type it into a page or into this window.'], other()]
    : m.phase === 'unlock' ? ['Unlock the device', ['Enter the PIN on it.'], other()]
    : [m.make ? 'Make a passkey?' : 'Sign in?', [element('p', m.site, { className: 'address' }),
      ...(m.login ? ['Account name from the page: ' + short(m.login)] : []), 'The device shows the same name. Approve it there.'], other()],
  // one made without the device is never used by itself, so it can be the only one here
  which: m => [m.accounts.length > 1 ? 'Which account?' : 'Sign in?', [element('p', m.site, { className: 'address' }),
    ...(m.accounts.some(a => a.weak) ? ['For a passkey made without the device, a click here is enough.'] : [])],
    ...m.accounts.map(a => button((short(a.login) || 'No name') + (a.weak ? ' (without the device)' : ''), tell('choose', { id: a.id }), 'soft')), other()],
  none: m => ['No passkey in the list', [element('p', m.site, { className: 'address' }), m.maybe
    ? 'The list on this computer has none of those the site knows. If one was made on another computer, your ' +
      'key still knows it.' : 'There is none here that this site knows.'],
    ...(m.maybe ? [button('Ask my key', tell('sure'))] : []), other()],
  have: m => ['Already there', [element('p', m.site, { className: 'address' }),
    'This account has one of your passkeys. It needs no second one.'], button('Close', tell('have')), other()],
  aside: m => ['Now ask again', ['Go back to the page and choose the passkey there once more. For ' + m.minutes +
    ' minutes the browser answers by itself.'], done()],
  error: m => ['That did not work', [element('p', m.text, { className: 'error' })], done(), other()],
}
let others = []
worker.onMessage.addListener(m => { others = m.others ?? []; if (m.is in SAYS) show(...SAYS[m.is](m)) })
worker.onDisconnect.addListener(() => window.close())
