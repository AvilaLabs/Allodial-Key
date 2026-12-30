// The whole extension: it runs while its window is open, which a click on the button or the shortcut does, and at no
// other time.  The address comes from the browser.  The helper decides what belongs to it, and gives one password.
const HELPER = 'org.avilalabs.allodial_key'
const ON_DEVICE = {
  unlock: () => ['Unlock the device', 'Enter the PIN on it.'],
  password: site => ['Look at the device', `It shows ${site}. Approve it there.`],
  site: site => ['Look at the device', `It shows ${site}. Approve it there.`],
  earlier: () => ['Look at the device', 'This needs an earlier everyday key. Approve it there.'],
}

const main = document.getElementById('page')
const element = (tag, text = '', set = {}) => Object.assign(document.createElement(tag), { textContent: text }, set)
const button = (text, act, soft = '') => element('button', text, { type: 'button', className: soft, onclick: () => {
  main.querySelectorAll('button').forEach(b => { b.disabled = true })      // one thing at a time
  run(act)
} })

function show(title, ...parts) {
  main.replaceChildren(element('h1', title), ...parts.map(p => typeof p === 'string' ? element('p', p) : p))
  main.querySelector('button, input')?.focus()
}
const fail = (text, title = 'Nothing was filled in') => show(title, element('p', text, { className: 'error' }))

// -- the helper

let port, waiting
function ask(message, site = '') {
  if (!port) {
    port = chrome.runtime.connectNative(HELPER)
    port.onMessage.addListener(m => {
      if (m.is === 'device') show(...ON_DEVICE[m.phase](waiting.site))
      else if (m.is === 'error') waiting.no(new Error(m.text))
      else waiting.yes(m)
    })
    port.onDisconnect.addListener(p => {
      const why = (p.error ?? chrome.runtime.lastError)?.message ?? ''
      port = undefined
      waiting?.no(new Error(/not found|no such|forbidden/i.test(why)
        ? 'This browser is not connected to the app yet. Run the install command once, then try again.'
        : 'The helper on this computer has stopped. Try again, or run the install command once more.'))
    })
  }
  return new Promise((yes, no) => {
    waiting = { yes, no, site }
    port.postMessage(message)
  })
}

// -- the page

async function inPage(target, func, ...args) {
  const [out] = await chrome.scripting.executeScript({ target, func, args })
  if (!out?.result) throw new Error('This page cannot be read. Load it again, then try again.')
  return out
}

async function start() {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  let url
  try { url = new URL(tab.url) } catch { /* a page the browser keeps to itself */ }
  const local = url && ['localhost', '127.0.0.1'].includes(url.hostname)
  if (local && url.pathname === '/authorize') {
    return show('Go back one page', 'This link leads to the app, and some browsers do not let it. Go back to the site, ' +
      'and open this there instead of following the link.')
  }
  if (!url || !(url.protocol === 'https:' || (url.protocol === 'http:' && local))) {
    return show('Nothing to do here', 'Keys and passwords are used only at an https address.')
  }
  const address = url.origin
  let links
  try { links = await read(tab, address, origin => allodialKey.links(origin)) } catch { links = {} }
  if (links.signin || links.signup || links.contact) return withKey(tab, links)
  return withPassword(tab, address)
}

async function read(tab, address, func) {
  const top = { tabId: tab.id, frameIds: [0] }
  await chrome.scripting.executeScript({ target: top, files: ['page.js'] })
  const page = await inPage(top, func, address)
  // From here on only this document, where the browser can hold to that: not one that takes its place meanwhile
  const target = { tabId: tab.id, ...(page.documentId ? { documentIds: [page.documentId] } : { frameIds: [0] }) }
  return { ...page.result, address, target }
}

async function withPassword(tab, address) {
  const { accounts, name } = await ask({ ask: 'look', address })
  if (!accounts.length) return offer(address, name)
  let at
  try {
    at = await read(tab, address, origin => allodialKey.look(origin))
  } catch {
    return fail('This page cannot be read. Load it again, then try again.')
  }
  if (accounts.length === 1) return choose(at, accounts[0])
  show('Which account?', list(accounts.map(a =>
    button(a.login || 'No name', () => choose(at, a), 'soft')), accounts))
}

function list(buttons, accounts = []) {
  const box = element('div', '', { className: 'choices' })
  box.append(...buttons)
  accounts.forEach((a, i) => { if (a.changing) buttons[i].append(element('small', 'being changed')) })
  return box
}

// -- signing in with the key

function withKey(tab, at) {
  const site = new URL(at.address).host
  const address = at.contact?.address
  const buttons = []
  if (at.signin) buttons.push(button('Sign in with the key', () => sign(at, at.signin.link, site)))
  if (at.signup) buttons.push(button('Register the key', () => sign(at, at.signup.link, site), at.signin ? 'soft' : ''))
  if (at.contact) {
    buttons.push(button(address === 'none' ? 'Take back the address' : `Give it the address ${address}`,
      () => sign(at, at.contact.link, site), buttons.length ? 'soft' : ''))
  }
  buttons.push(button('Use a password', () => withPassword(tab, at.address), 'soft'))
  show('Use your key here?', element('p', site, { className: 'address' }), ...(at.signin ? []
    : ['The device has to approve it too.']), list(buttons))
}

async function sign(at, link, site) {
  const failed = text => fail(text, 'Nothing was sent')
  let out
  try {
    out = await ask({ ask: 'sign', address: at.address, link }, site)
    out = (await inPage(at.target, (origin, url, body) => allodialKey.send(origin, url, body), at.address, out.url,
                        out.body)).result
  } catch (e) {
    return failed(out?.is === 'signed' ? 'The page changed meanwhile. Try again.' : e.message)
  }
  if (out.is !== 'sent') return failed('The page changed meanwhile. Try again.')
  show('Answer sent', site)
  setTimeout(() => window.close(), 1500)
}

// -- filling

function choose(at, account) {
  if (at.kind === 'moved') {
    return fail('This page has just changed, or its site keeps it apart from the others. Try again.')
  }
  if (at.kind === 'none') {
    return show('No sign-in field here', at.frames
      ? 'This page shows another page inside it. Nothing is filled in there. If that is the sign-in, open it in a ' +
        'tab of its own.'
      : `${account.site} is in the list. Open its sign-in page, then try again.`)
  }
  if (at.kind === 'name') {
    return account.signs_in ? fill(at, account, {})
      : show('Type the name first', `This page asks for a name, and the list has none for ${account.site}. Try again ` +
          'when it asks for the password.')
  }
  if (!account.changing) return fill(at, account, { password: 'now' })
  const title = `The password of ${account.site} is being changed`
  if (at.kind === 'change') {
    return show(title, 'Both are filled in, each in its own field. Say in the app when the site has the new one.',
      list([button('Fill in the old and the new one', () => fill(at, account, { old: 'before', password: 'now' }))]))
  }
  show(title, 'Which one does this page want?', list([
    button('The old one', () => fill(at, account, { password: 'before' }), 'soft'),
    button('The new one', () => fill(at, account, { password: 'now' }), 'soft')]))
}

async function fill(at, account, wanted) {
  const values = { login: account.signs_in }
  for (const [field, which] of Object.entries(wanted)) {
    const out = await ask({ ask: 'password', address: at.address, id: account.id, which }, account.site)
    values[field] = out.password
  }
  let out
  try {
    out = (await inPage(at.target, (origin, v) => allodialKey.fill(origin, v), at.address, values)).result
  } catch {
    out = { is: 'moved' }
  }
  if (out.is === 'moved') return fail('The page changed meanwhile. Try again.')
  if (out.is === 'gone') {
    return fail('The page changed its fields meanwhile. Look at them before you go on.', 'Not all of it was filled in')
  }
  if (out.is === 'short') {
    return fail(`This field takes no more than ${out.most} characters. ` + (out.most < 16
      ? 'Every kind of password here is longer.' : 'In the app, choose The site refuses it, and pick a kind of 16.'))
  }
  if (at.kind === 'change' && !wanted.old) {
    return show('Filled in',
      'Only the password the site has now. For a new one, choose Change password in the app first.')
  }
  show('Filled in', at.kind !== 'name' ? account.site
    : 'Only the name. Open this again when the page asks for the password.')
  if (at.kind !== 'name') setTimeout(() => window.close(), 1500)
}

// -- a site that is not in the list

function offer(address, name) {
  const where = element('p', address, { className: 'address' })
  const strange = /(\.|\/)xn--/.test(address)
    ? ['It has letters from outside the English alphabet, written here as xn--.'] : []
  if (!name) return show('Not in the list', where, 'Nothing was filled in. The address is too long for the list.')
  const login = element('input', '', { type: 'text', maxLength: 100, placeholder: 'Signs in as (optional)',
                                       autocomplete: 'off', spellcheck: false })
  login.setAttribute('aria-label', 'The name it signs in with, optional')
  const device = element('input', '', { type: 'checkbox' })
  const label = element('label')
  label.append(device, element('span', 'Make it device only, for a bank and the like'))
  const form = element('form')
  form.append(login, label, element('button', `Add ${name}`))
  form.onsubmit = event => {
    event.preventDefault()
    form.lastChild.disabled = true
    run(async () => {
      await ask({ ask: 'add', address, login: login.value, device: device.checked })
      show(`${name} is in the list`, 'It has a password of its own now, which the site does not know yet. Open the ' +
        'page where the site takes a new one, then open this again.')
    })
  }
  show('Not in the list', where, 'Nothing was filled in. If this looks like a site in the list, it is not that one.',
    ...strange, form)
  main.querySelector('h1').tabIndex = -1
  main.querySelector('h1').focus()      // so that Enter adds nothing by accident
}

async function run(act) {
  try { await act() } catch (e) { fail(e.message) }
}

run(start)
