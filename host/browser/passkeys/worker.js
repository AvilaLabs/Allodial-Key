// Answers for the browser when a page asks for a passkey.  What a page asks goes to the helper, with the address the
// browser names, and the device makes or uses the passkey, or the seed on this computer in a window of the app.  A small window says what to do meanwhile (window.js).
// The page is told no more than the browser would tell it, in the browser's own words, or every site could tell who uses this.
const HELPER = 'org.avilalabs.allodial_key'
const ASIDE = 2         // minutes that the browser answers by itself after "Use something else"
const ES256 = -7
const proxy = chrome.webAuthenticationProxy

const NO = {
  NotAllowedError: 'The operation either timed out or was not allowed. See: ' +
    'https://www.w3.org/TR/webauthn-2/#sctn-privacy-considerations-client.',
  InvalidStateError: 'The user attempted to register an authenticator that contains one of the credentials already ' +
    'registered with the relying party.',
}
const refused = (name = 'NotAllowedError') => ({ error: { name, message: NO[name] } })

let now = null          // the request being answered: { id, make, ask, site, origin, says, helper, view, window, asked, failed, over }
let others = []         // those of pages in other tabs, until the person turns to one of them
const held = new Map()  // request: timer, of those that hear something later

// A page that asks again and again would be in the way of the others.  So after a no it waits before its next window opens,
// longer each time.  One that takes its question back does it for half: many pages do that once, to ask another way.
const noes = new Map()      // site: { times, at }, of the last minutes
const MINUTES = 5
const LONGEST = 8000        // more than this nobody would wait for
// the names that anybody can have a page below, as address.py reads them
const shared = new Set(['co.uk', 'com.au', 'co.jp', 'com.br', 'co.in', 'github.io'])
async function readShared() {
  const text = await (await fetch(chrome.runtime.getURL('public_suffix_list.dat'))).text()
  for (const line of text.split('\n')) {
    const [, mark, name] = /^(!|\*\.)?([^\s/!*]+)\s*$/.exec(line) ?? []
    try { if (name) shared.add((mark ?? '') + (/^[\x21-\x7e]+$/.test(name) ? name : new URL('https://' + name).hostname)) } catch {}
  }
}
const ready = Promise.all([
  chrome.storage.session.get('noes').then(d => { for (const [site, no] of d.noes ?? []) noes.set(site, no) }).catch(() => {}),
  readShared().catch(() => {}),
])
/** Whose page it is: all names below the one that somebody can have are that somebody's. */
function owner(origin) {
  const name = new URL(origin).hostname.replace(/\.$/, ''), parts = name.split('.')
  if (/^[\d.]+$|:/.test(name)) return name
  for (let i = 0; i < parts.length - 1; i++) {
    const below = parts.slice(i + 1).join('.'), here = parts.slice(i).join('.')
    if (shared.has('!' + here)) return here
    if (!shared.has('!' + below) && (shared.has(below) || shared.has('*.' + parts.slice(i + 2).join('.')))) return here
  }
  // without the list, as when a download of this folder left it out: rather one name too many
  return parts.slice(shared.size < 1000 && parts.at(-2)?.length <= 3 ? -3 : -2).join('.')
}
const often = who => {
  const { times = 0, at = 0 } = noes.get(who) ?? {}
  return Date.now() - at < MINUTES * 60000 ? times : 0
}
function waits(origin) {
  const who = owner(origin), n = Math.floor(often(who))
  return n && Math.max(0, noes.get(who).at + 500 * 4 ** n - Date.now())
}
function saidNo(origin, times = 1) {
  const who = owner(origin)
  noes.set(who, { times: often(who) + times, at: Date.now() })
  for (const other of [...noes.keys()]) if (!often(other)) noes.delete(other)
  void chrome.storage.session.set({ noes: [...noes] })
}

// -- the request

function begin(request, make) {
  const id = request.requestId
  let d, from
  try {
    d = JSON.parse(request.requestDetailsJson)
    from = d.extensions.remoteDesktopClientOverride        // the browser's own words, never the page's
    if (typeof from.origin !== 'string') throw new Error()
  } catch {
    return complete({ id, make }, refused())
  }
  const algorithms = d.pubKeyCredParams ?? []
  const ids = list => (list ?? []).map(c => c.id).filter(i => i.length === 43)      // ours are 32 bytes
  const site = (make ? d.rp?.id : d.rpId) ?? new URL(from.origin).hostname
  const ask = { address: from.origin, site, challenge: d.challenge, crossed: !from.sameOriginWithAncestors }
  if (make) {
    Object.assign(ask, { ask: 'make', user: d.user.id, login: (d.user.name || d.user.displayName || '').slice(0, 300),
      exclude: ids(d.excludeCredentials).slice(0, 200), usb: d.authenticatorSelection?.authenticatorAttachment ===
        'cross-platform', props: d.extensions.credProps === true })
  } else {
    // that it names some, and that none can be ours, is not the same as that it names none
    Object.assign(ask, { ask: 'use', ids: ids(d.allowCredentials).slice(0, 200), sure: false,
      check: d.userVerification === 'required' })
  }
  arrive({ id, make, ask, site, origin: from.origin, says: { is: 'wait' },
    other: make && algorithms.length > 0 && !algorithms.some(p => p.alg === ES256),
    none: !make && d.allowCredentials?.length > 0 && !ask.ids.length })
}

function arrive(which) {
  const wait = waits(which.origin)
  if (wait > LONGEST) return refuseLater(which)
  if (wait) return hold(which, wait, () => arrive(which))
  if (!now || now.over) {         // the window of one before was only still saying what happened
    close()
    return start(which)
  }
  if (now.origin === which.origin) {
    saidNo(now.origin, 0.5)
    finish(refused(), true)
    close()
    return start(which)
  }
  const same = others.filter(o => owner(o.origin) === owner(which.origin))
  others = [...others.filter(o => !same.includes(o)), which]
  same.forEach(refuseLater)
  if (others.length > 20) refuseLater(others.shift())
  say(now.says)
  // one that asks over and over does not bring the window to the front each time
  which.at = Date.now()
  if (now.window && !same.some(o => which.at - o.at < 5000)) void chrome.windows.update(now.window, { focused: true, height: 460 }).catch(() => {})
}

function start(which) {
  now = which
  if (now.other) fail('This site takes only a kind of passkey that Allodial Key does not make.')
  else if (now.none) say({ is: 'none', maybe: false })
  else send(now.ask)
  openWindow(now)
}

function hold(which, time, act) {
  held.set(which.id, setTimeout(() => { held.delete(which.id); act() }, time))
}

/** A no that comes at once would tell the page that nobody saw its question, or that somebody just used a passkey elsewhere. */
function refuseLater(which) {
  hold(which, 5000 + Math.random() * 15000, () => complete(which, refused()))
}

/** The page takes it back. */
function cancelled(id) {
  clearTimeout(held.get(id))
  held.delete(id)
  const other = others.find(o => o.id === id)
  if (other) {
    saidNo(other.origin, 0.5)
    others = others.filter(o => o !== other)
    say(now.says)
  }
  if (now?.id !== id) return
  if (!now.over) saidNo(now.origin, 0.5)
  finish(null, true)
  close()
  if (others.length) start(others.shift())
}

/** The person turns to the page of another tab. */
function turn(id) {
  const which = others.find(o => o.id === id)
  if (!which) return
  others = others.filter(o => o !== which)
  saidNo(now.origin)
  finish(refused(), true)
  close()
  start(which)
}

function complete(which, answer) {
  const details = { requestId: which.id, ...answer }
  // it may be gone already: the page was closed, or had set a time
  void (which.make ? proxy.completeCreateRequest(details) : proxy.completeGetRequest(details)).catch(() => {})
}

/** Give the page its answer, once.  The window may stay, to say what happened.  Unless it is `goingOn`, the others hear a no. */
function finish(answer, goingOn = false) {
  if (!now || now.over) return
  if (!goingOn) {
    others.forEach(refuseLater)
    others = []
  }
  now.over = true
  if (answer) complete(now, answer)
  now.helper?.disconnect()
}

/** It cannot be done.  The page hears so when the window is closed: an answer before anybody did a thing would tell it something. */
function fail(text) {
  now.failed = true
  now.helper?.disconnect()
  say({ is: 'error', text })
}

// -- the helper

function send(ask) {
  const mine = now
  if (!mine.helper) {
    mine.helper = chrome.runtime.connectNative(HELPER)
    mine.helper.onMessage.addListener(m => { if (mine === now && !mine.over && !mine.failed) heard(m) })
    mine.helper.onDisconnect.addListener(() => {
      const why = chrome.runtime.lastError?.message ?? ''
      if (mine !== now || mine.over || mine.failed) return
      heard({ is: 'error', text: /not found|no such|forbidden/i.test(why)
        ? 'This browser is not connected to the app yet. Open the Device page there, and choose Connect the browser.'
        : 'The helper on this computer has stopped. Try again.' })
    })
  }
  mine.helper.postMessage(ask)
}

function heard(m) {
  if (m.is === 'passkey') {
    noes.delete(owner(now.origin))
    void chrome.storage.session.set({ noes: [...noes] })
    finish({ responseJson: JSON.stringify(m.passkey) })
    close()
  } else {
    if (m.is === 'device') now.asked = true
    if (m.is === 'error' && !now.asked) return fail(m.text)
    if (m.is === 'error') {     // on the device, by somebody who is there
      saidNo(now.origin)
      finish(refused())
    }
    say(m)
  }
}

// -- the window

async function openWindow(mine) {
  try {
    const w = await chrome.windows.create({ url: 'window.html#' + mine.id, type: 'popup', width: 380, height: 330, focused: true })
    mine.window = w.id
    if (mine !== now) chrome.windows.remove(w.id).catch(() => {})
  } catch {
    if (mine === now) { finish(refused()); now = null }
  }
}

function say(m) {
  now.says = { ...m, site: now.site, make: now.make, login: now.ask.login, others: others.map(o => ({ id: o.id, site: o.site })) }
  now.view?.postMessage(now.says)
}

function close() {
  const was = now
  now = null
  if (was?.window) chrome.windows.remove(was.window).catch(() => {})
}

/** By the person: the answer is no, if there was none yet. */
function closed(mine) {
  if (!mine || mine !== now) return
  if (!mine.over) saidNo(mine.origin)
  finish(refused())
  now = null
}

chrome.windows.onRemoved.addListener(id => { if (id === now?.window) closed(now) })     // also before it could say so
chrome.runtime.onConnect.addListener(view => {
  const mine = now
  if (!mine || mine.view || view.name !== String(mine.id)) return view.disconnect()     // the window of one before
  mine.view = view
  view.postMessage(mine.says)
  view.onDisconnect.addListener(() => closed(mine))
  view.onMessage.addListener(m => {
    if (mine !== now) return
    if (m.do === 'other') {
      finish(refused())
      say({ is: 'aside', minutes: ASIDE })
      void setAside()
    } else if (mine.over) {
      return
    } else if (m.do === 'turn') {
      turn(m.id)
    } else if (m.do === 'choose') {
      say({ is: 'wait' })
      send({ ...mine.ask, ids: [m.id], sure: true })
    } else if (m.do === 'sure') {
      say({ is: 'wait' })
      send({ ...mine.ask, sure: true })
    } else if (m.do === 'have') {
      finish(refused('InvalidStateError'))
      close()
    }
  })
})

// -- standing in for the browser, or not

async function settle() {
  const { off } = await chrome.storage.local.get('off')
  const aside = await chrome.alarms.get('back')
  let trouble
  if (off || aside) await proxy.detach().catch(() => {})
  else trouble = await proxy.attach().catch(e => String(e))
  const taken = Boolean(trouble) && !/already attached to this/i.test(trouble)
  await chrome.action.setBadgeText({ text: off ? 'off' : aside ? '\u2026' : taken ? '!' : '' })
  await chrome.action.setTitle({ title: off ? 'Passkeys are left to the browser. Click to keep them on the device.'
    : aside ? 'Passkeys are left to the browser for a moment. Click to go on with the device.'
      : taken ? 'Another extension answers for passkeys. Turn that one off first.'
        : 'Passkeys are kept on the device. Click to turn that off.' })
}

async function setAside() {
  await chrome.alarms.create('back', { delayInMinutes: ASIDE })
  await settle()
}

chrome.action.onClicked.addListener(async () => {
  const { off } = await chrome.storage.local.get('off')
  const aside = await chrome.alarms.clear('back')
  await chrome.storage.local.set({ off: !off && !aside })
  await settle()
})
chrome.alarms.onAlarm.addListener(async () => { await chrome.alarms.clear('back'); await settle() })
chrome.runtime.onStartup.addListener(() => {})      // so that this runs when the browser starts, and settles below
chrome.runtime.onInstalled.addListener(() => {})
proxy.onCreateRequest.addListener(async r => { await ready; begin(r, true) })
proxy.onGetRequest.addListener(async r => { await ready; begin(r, false) })
proxy.onIsUvpaaRequest.addListener(r => proxy.completeIsUvpaaRequest({ requestId: r.requestId, isUvpaa: true }))
proxy.onRequestCanceled.addListener(async id => { await ready; cancelled(id) })
void settle()
