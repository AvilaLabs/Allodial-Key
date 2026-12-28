// Answers for the browser when a page asks for a passkey.  What a page asks goes to the helper, with the address the
// browser names, and the device makes or uses the passkey.  A small window says what to do meanwhile (window.js).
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

let now = null          // the one request being answered: { id, make, ask, site, origin, says, helper, view, window, asked, failed }

// A page that asks again and again would leave no room for another one.  So after a no it is refused for a while without a
// window, longer each time.  That is too short to notice for a person who only wants to try again.
const noes = new Map()      // address: { times, at }, of the last minutes
const MINUTES = 5
const often = origin => {
  const { times = 0, at = 0 } = noes.get(origin) ?? {}
  return Date.now() - at < MINUTES * 60000 ? times : 0
}
const waits = origin => often(origin) && Date.now() - noes.get(origin).at < 500 * 4 ** often(origin)
function saidNo(origin) {
  noes.set(origin, { times: often(origin) + 1, at: Date.now() })
  for (const other of [...noes.keys()]) if (!often(other)) noes.delete(other)
}

// -- the request

function begin(request, make) {
  const id = request.requestId
  const refuse = () => complete({ id, make }, refused())
  let d, from
  try {
    d = JSON.parse(request.requestDetailsJson)
    from = d.extensions.remoteDesktopClientOverride        // the browser's own words, never the page's
    if (typeof from.origin !== 'string') throw new Error()
  } catch {
    return refuse()
  }
  if (waits(from.origin)) return refuse()
  if (now?.failed) finish(refused())
  // a page in another tab may have been there first.  It gives way as long as nothing was asked on the device
  else if (now && !now.over && !now.asked && now.origin !== from.origin && from.sameOriginWithAncestors && !often(from.origin)) {
    saidNo(now.origin)
    finish(refused())
  }
  if (now?.over) close()      // its window was only still saying what happened
  if (now) return refuse()
  const algorithms = d.pubKeyCredParams ?? []
  const other = make && algorithms.length && !algorithms.some(p => p.alg === ES256)
  const ids = list => (list ?? []).map(c => c.id).filter(i => i.length === 43)      // ours are 32 bytes
  const site = (make ? d.rp?.id : d.rpId) ?? new URL(from.origin).hostname
  const ask = { address: from.origin, site, challenge: d.challenge, crossed: !from.sameOriginWithAncestors }
  if (make) {
    Object.assign(ask, { ask: 'make', user: d.user.id, login: (d.user.name || d.user.displayName || '').slice(0, 300),
      exclude: ids(d.excludeCredentials).slice(0, 200), usb: d.authenticatorSelection?.authenticatorAttachment ===
        'cross-platform', props: d.extensions.credProps === true })
  } else {
    // that it names some, and that none can be ours, is not the same as that it names none
    Object.assign(ask, { ask: 'use', ids: ids(d.allowCredentials).slice(0, 200), sure: false })
  }
  now = { id, make, ask, site, origin: from.origin, says: { is: 'wait' } }
  if (other) fail('This site takes only a kind of passkey that the device does not make.')
  else if (!make && d.allowCredentials?.length && !ask.ids.length) say({ is: 'none', maybe: false })
  else send(ask)
  openWindow(now)
}

function complete(which, answer) {
  const details = { requestId: which.id, ...answer }
  // it may be gone already: the page was closed, or had set a time
  void (which.make ? proxy.completeCreateRequest(details) : proxy.completeGetRequest(details)).catch(() => {})
}

/** Give the page its answer, once.  The window may stay, to say what happened. */
function finish(answer) {
  if (!now || now.over) return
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
    noes.delete(now.origin)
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
  now.says = { ...m, site: now.site, make: now.make, login: now.ask.login }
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
proxy.onCreateRequest.addListener(r => begin(r, true))
proxy.onGetRequest.addListener(r => begin(r, false))
proxy.onIsUvpaaRequest.addListener(r => proxy.completeIsUvpaaRequest({ requestId: r.requestId, isUvpaa: true }))
proxy.onRequestCanceled.addListener(id => {
  if (now?.id !== id) return
  finish(null)
  close()
})
void settle()
