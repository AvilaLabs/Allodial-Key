// Put into the page by a click, beside the page's own scripts and out of their reach.  It finds the fields and fills
// them, or the links that ask for the key and sends the answer, in the page itself and never in a frame inside it.  Every field is looked at again just before it is filled.
globalThis.allodialKey = (() => {
  const LOGIN = /user|login|log.?in|sign.?in|account|ident|e.?mail|phone/i
  const NOT_LOGIN = /search|newsletter|subscri|coupon|captcha|one-time-code/i
  const NOT_PASSWORD = /one-time-code|otp|cvv|cvc|security.?code|\bpin\b/i
  const OLD = /(^|[^a-z])old|old.?pass|current|existing|previous/i
  const AGAIN = /confirm|repeat|again|verify|re-?(type|enter)|second/i
  const NEW = /new|create|choose/i

  // A page kept in a sandbox by its site has the address and not the rights
  const here = origin => window === window.top && location.origin === origin && self.origin === origin

  const all = root => [...root.querySelectorAll('*')].flatMap(e => e.shadowRoot ? [e, ...all(e.shadowRoot)] : [e])

  const shown = el => {
    const box = el.getBoundingClientRect()
    if (box.width < 20 || box.height < 8 || box.right + scrollX <= 0 || box.bottom + scrollY <= 0) return false
    if (!el.checkVisibility({ visibilityProperty: true })) return false
    let opacity = 1
    for (let e = el; e; e = e.assignedSlot ?? e.parentElement ?? e.getRootNode().host) {
      opacity *= getComputedStyle(e).opacity
    }
    return opacity > 0.1
  }
  const usable = el => el.isConnected && !el.matches(':disabled') && shown(el)
  const isPassword = el => el.type === 'password' && usable(el) && !NOT_PASSWORD.test(words(el))
  const isText = el => ['text', 'email', 'tel'].includes(el.type) && usable(el)
  const words = el => [el.name, el.id, el.autocomplete, el.placeholder, el.ariaLabel,
    ...[...el.labels ?? []].map(l => l.textContent)].join(' ')
  const focused = () => {
    let el = document.activeElement
    while (el?.shadowRoot?.activeElement) el = el.shadowRoot.activeElement
    return el
  }

  // Which passwords a form asks for: the one the site has, a new one, or both
  const sort = fields => {
    const says = fields.map(el => {
      const text = words(el)
      return /current-password/.test(el.autocomplete) || OLD.test(text) ? 'old' : AGAIN.test(text) ? 'again'
        : /new-password/.test(el.autocomplete) || NEW.test(text) ? 'new' : ''
    })
    const old = fields.filter((el, i) => says[i] === 'old')
    if (!old.length && !says[0] && (fields.length !== 2 || says[1] === 'new')) old.push(fields[0])
    return { old, fresh: fields.filter(el => !old.includes(el)) }
  }

  const find = () => {
    const inputs = all(document).filter(el => el instanceof HTMLInputElement)
    const passwords = inputs.filter(isPassword)
    const at = focused()
    if (!passwords.length) {
      // A name on its own could be anything: what somebody has typed there stays, unless the page says it is this
      const says = el => /username|webauthn/.test(el.autocomplete)
      const names = inputs.filter(el => isText(el) && !NOT_LOGIN.test(words(el)) && (!el.value || says(el)))
      const login = names.find(el => el === at) ?? names.find(says) ?? names.find(el => LOGIN.test(words(el)))
      return { kind: login ? 'name' : 'none', login, old: [], fresh: [] }
    }
    // Several forms: the one the person is in, else the first to sign in with
    const forms = [...new Set(passwords.map(el => el.form))]
      .map(form => ({ form, ...sort(passwords.filter(el => el.form === form)) }))
    const { form, old, fresh } = forms.find(f => at && inputs.includes(at) && f.form === at.form) ??
      forms.find(f => f.old.length && !f.fresh.length) ?? forms[0]
    const kind = !fresh.length ? 'sign-in' : old.length ? 'change' : 'new'
    const first = inputs.findIndex(el => old.includes(el) || fresh.includes(el))
    const before = inputs.slice(0, first).reverse()
      .filter(el => el.form === form && isText(el) && !NOT_LOGIN.test(words(el)))
    const login = kind === 'change' ? undefined : before.find(el => /username|email/.test(el.autocomplete)) ??
      before.find(el => LOGIN.test(words(el))) ?? (kind === 'sign-in' ? before[0] : undefined)
    return { kind, login, old, fresh }
  }

  // From this side "value" is the browser's own, not what a page's framework put over it, so that it notices the change
  const put = (el, text, fits) => {
    // Some fields can be written in only once they have the focus, and some pages change them then.  While the
    // extension's window is in front the browser does not tell the page
    let told = false
    el.addEventListener('focus', () => { told = true }, { once: true })
    el.focus()
    if (!told) el.dispatchEvent(new FocusEvent('focus'))
    if (el.readOnly || !fits(el)) return false
    if (el.value !== text) {
      el.value = text
      el.dispatchEvent(new InputEvent('input', { bubbles: true, composed: true, inputType: 'insertReplacementText' }))
      el.dispatchEvent(new Event('change', { bubbles: true }))
    }
    return true
  }

  const look = origin => {
    if (!here(origin)) return { kind: 'moved' }
    const frames = all(document).some(el => el instanceof HTMLIFrameElement && el.clientHeight > 100 && shown(el))
    return { kind: find().kind, frames }
  }

  // `password` goes where the form wants one.  With `old` too, that goes to the field for the one the site has
  const fill = (origin, { login, password, old }) => {
    if (!here(origin)) return { is: 'moved' }
    const parts = to => old === undefined ? (to.old.length ? to.old : to.fresh).map(el => [el, password])
      : to.kind === 'change' ? [...to.old.map(el => [el, old]), ...to.fresh.map(el => [el, password])] : []
    const to = find()
    const short = password !== undefined &&
      parts(to).find(([el, text]) => el.maxLength >= 0 && el.maxLength < text.length)
    if (short) return { is: 'short', most: short[0].maxLength }
    const named = !!login && !!to.login && put(to.login, login, isText)
    if (password === undefined) return { is: named ? 'filled' : 'gone' }
    const now = parts(find())       // the page may have changed them when it saw the name
    for (const [el, text] of now) if (!here(origin) || !put(el, text, isPassword)) return { is: 'gone' }
    return { is: now.length ? 'filled' : 'gone' }
  }
  // The links to the app, the first of each kind.  What they ask is the page's own word, and the helper looks at it
  const links = origin => {
    const out = {}
    if (!here(origin)) return out
    for (const el of all(document)) {
      if (!(el instanceof HTMLAnchorElement) || !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\/authorize\?/.test(el.href)) continue
      const q = new URL(el.href).searchParams
      const action = q.get('action')
      if (['signin', 'signup', 'contact'].includes(action)) out[action] ??= { link: el.href, address: q.get('address') }
    }
    return out
  }

  // The answer goes to its site as a form does, so that the site's cookies go along
  const send = (origin, url, body) => {
    if (!here(origin) || !url.startsWith(origin + '/')) return { is: 'moved' }
    const form = document.createElement('form')
    const input = document.createElement('input')
    Object.assign(form, { method: 'post', action: url, target: '_self', hidden: true })
    Object.assign(input, { type: 'hidden', name: 'body', value: body })
    form.append(input)
    document.documentElement.append(form)
    form.submit()
    form.remove()
    return { is: 'sent' }
  }
  return { look, fill, links, send }
})()
