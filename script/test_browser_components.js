// Exercise standalone browser scripts with Node's built-in test runner.
const assert = require('node:assert/strict')
const {readFileSync} = require('node:fs')
const {join} = require('node:path')
const {test} = require('node:test')
const vm = require('node:vm')
const settle = () => new Promise(resolve => setImmediate(resolve))

function load(name, context) {
  vm.runInNewContext(readFileSync(join(__dirname, '../assets/js', name + '.js'), 'utf8'), context)
  return context
}

function events() {
  const listeners = new Map()
  return {
    addEventListener(type, handler) {
      if (!listeners.has(type)) listeners.set(type, [])
      listeners.get(type).push(handler)
    },
    emit(type, target, extra = {}) {
      const event = {target, preventDefault() { this.defaultPrevented = true }, ...extra}
      for (const handler of listeners.get(type) || []) handler(event)
      return event
    }
  }
}

function passkeyHarness(prf = new Uint8Array(32).fill(251)) {
  const calls = [], browserCalls = []
  const bytes = (...values) => Uint8Array.from(values)
  const rawId = bytes(251, 255)
  const clientDataJSON = bytes(1, 2).buffer
  const common = {id: '-_8', rawId: rawId.buffer, type: 'public-key', authenticatorAttachment: 'platform'}
  const assertion = {...common, response: {clientDataJSON, authenticatorData: bytes(3).buffer,
    signature: bytes(4).buffer, userHandle: bytes(5).buffer},
    getClientExtensionResults: () => prf === null ? {} : {prf: {results: {first: prf}}}}
  const registration = {...common, response: {clientDataJSON, attestationObject: bytes(6).buffer,
    getTransports: () => ['internal'], getAuthenticatorData: () => bytes(7).buffer,
    getPublicKeyAlgorithm: () => -7, getPublicKey: () => bytes(8).buffer},
    getClientExtensionResults: () => ({prf: {enabled: true}})}
  const credentials = {
    async get(options) { browserCalls.push(['get', options.publicKey]); return assertion },
    async create(options) { browserCalls.push(['create', options.publicKey]); return registration }
  }
  const context = load('passkeys', {window: {isSecureContext: true, PublicKeyCredential: function() {}},
    navigator: {credentials}, ArrayBuffer, Uint8Array, atob, btoa})
  const options = () => ({publicKey: {challenge: '-_8', allowCredentials: [{id: '-_8', type: 'public-key'}],
    extensions: {prf: {eval: {first: 'AQI', second: 'Aw'}}}}})
  async function send(path, body) {
    calls.push([path, JSON.parse(body)])
    if (path === '/settings/passkeys/begin') return {status: 200, json: async () => ({challenge: 'registration', options: {publicKey: {
      challenge: '-_8', user: {id: 'AQI'}, excludeCredentials: [{id: '-_8'}], extensions: {prf: {}}}}})}
    if (path === '/login/passkey/begin' || path === '/settings/passkeys/register') {
      return {status: 200, json: async () => ({challenge: 'assertion', options: options()})}
    }
    return {status: 204}
  }
  return {context, passkeys: context.Passkeys, credentials, send, calls, browserCalls}
}

test('passkey login decodes WebAuthn options and serializes the assertion and PRF as base64url', async () => {
  // Use a view with an offset to catch accidental serialization of its whole buffer.
  const buffer = new Uint8Array(34).fill(251)
  buffer[0] = 0; buffer[33] = 0
  const prf = buffer.subarray(1, 33)
  const h = passkeyHarness(prf)
  await h.passkeys.login(h.send, 'bob')
  assert.deepEqual(h.calls[0], ['/login/passkey/begin', {username: 'bob'}])
  assert.equal(h.browserCalls.length, 1)
  const [operation, key] = h.browserCalls[0]
  assert.equal(operation, 'get')
  assert.deepEqual([...key.challenge], [251, 255])
  assert.deepEqual([...key.allowCredentials[0].id], [251, 255])
  assert.deepEqual([...key.extensions.prf.eval.first], [1, 2])
  assert.deepEqual([...key.extensions.prf.eval.second], [3])
  assert.deepEqual(h.calls[1], ['/login/passkey/finish', {challenge: 'assertion', credential: {
    id: '-_8', rawId: '-_8', type: 'public-key', authenticatorAttachment: 'platform',
    response: {clientDataJSON: 'AQI', authenticatorData: 'Aw', signature: 'BA', userHandle: 'BQ'},
    clientExtensionResults: {prf: {results: {first: Buffer.from(prf).toString('base64url')}}}
  }}])
  assert.equal(h.calls.length, 2)
})

test('passkey enrollment registers the credential before proving PRF support', async () => {
  const h = passkeyHarness()
  await h.passkeys.enroll(h.send, 'Laptop', 'example password')
  assert.deepEqual(h.calls.map(([path]) => path), ['/settings/passkeys/begin', '/settings/passkeys/register', '/settings/passkeys/finish'])
  assert.deepEqual(h.calls[0][1], {name: 'Laptop', password: 'example password'})
  assert.deepEqual(h.browserCalls.map(([operation]) => operation), ['create', 'get'])
  const key = h.browserCalls[0][1]
  assert.deepEqual([...key.user.id], [1, 2])
  assert.deepEqual([...key.excludeCredentials[0].id], [251, 255])
  assert.deepEqual(h.calls[1][1], {challenge: 'registration', credential: {
    id: '-_8', rawId: '-_8', type: 'public-key', authenticatorAttachment: 'platform',
    response: {clientDataJSON: 'AQI', attestationObject: 'Bg', transports: ['internal'], authenticatorData: 'Bw',
      publicKeyAlgorithm: -7, publicKey: 'CA'}, clientExtensionResults: {prf: {enabled: true}}
  }})
  assert.equal(h.calls[2][1].challenge, 'assertion')
  assert.equal(h.calls[2][1].password, 'example password')
  assert.equal(h.calls[2][1].credential.clientExtensionResults.prf.results.first, Buffer.alloc(32, 251).toString('base64url'))
})

test('passkey login and enrollment refuse to finish without a 32-byte PRF result', async () => {
  for (const prf of [null, new Uint8Array(0), new Uint8Array(31), new Uint8Array(33)]) {
    const h = passkeyHarness(prf)
    await assert.rejects(h.passkeys.login(h.send, 'bob'), /does not support PRF/)
    assert.deepEqual(h.calls.map(([path]) => path), ['/login/passkey/begin'])
    h.calls.length = 0
    await assert.rejects(h.passkeys.enroll(h.send, 'Laptop', 'password'), /does not support PRF/)
    assert.deepEqual(h.calls.map(([path]) => path), ['/settings/passkeys/begin', '/settings/passkeys/register'])
  }
})

test('passkeys require a secure context and WebAuthn support before sending any request', async () => {
  for (const disable of [h => h.context.window.isSecureContext = false,
    h => delete h.context.window.PublicKeyCredential, h => delete h.context.navigator.credentials]) {
    const h = passkeyHarness()
    disable(h)
    assert.equal(h.passkeys.available(), false)
    await assert.rejects(h.passkeys.login(h.send, 'bob'), /unavailable/)
    await assert.rejects(h.passkeys.enroll(h.send, 'Laptop', 'password'), /unavailable/)
    assert.equal(h.calls.length, 0)
  }
})

test('cancelled assertions and duplicate passkey registrations do not send finish requests', async () => {
  const h = passkeyHarness()
  h.credentials.get = async () => { throw Object.assign(new Error('Cancelled'), {name: 'NotAllowedError'}) }
  await assert.rejects(h.passkeys.login(h.send, 'bob'), {name: 'NotAllowedError'})
  assert.deepEqual(h.calls.map(([path]) => path), ['/login/passkey/begin'])
  h.calls.length = 0
  h.credentials.create = async () => { throw Object.assign(new Error('Duplicate'), {name: 'InvalidStateError'}) }
  await assert.rejects(h.passkeys.enroll(h.send, 'Laptop', 'password'), /already registered/)
  assert.deepEqual(h.calls.map(([path]) => path), ['/settings/passkeys/begin'])
})

test('passkey HTTP errors reject with appropriate feedback and never parse redirected login HTML as JSON', async () => {
  const {passkeys} = passkeyHarness()
  for (const [response, expected] of [
    [{status: 429}, /Too many attempts/],
    [{status: 400, text: async () => 'Invalid password'}, /Invalid password/],
    [{status: 200, redirected: true}, /Please sign in again/],
    [{status: 403}, /Please sign in again/]
  ]) {
    await assert.rejects(passkeys.post(async () => response, '/settings/passkeys/begin', {}), expected)
  }
})

function detailsHarness() {
  const document = events(), window = events()
  let focused
  const groups = new Map()
  document.querySelectorAll = selector => groups.get(selector).filter(panel => panel.open)
  function panel(kind, group) {
    const first = {focus() { focused = this }}, submit = {disabled: true}
    const input = {value: '', dataset: {deleteName: 'Exact name'}, focus() { focused = this }, matches: s => s === '[data-delete-name]'}
    const form = {matches: s => s === 'form.delete', querySelector: s => s === '[data-delete-name]' ? input : submit}
    input.closest = () => form
    const confirmation = {hidden: true, querySelector: form.querySelector}
    const toggle = {expanded: 'false', setAttribute(key, value) { assert.equal(key, 'aria-expanded'); this.expanded = value }, focus() { focused = this }}
    const fields = {'input[name="name"]': first, '.delete-confirm-body': confirmation, '[data-delete-toggle]': toggle}
    const detail = {open: false, matches: s => s === kind || s.split(', ').includes(kind), querySelector: s => fields[s]}
    toggle.closest = () => detail
    if (!groups.has(group)) groups.set(group, [])
    groups.get(group).push(detail)
    return {detail, first, submit, input, form, confirmation, toggle}
  }
  load('details', {document, window})
  return {document, panel, get focused() { return focused }}
}

test('opening details closes other panels in the same group without closing unrelated settings', () => {
  const h = detailsHarness()
  const secretGroup = '#add-secret[open], #secrets details.secret[open]'
  const passkeyGroup = '#add-passkey[open], #passkeys details.secret[open]'
  const first = h.panel('#secrets details.secret', secretGroup), add = h.panel('#add-secret', secretGroup)
  const passkey = h.panel('#passkeys details.secret', passkeyGroup), enroll = h.panel('#add-passkey', passkeyGroup)
  const settings = h.panel('details.settings-card', 'details.settings-card[open]')
  const otherSettings = h.panel('details.settings-card', 'details.settings-card[open]')
  first.detail.open = passkey.detail.open = settings.detail.open = true
  add.detail.open = true; h.document.emit('toggle', add.detail)
  assert.equal(first.detail.open, false)
  assert.equal(passkey.detail.open, true)
  assert.equal(settings.detail.open, true)
  assert.equal(h.focused, add.first)
  enroll.detail.open = true; h.document.emit('toggle', enroll.detail)
  assert.equal(passkey.detail.open, false)
  assert.equal(add.detail.open, true)
  assert.equal(h.focused, enroll.first)
  otherSettings.detail.open = true; h.document.emit('toggle', otherSettings.detail)
  assert.equal(settings.detail.open, false)
  assert.equal(h.focused, enroll.first)
})

test('deletion requires an exact name even on direct submission, and cancellation or closing resets confirmation', () => {
  const h = detailsHarness(), p = h.panel('#secrets details.secret', '#add-secret[open], #secrets details.secret[open]')
  const clickToggle = () => h.document.emit('click', {closest: s => s === '[data-delete-toggle]' ? p.toggle : null})
  p.detail.open = true
  clickToggle()
  assert.equal(p.confirmation.hidden, false)
  assert.equal(p.toggle.expanded, 'true')
  assert.equal(h.focused, p.input)
  for (const value of ['', 'exact name', 'Exact name ', 'Exact nam']) {
    p.input.value = value; h.document.emit('input', p.input)
    assert.equal(p.submit.disabled, true)
    assert.equal(h.document.emit('submit', p.form).defaultPrevented, true)
  }
  p.input.value = 'Exact name'; h.document.emit('input', p.input)
  assert.equal(p.submit.disabled, false)
  assert.equal(h.document.emit('submit', p.form).defaultPrevented, undefined)
  h.document.emit('click', {closest: s => s === '[data-delete-cancel]' ? {} : s === 'details.secret' ? p.detail : null})
  function reset() {
    assert.equal(p.confirmation.hidden, true)
    assert.equal(p.toggle.expanded, 'false')
    assert.equal(p.input.value, '')
    assert.equal(p.submit.disabled, true)
  }
  reset(); assert.equal(h.focused, p.toggle)
  clickToggle(); p.input.value = 'Exact name'; h.document.emit('input', p.input)
  clickToggle(); reset(); assert.equal(h.focused, p.toggle)
  clickToggle(); p.input.value = 'Exact name'; h.document.emit('input', p.input)
  p.detail.open = false; h.document.emit('toggle', p.detail); reset()
})

function themeHarness(initial = {}, dark = false, blocked = false) {
  const storage = new Map(Object.entries(initial)), document = events(), system = {...events(), matches: dark}
  const button = {attributes: {}, setAttribute(name, value) { this.attributes[name] = value }}
  document.documentElement = {dataset: {}}
  document.querySelector = s => s === '[data-theme-toggle]' ? button : null
  const localStorage = {getItem(key) { if (blocked) throw new Error('Blocked'); return storage.get(key) },
    setItem(key, value) { if (blocked) throw new Error('Blocked'); storage.set(key, value) }}
  const {Preferences} = load('theme', {document, window: {matchMedia: () => system}, localStorage})
  return {document, system, button, storage, Preferences,
    toggle() { document.emit('click', {closest: s => s === '[data-theme-toggle]' ? button : null}) },
    get theme() { return document.documentElement.dataset.activeTheme }}
}

test('theme follows the system until explicitly selected and persists the selection with accessible labels', () => {
  const h = themeHarness({}, true)
  assert.equal(h.theme, 'dark')
  assert.equal(h.button.attributes['aria-label'], 'Switch to light mode')
  h.system.emit('change', null, {matches: false})
  assert.equal(h.theme, 'light')
  h.toggle()
  assert.equal(h.theme, 'dark')
  assert.equal(h.document.documentElement.dataset.theme, 'dark')
  assert.equal(h.storage.get('secrets-theme'), 'dark')
  h.system.emit('change', null, {matches: false})
  assert.equal(h.theme, 'dark')
  h.toggle()
  assert.equal(h.button.attributes.title, 'Switch to dark mode')
  assert.equal(themeHarness(Object.fromEntries(h.storage), true).theme, 'light')
})

test('preferences reject unsupported values and remain usable when browser storage is blocked', () => {
  const h = themeHarness({'secrets-theme': 'invalid', 'secrets-auth-method': 'invalid'}, true)
  assert.equal(h.theme, 'dark')
  assert.equal(h.Preferences.get('auth'), null)
  h.Preferences.set('auth', 'passkey')
  h.Preferences.set('auth', 'invalid')
  h.Preferences.set('password', 'not a preference')
  assert.equal(h.Preferences.get('auth'), 'passkey')
  assert.equal(h.storage.size, 2)
  const blocked = themeHarness({}, true, true)
  blocked.toggle()
  assert.equal(blocked.theme, 'light')
  assert.equal(blocked.Preferences.get('auth'), null)
})

test('toast errors replace old messages and render untrusted text without interpreting HTML', () => {
  let current = [{remove() { current = [] }}]
  function element(tag) {
    return {tag, children: [], attributes: {}, setAttribute(key, value) { this.attributes[key] = value },
      appendChild(child) { this.children.push(child) }, remove() { current = current.filter(node => node !== this) },
      set innerHTML(_) { assert.fail('Toast must not interpret HTML') }}
  }
  const document = {querySelectorAll: () => [...current], createElement: element, body: {appendChild(node) { current.push(node) }}}
  const {Toast} = load('toast', {document})
  const message = '<img src=x onerror=alert(1)>'
  Toast.error('Old error'); Toast.error(message)
  assert.equal(current.length, 1)
  assert.equal(current[0].className, 'toast toast-error')
  assert.equal(current[0].attributes.role, 'alert')
  assert.equal(current[0].children[0].textContent, message)
})

test('activation submits the form with CSRF and renders server feedback for success, validation and CSRF failures', async () => {
  for (const status of [200, 400, 412, 429, 500]) {
    const form = {...events(), action: '/activate'}, document = events(), calls = [], writes = [], errors = []
    Object.assign(document, {getElementById: () => form, querySelector: () => ({content: 'csrf-token'}),
      open() { writes.push('open') }, write(html) { writes.push(html) }, close() { writes.push('close') }})
    load('activate', {document, FormData: class { constructor(value) { this.form = value } },
      Toast: {error: message => errors.push(message)}, fetch: async (path, options) => {
        calls.push([path, options]); return {status, ok: status === 200, text: async () => 'activation response'}
      }})
    document.emit('DOMContentLoaded')
    assert.equal(form.emit('submit', form).defaultPrevented, true)
    await settle()
    assert.equal(calls.length, 1)
    assert.equal(calls[0][0], '/activate')
    assert.equal(calls[0][1].method, 'POST')
    assert.equal(calls[0][1].headers['X-Csrf-Token'], 'csrf-token')
    assert.equal(calls[0][1].body.form, form)
    if ([200, 400, 412].includes(status)) {
      assert.deepEqual(writes, ['open', 'activation response', 'close'])
      assert.deepEqual(errors, [])
    } else {
      assert.deepEqual(writes, [])
      assert.match(errors[0], status === 429 ? /Too many attempts/ : /Unable to activate account/)
    }
  }
})
