// Exercise the real App event handlers with a minimal DOM and stubbed HTTP.
// This is not a browser or server integration test; it requires only Node.
const assert = require('node:assert/strict')
const {readFileSync} = require('node:fs')
const {join} = require('node:path')
const {webcrypto} = require('node:crypto')
const {test} = require('node:test')
const vm = require('node:vm')
const source = readFileSync(join(__dirname, '../assets/js/app.js'), 'utf8')
const settle = () => new Promise(resolve => setImmediate(resolve))

// Check the source markup and shared styling without requiring a browser.
test('add and edit secret value fields both disable wrapping', () => {
  for (const [view, id] of [['index', 'secret-add-value'], ['_secrets', 'secret-edit-value-{{ .Id }}']]) {
    const template = readFileSync(join(__dirname, '../templates/views', view + '.tmpl'), 'utf8')
    const textarea = [...template.matchAll(/<textarea\b[^>]*>/g)].find(([tag]) => tag.includes(`id="${id}"`))
    assert.ok(textarea, `${view}: missing secret value textarea`)
    assert.match(textarea[0], /\sname="value"/)
    assert.match(textarea[0], /\swrap="off"/)
  }
  const css = readFileSync(join(__dirname, '../assets/css/app.css'), 'utf8')
  const rule = css.match(/\.field textarea\[wrap="off"\]\s*\{([^}]*)\}/)
  assert.ok(rule, 'missing shared no-wrap styling')
  assert.match(rule[1], /(?:^|;)\s*white-space:\s*pre\s*;/)
  assert.match(rule[1], /(?:^|;)\s*overflow-x:\s*auto\s*;/)
})

async function harness() {
  const listeners = new Map(), pending = [], errors = []
  const target = {isConnected: true, innerHTML: '', querySelectorAll: () => []}
  const location = new URL('https://secrets.example.invalid/')
  function navigate(path) { location.href = new URL(path, location).href }
  location.replace = navigate
  location.assign = navigate
  const document = {
    body: {}, head: {appendChild() {}},
    addEventListener(type, handler) { listeners.set(type, handler) },
    getElementById() { return null },
    querySelector(selector) { return selector === '#secrets' ? target : null },
    querySelectorAll() { return [] }
  }
  const context = {
    document, location, URL, URLSearchParams, Uint8Array, crypto: webcrypto, btoa,
    history: {pushState: (_, __, path) => navigate(path), replaceState: (_, __, path) => navigate(path)},
    window: {addEventListener() {}, scrollTo() {}}, setInterval() {},
    Preferences: {set() {}}, Toast: {error: message => errors.push(message)},
    FormData: class { constructor(form) { this.entries = form.entries() } [Symbol.iterator]() { return this.entries[Symbol.iterator]() } },
    DOMParser: class { parseFromString() { return {title: 'Vault', body: {innerHTML: ''}, querySelector(s) {
      if (s === 'main.app-shell') return {}
      if (s === 'meta[name="x-csrf-token"]') return {content: 'authenticated'}
      return null
    }} } },
    fetch(path, options) {
      const url = new URL(path, location)
      if (url.pathname === '/login') return Promise.resolve({status: 204})
      if (url.pathname === '/vaults') return Promise.resolve({status: 200, ok: true, url: url.href, text: async () => ''})
      return new Promise(resolve => pending.push({url, options, resolve}))
    }
  }
  vm.runInNewContext(source + '\nnew App("initial").initialize()', context)
  const emit = (type, target) => listeners.get(type)({target, preventDefault() {}})
  emit('submit', {id: 'login', action: '/login', getAttribute: () => 'POST', closest: () => null,
    querySelector: () => ({disabled: false}), entries: () => [['username', 'bob'], ['password', 'example']]})
  await settle()
  assert.equal(location.pathname, '/vaults')
  return {emit, pending, errors, target, document}
}

function editor() {
  const value = {value: '', disabled: true, placeholder: 'Loading secret…'}
  const name = {value: 'Old name', disabled: true, focus() {}}, save = {disabled: true}, remove = {disabled: true}
  const summary = {}, summaryName = {}, confirmation = {}, confirmName = {dataset: {}, setAttribute() {}}
  const fields = {'textarea[name="value"]': value, 'input[name="name"]': name, 'button[form]': save, '[data-delete-toggle]': remove,
    'summary': summary, '.secret-name': summaryName, '.delete-confirm-body strong': confirmation, '[data-delete-name]': confirmName}
  const panel = {open: false, isConnected: true, dataset: {secretValue: '/vaults/production/id/value'},
    matches: s => s === '[data-secret-value]', querySelector: s => fields[s]}
  return {panel, value, name, save, remove, summaryName, confirmation, confirmName}
}

function answer(request, secret) { request.resolve({status: 200, ok: true, json: async () => secret}) }

async function loginHarness(preferred = 'passkey') {
  const listeners = new Map(), errors = []
  const location = new URL('https://secrets.example.invalid/')
  let fields, focused, submitted, requests = 0, passkeyUsername, passkeyRequests = 0
  function loginFields(retry) {
    const field = {hidden: false}
    const username = {value: retry ? 'BoB' : '', autofocus: !retry, offsetParent: {}, focus() { focused = this }}
    const password = {value: '', autofocus: retry, required: true,
      get offsetParent() { return field.hidden ? null : field },
      closest: () => field, focus() { focused = this }}
    const method = {value: 'password'}
    const button = {disabled: false, textContent: ''}
    return {username, password, method, button, field}
  }
  fields = loginFields(false)
  const document = {
    body: {set innerHTML(html) {
      assert.equal(html, 'retry form')
      // Stub the server-rendered fields; the Go test covers their actual markup.
      fields = loginFields(true)
    }},
    addEventListener(type, handler) { listeners.set(type, handler) },
    getElementById(id) { return id === 'auth-method' ? fields.method : fields[id] },
    querySelector() { return fields.button },
    querySelectorAll(selector) {
      assert.equal(selector, 'input[autofocus]')
      return [fields.username, fields.password].filter(input => input.autofocus)
    }
  }
  const context = {
    document, location, URL, URLSearchParams, Uint8Array, crypto: webcrypto, btoa,
    window: {addEventListener() {}}, setInterval() {},
    Preferences: {get: () => preferred, set() { assert.fail('Failed login must not change the saved preference') }},
    Passkeys: {available: () => true, async login(send, username) {
      passkeyRequests++
      passkeyUsername = username
      throw new Error('Passkey request failed')
    }}, Toast: {error: message => errors.push(message)},
    FormData: class { constructor(form) { this.entries = form.entries() } [Symbol.iterator]() { return this.entries[Symbol.iterator]() } },
    fetch(path, options) {
      requests++
      submitted = options.body
      return Promise.resolve({status: 401, ok: false, text: async () => 'retry form'})
    }
  }
  vm.runInNewContext(source + '\nnew App("initial").initialize()', context)
  const selectMethod = value => {
    fields.method.value = value
    listeners.get('change')({target: {id: 'auth-method', value}})
  }
  const emitLogin = () => listeners.get('submit')({preventDefault() {}, target: {
    id: 'login', action: '/login', getAttribute: () => 'POST', closest: () => null,
    elements: {username: fields.username, password: fields.password},
    querySelector: () => fields.button, entries: () => [['username', fields.username.value], ['password', fields.password.value]]
  }})
  return {selectMethod, emitLogin, errors, get fields() { return fields }, get focused() { return focused },
    get submitted() { return submitted }, get requests() { return requests },
    get passkeyUsername() { return passkeyUsername }, get passkeyRequests() { return passkeyRequests }}
}

test('failed password login focuses the empty password field even with a remembered passkey preference', async () => {
  const h = await loginHarness()
  assert.equal(h.fields.method.value, 'passkey')
  assert.equal(h.fields.field.hidden, true)
  h.selectMethod('password')
  h.fields.username.value = 'BoB'
  h.fields.password.value = 'typo'
  h.emitLogin(); await settle()
  assert.equal(h.submitted.get('username'), 'BoB')
  assert.equal(h.submitted.get('password'), 'typo')
  assert.equal(h.fields.username.value, 'BoB')
  assert.equal(h.fields.password.value, '')
  assert.equal(h.fields.method.value, 'password')
  assert.equal(h.fields.field.hidden, false)
  assert.equal(h.fields.password.required, true)
  assert.equal(h.focused, h.fields.password)
  assert.equal(h.fields.button.disabled, false)
  h.fields.password.value = 'second try'
  h.emitLogin(); await settle()
  assert.equal(h.requests, 2)
  assert.equal(h.submitted.get('password'), 'second try')
  assert.deepEqual(h.errors, [])
})

test('failed passkey login preserves the username and focuses it for retry', async () => {
  for (const preferred of ['password', 'passkey']) {
    const h = await loginHarness(preferred)
    h.selectMethod('passkey')
    h.fields.username.value = 'BoB'
    h.emitLogin(); await settle()
    assert.equal(h.passkeyRequests, 1)
    assert.equal(h.passkeyUsername, 'BoB')
    assert.equal(h.requests, 0)
    assert.equal(h.fields.method.value, 'passkey')
    assert.equal(h.fields.username.value, 'BoB')
    assert.equal(h.fields.field.hidden, true)
    assert.equal(h.fields.password.required, false)
    assert.equal(h.focused, h.fields.username)
    assert.equal(h.fields.button.disabled, false)
    assert.deepEqual(h.errors, ['Passkey request failed'])
    h.fields.username.value = 'Alice'
    h.emitLogin(); await settle()
    assert.equal(h.passkeyRequests, 2)
    assert.equal(h.passkeyUsername, 'Alice')
    assert.equal(h.focused, h.fields.username)
  }
})

test('switching to passkey during a failed password request keeps passkey selected and focuses username', async () => {
  const h = await loginHarness('password')
  h.fields.username.value = 'BoB'
  h.fields.password.value = 'typo'
  h.emitLogin()
  h.selectMethod('passkey')
  await settle()
  assert.equal(h.requests, 1)
  assert.equal(h.fields.method.value, 'passkey')
  assert.equal(h.fields.username.value, 'BoB')
  assert.equal(h.fields.password.value, '')
  assert.equal(h.fields.field.hidden, true)
  assert.equal(h.focused, h.fields.username)
  assert.deepEqual(h.errors, [])
})

test('values are fetched individually, stale replies discarded, and closed editors cleared', async () => {
  const h = await harness(), e = editor()
  assert.equal(h.pending.length, 0)
  e.panel.open = true; h.emit('toggle', e.panel)
  const first = h.pending.shift()
  assert.equal(first.url.pathname, '/vaults/production/id/value')
  assert.equal(first.options.method, 'GET')
  assert.ok(first.options.headers['X-Tab-Token'])
  assert.equal(first.options.cache, 'no-store')
  assert.equal(e.save.disabled, true)
  e.panel.open = false; h.emit('toggle', e.panel)
  e.panel.open = true; h.emit('toggle', e.panel)
  const second = h.pending.shift()
  answer(first, {name: 'Old name', value: 'stale value'}); await settle()
  assert.equal(e.value.value, '')
  answer(second, {name: 'New name', value: 'secret\nvalue'}); await settle()
  assert.equal(e.value.value, 'secret\nvalue')
  assert.equal(e.name.value, 'New name')
  assert.equal(e.summaryName.textContent, 'New name')
  assert.equal(e.confirmName.dataset.deleteName, 'New name')
  assert.equal(e.save.disabled, false)
  assert.equal(e.remove.disabled, false)
  e.panel.open = false; h.emit('toggle', e.panel)
  assert.equal(e.value.value, '')
  assert.equal(e.value.disabled, true)
  assert.equal(e.save.disabled, true)
  assert.equal(e.remove.disabled, true)
  // Even programmatic form submission must not save an unloaded value.
  h.emit('submit', {getAttribute: () => 'PUT', closest: () => e.panel, elements: {value: e.value}})
  assert.equal(h.pending.length, 0)
})

test('search uses the POST body, CSRF and tab tokens; only the latest attached form may render', async () => {
  const h = await harness()
  const input = {value: 'old term'}
  const form = {id: '', action: '/vaults/production/secrets', dataset: {container: '#secrets'}, isConnected: true,
    getAttribute: () => 'POST', closest: () => null, matches: s => s === '.filter[data-container]',
    elements: {filter: input}, entries: () => [['filter', input.value]]}
  h.emit('submit', form)
  const old = h.pending.shift()
  assert.equal(old.url.search, '')
  assert.equal(old.options.method, 'POST')
  assert.equal(old.options.body.get('filter'), 'old term')
  assert.equal(old.options.headers['X-Csrf-Token'], 'authenticated')
  assert.ok(old.options.headers['X-Tab-Token'])
  input.value = 'new term'; h.emit('submit', form)
  const newer = h.pending.shift()
  newer.resolve({status: 200, ok: true, text: async () => 'new results'}); await settle()
  old.resolve({status: 200, ok: true, text: async () => 'old results'}); await settle()
  assert.equal(h.target.innerHTML, 'new results')
  input.value = 'third term'; h.emit('submit', form)
  form.isConnected = false
  h.pending.shift().resolve({status: 200, ok: true, text: async () => 'detached results'}); await settle()
  assert.equal(h.target.innerHTML, 'new results')
})

function navigationHarness(page) {
  const listeners = new Map(), scrolls = []
  let open = false, focused
  const vaultSelector = '#vaults .vault:not([hidden]) > a'
  const secretSelector = '#secrets details.secret > summary'
  const emit = (type, event) => (listeners.get(type) || []).forEach(handler => handler(event))
  function element(id) {
    return {id, hidden: false, focus() {
      focused = this
      emit('focusin', {target: this})
    }, scrollIntoView(options) { scrolls.push([this.id, options.block, options.inline]) }}
  }
  const filter = element(page === 'vaults' ? 'vault-filter' : 'filter')
  const items = ['first', 'second', 'last'].map(element)
  const document = {
    addEventListener(type, handler) {
      if (!listeners.has(type)) listeners.set(type, [])
      listeners.get(type).push(handler)
    },
    getElementById: id => id === filter.id ? filter : null,
    querySelector(selector) {
      assert.equal(selector, '#add-secret[open], #secrets details.secret[open]')
      return open ? {} : null
    },
    querySelectorAll(selector) {
      if (selector === '.filter-input') return []
      assert.equal(selector, page === 'vaults' ? vaultSelector : secretSelector)
      return items.filter(item => !item.hidden)
    }
  }
  vm.runInNewContext(readFileSync(join(__dirname, '../assets/js/auto_suggest.js'), 'utf8') + '\nAutoSuggest()', {
    document, window: {addEventListener() {}}
  })
  function key(key, modifiers = {}) {
    const event = {key, target: focused, defaultPrevented: false, preventDefault() { this.defaultPrevented = true }, ...modifiers}
    emit('keydown', event)
    return event.defaultPrevented
  }
  return {filter, items, key, element, scrolls, setOpen(value) { open = value }, get focused() { return focused }}
}

for (const page of ['vaults', 'secrets']) {
  test(`${page}: arrow navigation cycles in both directions and scrolls focused items into view`, () => {
    const h = navigationHarness(page)
    const [first, second, last] = h.items
    h.filter.focus()
    for (const [key, expected] of [
      ['ArrowUp', last], ['ArrowUp', second], ['ArrowUp', first], ['ArrowUp', h.filter],
      ['ArrowDown', first], ['ArrowDown', second], ['ArrowDown', last], ['ArrowDown', h.filter]
    ]) {
      assert.equal(h.key(key), true)
      assert.equal(h.focused, expected)
      assert.deepEqual(h.scrolls.at(-1), [expected.id, 'nearest', 'nearest'])
    }
    // Native Tab/Shift+Tab remain unhandled; their focus events also scroll.
    assert.equal(h.key('Tab'), false)
    first.focus()
    assert.equal(h.key('Tab', {shiftKey: true}), false)
    h.filter.focus()
    assert.deepEqual(h.scrolls.at(-1), [h.filter.id, 'nearest', 'nearest'])
    last.focus()
    assert.deepEqual(h.scrolls.at(-1), [last.id, 'nearest', 'nearest'])
  })
}

test('arrow navigation skips hidden vaults and uses the latest secret results', () => {
  const h = navigationHarness('vaults')
  h.items[1].hidden = true
  h.filter.focus()
  h.key('ArrowDown'); assert.equal(h.focused, h.items[0])
  h.key('ArrowDown'); assert.equal(h.focused, h.items[2])
  h.key('ArrowUp'); assert.equal(h.focused, h.items[0])
  h.items[0].hidden = true
  h.items[2].hidden = true
  h.filter.focus()
  assert.equal(h.key('ArrowDown'), false)
  assert.equal(h.key('ArrowUp'), false)
  assert.equal(h.focused, h.filter)
  const secrets = navigationHarness('secrets')
  const replacement = secrets.element('new-result')
  secrets.items.splice(0, 3, replacement)
  secrets.filter.focus()
  secrets.key('ArrowDown'); assert.equal(secrets.focused, replacement)
  secrets.key('ArrowDown'); assert.equal(secrets.focused, secrets.filter)
  secrets.key('ArrowUp'); assert.equal(secrets.focused, replacement)
  secrets.key('ArrowUp'); assert.equal(secrets.focused, secrets.filter)
})

test('arrow navigation leaves open editors, unrelated controls, modifiers and composition alone', () => {
  const h = navigationHarness('secrets')
  for (const target of [h.filter, h.items[0], h.element('secret-value')]) {
    h.setOpen(true)
    target.focus()
    assert.equal(h.key('ArrowDown'), false)
    assert.equal(h.key('ArrowUp'), false)
    assert.equal(h.focused, target)
  }
  h.setOpen(false)
  const unrelated = h.element('settings')
  unrelated.focus()
  assert.equal(h.key('ArrowDown'), false)
  assert.equal(h.focused, unrelated)
  h.filter.focus()
  for (const modifier of ['altKey', 'ctrlKey', 'metaKey', 'shiftKey', 'isComposing', 'defaultPrevented']) {
    const scrollCount = h.scrolls.length
    h.key('ArrowDown', {[modifier]: true})
    assert.equal(h.focused, h.filter)
    assert.equal(h.scrolls.length, scrollCount)
  }
})

test('search results retain a focused secret by identity or return focus to the filter', async () => {
  const h = await harness()
  const input = {value: 'term', focus() { h.document.activeElement = this }}
  const form = {id: '', action: '/vaults/production/secrets', dataset: {container: '#secrets'}, isConnected: true,
    getAttribute: () => 'POST', closest: () => null, matches: s => s === '.filter[data-container]',
    elements: {filter: input}, entries: () => [['filter', input.value]]}
  function item(id) {
    const panel = {dataset: {secretValue: '/vaults/production/' + id + '/value'}}
    const summary = {parentElement: panel, matches: s => s === '#secrets details.secret:not([open]) > summary',
      focus() { h.document.activeElement = this }}
    panel.querySelector = s => { assert.equal(s, 'summary'); return summary }
    return {panel, summary}
  }
  const original = item('id'), replacement = item('id'), unrelated = item('other')
  h.target.contains = node => node === original.summary || node === replacement.summary
  h.target.querySelectorAll = () => [unrelated.panel, replacement.panel]
  h.emit('submit', form)
  original.summary.focus()
  h.pending.shift().resolve({status: 200, ok: true, text: async () => 'results'}); await settle()
  assert.equal(h.document.activeElement, replacement.summary)
  h.target.querySelectorAll = () => [unrelated.panel]
  h.emit('submit', form)
  h.pending.shift().resolve({status: 200, ok: true, text: async () => 'changed results'}); await settle()
  assert.equal(h.document.activeElement, input)
  assert.deepEqual(h.errors, [])
})
