// Browser WebAuthn support is detected at use time, not by device or UA.
// All protocol verification and account key unwrapping happen on the server.
var Passkeys = (function() {
  function available() {
    return window.isSecureContext && !!window.PublicKeyCredential && !!navigator.credentials
  }

  function decode(value) {
    var binary = atob(value.replace(/-/g, "+").replace(/_/g, "/"))
    return Uint8Array.from(binary, function(character) { return character.charCodeAt(0) })
  }

  function encode(value) {
    var bytes = value instanceof ArrayBuffer ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
    var binary = ""
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
  }

  // Older browsers do not implement the Level 3 JSON conversion helpers.
  function publicKey(options) {
    var key = options.publicKey
    key.challenge = decode(key.challenge)
    if (key.user) key.user.id = decode(key.user.id)
    ;["allowCredentials", "excludeCredentials"].forEach(function(list) {
      if (key[list]) key[list].forEach(function(credential) { credential.id = decode(credential.id) })
    })
    var prf = key.extensions && key.extensions.prf
    if (prf && prf.eval) {
      prf.eval.first = decode(prf.eval.first)
      if (prf.eval.second) prf.eval.second = decode(prf.eval.second)
    }
    return key
  }

  function serialize(credential) {
    if (!credential) throw new Error("No passkey was selected.")
    var response = credential.response
    var result = {
      id: credential.id,
      rawId: encode(credential.rawId),
      type: credential.type,
      response: {clientDataJSON: encode(response.clientDataJSON)},
      clientExtensionResults: serializeExtension(credential.getClientExtensionResults())
    }
    if (credential.authenticatorAttachment) result.authenticatorAttachment = credential.authenticatorAttachment
    if (response.attestationObject) {
      result.response.attestationObject = encode(response.attestationObject)
      if (response.getTransports) result.response.transports = response.getTransports()
      if (response.getAuthenticatorData) result.response.authenticatorData = encode(response.getAuthenticatorData())
      if (response.getPublicKeyAlgorithm) result.response.publicKeyAlgorithm = response.getPublicKeyAlgorithm()
      if (response.getPublicKey) {
        var publicKey = response.getPublicKey()
        if (publicKey) result.response.publicKey = encode(publicKey)
      }
    } else {
      result.response.authenticatorData = encode(response.authenticatorData)
      result.response.signature = encode(response.signature)
      if (response.userHandle) result.response.userHandle = encode(response.userHandle)
    }
    return result
  }

  function serializeExtension(value) {
    if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) return encode(value)
    if (Array.isArray(value)) return value.map(serializeExtension)
    if (value && typeof value === "object") {
      var object = {}
      Object.keys(value).forEach(function(key) { object[key] = serializeExtension(value[key]) })
      return object
    }
    return value
  }

  async function post(send, path, payload) {
    var response = await send(path, JSON.stringify(payload))
    if (response.status === 204) return
    if (response.status === 200 && !response.redirected) return response.json()
    if (response.status === 429) throw new Error("Too many attempts. Please try again in a minute.")
    if (response.status === 400 && !response.redirected) throw new Error(await response.text())
    throw new Error("Passkey request failed. Please sign in again or use your password.")
  }

  async function assertCredential(options) {
    var credential = await navigator.credentials.get({publicKey: publicKey(options)})
    var result = serialize(credential)
    var prf = result.clientExtensionResults.prf
    if (!prf || !prf.results || !prf.results.first || decode(prf.results.first).length !== 32) {
      throw new Error("This authenticator does not support PRF passwordless unlocking. Use another passkey or your password.")
    }
    return result
  }

  async function login(send, username) {
    if (!available()) throw new Error("Passkeys are unavailable in this browser.")
    var begin = await post(send, "/login/passkey/begin", {username: username})
    var credential = await assertCredential(begin.options)
    await post(send, "/login/passkey/finish", {challenge: begin.challenge, credential: credential})
  }

  async function enroll(send, name, password) {
    if (!available()) throw new Error("Passkeys are unavailable in this browser.")
    var begin = await post(send, "/settings/passkeys/begin", {name: name, password: password})
    var created
    try {
      created = await navigator.credentials.create({publicKey: publicKey(begin.options)})
    } catch (error) {
      if (error.name === "InvalidStateError") {
        throw new Error("A passkey is already registered for your account with this device or passkey provider. Use a different one to add another passkey.")
      }
      throw error
    }
    var credential = serialize(created)
    var assertion = await post(send, "/settings/passkeys/register", {challenge: begin.challenge, credential: credential})
    var verified = await assertCredential(assertion.options)
    await post(send, "/settings/passkeys/finish", {challenge: assertion.challenge, credential: verified, password: password})
  }

  return {available: available, login: login, enroll: enroll, post: post}
})()
