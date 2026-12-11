function App(csrfToken) {
  var tabToken
  var passkeyBusy = false
  var searchSequence = 0
  var valueRequests = new WeakMap()

  this.initialize = function() {
    configureLogin()
    localizeTimestamps(document)
    document.addEventListener("change", function(event) {
      if (event.target.id === "auth-method") updateLoginMethod(event.target.value)
    })
    document.addEventListener("submit", function(event) {
      if (event.defaultPrevented) return
      event.preventDefault()
      var form = event.target
      var method = form.getAttribute("method").toUpperCase()

      if (form.closest("[data-secret-value]") && method === "PUT" && form.elements.value.disabled) return

      if (form.id === "login") {
        login(form)
      } else if (form.dataset.passkeyAction) {
        managePasskey(form)
      } else if (form.matches(".filter[data-container]")) {
        searchList(form)
      } else {
        request(form.action, method, form.id === "logout" ? undefined : new FormData(form), form.dataset.container)
      }
    })

    document.addEventListener("toggle", function(event) {
      var panel = event.target
      if (!panel.matches || !panel.matches("[data-secret-value]")) return
      var value = panel.querySelector('textarea[name="value"]')
      var save = panel.querySelector('button[form]')
      var name = panel.querySelector('input[name="name"]')
      var remove = panel.querySelector("[data-delete-toggle]")
      if (!panel.open) {
        valueRequests.delete(panel)
        value.value = ""
        value.disabled = true
        value.placeholder = "Loading secret…"
        name.disabled = true
        save.disabled = true
        remove.disabled = true
        return
      }
      if (!tabToken || !value.disabled) return
      var token = {}
      valueRequests.set(panel, token)
      send(panel.dataset.secretValue, "GET").then(function(response) {
        if (!panel.isConnected || !panel.open || valueRequests.get(panel) !== token) return
        if ([401, 403, 412].includes(response.status) || response.redirected) return location.replace("/")
        if (!response.ok) throw new Error("Unable to load secret. Close and reopen it to retry.")
        return response.json().then(function(secret) {
          if (!tabToken || !panel.isConnected || !panel.open || valueRequests.get(panel) !== token) return
          name.value = secret.name
          name.disabled = false
          panel.querySelector(".secret-name").textContent = secret.name
          panel.querySelector(".delete-confirm-body strong").textContent = secret.name
          var confirmName = panel.querySelector("[data-delete-name]")
          confirmName.dataset.deleteName = secret.name
          confirmName.setAttribute("aria-label", "Type " + secret.name + " to confirm deletion")
          value.value = secret.value
          value.placeholder = ""
          value.disabled = false
          save.disabled = false
          remove.disabled = false
          if (document.activeElement === panel.querySelector("summary")) name.focus({preventScroll: true})
        })
      }).catch(function() {
        if (panel.isConnected && panel.open && valueRequests.get(panel) === token) {
          value.placeholder = "Unable to load secret"
          Toast.error("Unable to load secret. Close and reopen it to retry.")
        }
      })
    }, true)

    document.addEventListener("click", function(event) {
      if (!tabToken || event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return
      var link = event.target.closest("a[href]")
      if (!link || link.target || link.hasAttribute("download")) return
      var url = new URL(link.href)
      if (url.origin !== location.origin || !accountPage(url.pathname)) return
      event.preventDefault()
      navigate(url.href)
    })

    window.addEventListener("popstate", function() {
      if (!tabToken) return
      if (!accountPage(location.pathname)) return location.replace("/")
      showPage(location.href)
    })

    window.addEventListener("pagehide", function() {
      if (tabToken) document.body.replaceChildren()
      tabToken = null
    })
    window.addEventListener("pageshow", function(event) {
      if (event.persisted) location.replace("/")
    })

    setInterval(checkAccount, 5000)
    document.addEventListener("visibilitychange", function() {
      if (!document.hidden) checkAccount()
    })
  }

  // Use the same tab-authenticated navigation for links and keyboard shortcuts.
  function navigate(path) {
    if (!tabToken) return
    var url = new URL(path, location.href)
    if (url.origin !== location.origin || !accountPage(url.pathname)) return
    if (location.pathname === "/verify-password") history.replaceState(null, "", url.href)
    else history.pushState(null, "", url.href)
    return showPage(url.href)
  }

  this.navigate = navigate

  function searchList(form) {
    var seq = ++searchSequence
    var input = form.elements.filter
    var filter = input.value
    var target = document.querySelector(form.dataset.container)
    var openSingle = form.dataset.openSingle === "true"
    delete form.dataset.openSingle
    function current() {
      return tabToken && form.isConnected && target && target.isConnected && seq === searchSequence && input.value === filter
    }
    return send(form.action, "POST", new URLSearchParams(new FormData(form))).then(function(response) {
      if (!current()) return
      if (response.redirected || [401, 403, 404, 412].includes(response.status)) return location.replace("/")
      if (!response.ok) throw new Error("Search failed")
      return response.text().then(function(html) {
        if (!current()) return
        // A debounced search may finish after keyboard focus has moved into the list.
        var focused = document.activeElement
        var focusedSecret = focused && focused.matches("#secrets details.secret:not([open]) > summary") && target.contains(focused) ? focused.parentElement.dataset.secretValue : null
        var focusedVault = focused && focused.matches("#vaults .vault > a") && target.contains(focused) ? focused.href : null
        target.innerHTML = html
        localizeTimestamps(document)
        if (form.dataset.container === "#vaults") {
          var vaults = target.querySelectorAll(".vault > a")
          if (openSingle && vaults.length === 1) vaults[0].click()
          else if (focusedVault) {
            var replacementVault = Array.from(vaults).find(function(vault) { return vault.href === focusedVault })
            if (replacementVault) replacementVault.focus()
            else input.focus()
          }
          return
        }
        var matches = target.querySelectorAll(".secret")
        if (openSingle && matches.length === 1) {
          matches[0].open = true
          matches[0].querySelector("summary").focus()
        } else if (focusedSecret) {
          var replacement = Array.from(matches).find(function(secret) { return secret.dataset.secretValue === focusedSecret })
          if (replacement) replacement.querySelector("summary").focus()
          else input.focus()
        }
      })
    }).catch(function() {
      if (current()) Toast.error("Search failed. Please try again.")
    })
  }

  function newTabToken() {
    var bytes = new Uint8Array(32)
    crypto.getRandomValues(bytes)
    var binary = ""
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i])
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "")
  }

  function configureLogin(selectedMethod) {
    var method = document.getElementById("auth-method")
    if (!method) return
    if (!Passkeys.available()) {
      method.querySelector('option[value="passkey"]').disabled = true
      method.value = "password"
    } else {
      method.value = selectedMethod || Preferences.get("auth") || "password"
    }
    updateLoginMethod(method.value)
  }

  function updateLoginMethod(method) {
    var password = document.getElementById("password")
    if (!password) return
    var passkey = method === "passkey"
    password.closest(".field").hidden = passkey
    password.required = !passkey
    if (passkey) password.value = ""
    document.querySelector("#login button[type=submit]").textContent = passkey ? "Log in with passkey" : "Log in"
  }

  function completeLogin(token, method) {
    Preferences.set("auth", method)
    tabToken = token
    var path = method === "passkey" ? "/verify-password" : "/vaults"
    history.pushState(null, "", path)
    return showPage(path)
  }

  function passkeyError(error) {
    Toast.error(error.name === "NotAllowedError" ? "Passkey cancelled or unavailable. Try again or use your password." : (error.message || "Passkey operation failed."))
  }

  async function loginWithPasskey(form) {
    if (passkeyBusy) return
    passkeyBusy = true
    var token = newTabToken()
    var button = form.querySelector("button[type=submit]")
    button.disabled = true
    try {
      await Passkeys.login(function(path, body) { return send(path, "POST", body, token) }, form.elements.username.value)
      await completeLogin(token, "passkey")
    } catch (error) {
      passkeyError(error)
      var method = document.getElementById("auth-method")
      if (method && method.value === "passkey") form.elements.username.focus()
    } finally {
      passkeyBusy = false
      button.disabled = false
    }
  }

  async function managePasskey(form) {
    if (passkeyBusy || !tabToken) return
    passkeyBusy = true
    var button = form.querySelector("button[type=submit]")
    var password = form.elements.password.value
    form.elements.password.value = ""
    button.disabled = true
    var sendJSON = function(path, body) { return send(path, "POST", body) }
    try {
      if (form.dataset.passkeyAction === "enroll") {
        await Passkeys.enroll(sendJSON, form.elements.name.value, password)
      } else {
        var payload = {password: password}
        if (form.dataset.passkeyAction === "remove") payload.id = form.elements.id.value
        await Passkeys.post(sendJSON, form.action, payload)
      }
      if (form.dataset.passkeyAction === "verify") {
        history.replaceState(null, "", "/vaults")
        return await showPage("/vaults")
      }
      await showPage("/settings")
      var settings = document.getElementById("passkey-settings")
      if (settings) settings.open = true
    } catch (error) {
      passkeyError(error)
    } finally {
      password = ""
      passkeyBusy = false
      button.disabled = false
    }
  }

  function login(form) {
    var method = document.getElementById("auth-method")
    if (method && method.value === "passkey") return loginWithPasskey(form)
    if (passkeyBusy) return
    passkeyBusy = true
    var button = form.querySelector("button[type=submit]")
    button.disabled = true
    return request(form.action, "POST", new URLSearchParams(new FormData(form)), undefined, newTabToken()).finally(function() {
      passkeyBusy = false
      button.disabled = false
    })
  }

  function accountPage(path) {
    return path === "/vaults" || path.startsWith("/vaults/") || path === "/settings" || path === "/verify-password"
  }

  function send(path, method, body, pendingToken) {
    var headers = {"X-Csrf-Token": csrfToken}
    if (typeof body === "string") headers["Content-Type"] = "application/json"
    if (pendingToken || tabToken) headers["X-Tab-Token"] = pendingToken || tabToken
    var options = {method: method, body: body, headers: headers, credentials: "same-origin", cache: "no-store"}
    return fetch(path, options).then(function(response) {
      if (!pendingToken || response.status !== 412) return response
      return response.clone().text().then(function(html) {
        var token = new DOMParser().parseFromString(html, "text/html").querySelector('meta[name="x-csrf-token"]')
        if (!token || !token.content) return response
        csrfToken = token.content
        headers["X-Csrf-Token"] = csrfToken
        return fetch(path, options)
      })
    })
  }

  function showPage(path) {
    var requested = new URL(path, location.href)
    return send(requested.href, "GET").then(function(response) {
      if (!tabToken || location.pathname + location.search !== requested.pathname + requested.search) return
      var destination = new URL(response.url)
      if (!response.ok || destination.origin !== location.origin || !accountPage(destination.pathname)) return location.replace("/")
      return response.text().then(function(html) {
        if (tabToken && location.pathname + location.search === requested.pathname + requested.search) renderAccountPage(html, destination)
      })
    }).catch(function() {
      if (tabToken && location.pathname + location.search === requested.pathname + requested.search) location.replace("/")
    })
  }

  function renderAccountPage(html, url) {
    var page = new DOMParser().parseFromString(html, "text/html")
    if (!page.querySelector("main.app-shell") || !page.title) return location.replace("/")
    document.body.innerHTML = page.body.innerHTML
    localizeTimestamps(document)
    document.title = page.title
    var currentVault = document.querySelector('meta[name="x-vault-name"]')
    if (currentVault) currentVault.remove()
    var nextVault = page.querySelector('meta[name="x-vault-name"]')
    if (nextVault) document.head.appendChild(nextVault.cloneNode(true))
    var token = page.querySelector('meta[name="x-csrf-token"]')
    if (token) csrfToken = token.content
    history.replaceState(null, "", url.pathname + url.search)
    focusFirstField()
    window.scrollTo(0, 0)
  }

  function checkAccount() {
    if (!tabToken) return
    var vault = document.querySelector('meta[name="x-vault-name"]')
    var currentPage = location.pathname + location.search
    var path = "/session/status" + (vault ? "?vault=" + encodeURIComponent(vault.content) : "")
    send(path, "GET").then(function(response) {
      if (!tabToken || location.pathname + location.search !== currentPage) return
      if (response.status === 403) {
        history.replaceState(null, "", "/vaults")
        showPage("/vaults")
      } else if (response.status !== 204) {
        location.replace("/")
      }
    }).catch(function() {
      if (tabToken && location.pathname + location.search === currentPage) location.replace("/")
    })
  }

  function request(path, method, body, container, pendingToken) {
    var action = new URL(path, location.href).pathname
    return send(path, method, body, pendingToken).then(function(response) {
      if (response.status === 204) {
        if (action === "/login" && pendingToken) {
          return completeLogin(pendingToken, "password")
        }
        location.replace(action === "/logout" || action === "/settings/password" ? "/" : "/vaults")
        return
      }
      if (tabToken && [401, 403, 404, 412].includes(response.status)) return location.replace("/")
      if (response.redirected && !tabToken) return location.assign(response.url)
      if (action === "/settings/password" && response.status === 400) {
        return response.text().then(function(message) { throw message })
      }
      if (response.status === 429) throw "Too many attempts. Please try again in a minute."
      if (!response.ok && response.status !== 401) throw "Request failed! Please try again."
      return response.text().then(function(html) {
        if (tabToken && !container) {
          var destination = new URL(response.url)
          if (destination.origin !== location.origin || !accountPage(destination.pathname)) return location.replace("/")
          renderAccountPage(html, destination)
        } else {
          var target = container ? document.querySelector(container) : document.body
          var loginMethod = action === "/login" ? document.getElementById("auth-method") : null
          var selectedMethod = action === "/login" ? (loginMethod ? loginMethod.value : "password") : undefined
          if (target) {
            target.innerHTML = html
            localizeTimestamps(document)
          }
          configureLogin(selectedMethod)
          focusFirstField()
        }
      })
    }).catch(function(error) {
      Toast.error(typeof error === "string" ? error : "Request failed! Please try again.")
    })
  }

  function focusFirstField() {
    var method = document.getElementById("auth-method")
    if (method && method.value === "passkey") {
      document.getElementById("username").focus()
      return
    }
    var first = Array.from(document.querySelectorAll("input[autofocus]")).find(function(input) { return input.offsetParent })
    if (first) first.focus()
  }
}

// The server renders UTC as a fallback; use the browser's local timezone
// for the same fixed-width date and time format as the CLI.
function localizeTimestamps(root) {
  root.querySelectorAll("time.secret-date[datetime], time.passkey-date[datetime]").forEach(function(element) {
    var date = new Date(element.getAttribute("datetime"))
    if (Number.isNaN(date.getTime())) return
    function pad(value) { return String(value).padStart(2, "0") }
    element.textContent = String(date.getFullYear()).padStart(4, "0") + "-" + pad(date.getMonth() + 1) + "-" + pad(date.getDate()) + " " + pad(date.getHours()) + ":" + pad(date.getMinutes())
  })
}
