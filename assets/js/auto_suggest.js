function AutoSuggest(returnToVaults) {
  var search = defer(function(event) {
    var target = event.target
    if (target.id === "filter" && target.isConnected) {
      var form = target.closest("form")
      form.querySelector("input[type='submit']").click()
    }
  })

  function syncClearButton(input) {
    var clear = input.closest(".filter").querySelector("[data-clear-filter]")
    if (clear) clear.hidden = !input.value
  }

  document.addEventListener('click', function(event) {
    var clear = event.target.closest("[data-clear-filter]")
    if (!clear) return
    var input = clear.closest(".filter").querySelector(".filter-input")
    input.value = ""
    input.dispatchEvent(new Event("input", {bubbles: true}))
    input.focus()
  })

  document.querySelectorAll(".filter-input").forEach(syncClearButton)

  document.addEventListener('input', function(event) {
    if (event.target.classList && event.target.classList.contains("filter-input")) syncClearButton(event.target)
    if (event.target.id === "vault-filter") {
      var filter = event.target.value.toLowerCase()
      document.querySelectorAll("#vaults .vault").forEach(function(vault) {
        vault.hidden = !vault.textContent.toLowerCase().includes(filter)
      })
    } else {
      search(event)
    }
  })

  window.addEventListener('keydown', function(event) {
    if (event.key !== "Escape") return
    var filter = document.getElementById("vault-filter") || document.getElementById("filter")
    // The vault route is authoritative, even when there is no filter or nav link.
    var canReturn = location.pathname.startsWith("/vaults/") && (!filter || filter.id === "filter")
    if (!filter && !canReturn) return
    event.preventDefault()
    event.stopImmediatePropagation()
    if (event.repeat) return
    if (filter && event.target !== filter) {
      filter.focus()
      return
    }
    if (filter && filter.value) {
      filter.value = ""
      filter.dispatchEvent(new Event("input", {bubbles: true}))
    } else if (canReturn) {
      // Navigate with App's in-memory tab token, without relying on a DOM link.
      returnToVaults()
    }
  }, true)

  function navigationItems() {
    var filter = document.getElementById("vault-filter") || document.getElementById("filter")
    if (!filter || document.querySelector("#add-secret[open], #secrets details.secret[open]")) return []
    var selector = filter.id === "vault-filter" ? "#vaults .vault:not([hidden]) > a" : "#secrets details.secret > summary"
    return [filter].concat(Array.from(document.querySelectorAll(selector)))
  }

  // Keep keyboard focus visible, including when using native Tab/Shift+Tab.
  document.addEventListener("focusin", function(event) {
    if (navigationItems().includes(event.target)) {
      event.target.scrollIntoView({block: "nearest", inline: "nearest"})
    }
  })

  document.addEventListener("keydown", function(event) {
    if (event.key !== "ArrowUp" && event.key !== "ArrowDown") return
    if (event.defaultPrevented || event.isComposing || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return
    var items = navigationItems()
    var index = items.indexOf(event.target)
    if (index === -1 || items.length < 2) return
    event.preventDefault()
    var direction = event.key === "ArrowDown" ? 1 : -1
    items[(index + direction + items.length) % items.length].focus({preventScroll: true})
  })

  document.addEventListener('keydown', function(event) {
    if (event.key !== "Enter") return

    if (event.target.id === "vault-filter") {
      event.preventDefault()
      var matches = document.querySelectorAll("#vaults .vault:not([hidden]) a")
      if (matches.length === 1) matches[0].click()
    } else if (event.target.id === "filter") {
      event.preventDefault()
      clearTimeout(deferTimeoutId)
      var form = event.target.closest("form")
      form.dataset.openSingle = "true"
      form.querySelector("input[type='submit']").click()
    }
  })

  var deferTimeoutId
  function defer(fn) {
    return function() {
      var args = arguments
      clearTimeout(deferTimeoutId)
      deferTimeoutId = setTimeout(function() { fn.apply(this, args) }, 500)
    }
  }
}
