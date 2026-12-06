document.addEventListener("toggle", function(event) {
  var panel = event.target
  if (!panel.matches || !panel.open) return
  var group = panel.matches("#add-secret, #secrets details.secret") ? "#add-secret[open], #secrets details.secret[open]" :
    panel.matches("#add-passkey, #passkeys details.secret") ? "#add-passkey[open], #passkeys details.secret[open]" :
    panel.matches("details.settings-card") ? "details.settings-card[open]" : null
  if (!group) return

  document.querySelectorAll(group).forEach(function(other) {
    if (other !== panel) other.open = false
  })

  if (panel.matches("details.settings-card")) return
  var firstField = panel.querySelector('input[name="name"]')
  if (firstField) firstField.focus({preventScroll: true})
}, true)

function resetDeleteConfirmation(secret) {
  var confirmation = secret.querySelector(".delete-confirm-body")
  var toggle = secret.querySelector("[data-delete-toggle]")
  if (!confirmation || !toggle) return
  confirmation.hidden = true
  toggle.setAttribute("aria-expanded", "false")
  var input = confirmation.querySelector("[data-delete-name]")
  if (input) input.value = ""
  var submit = confirmation.querySelector('button[type="submit"]')
  if (submit) submit.disabled = true
}

document.addEventListener("toggle", function(event) {
  if (event.target.matches && event.target.matches("#secrets details.secret") && !event.target.open) {
    resetDeleteConfirmation(event.target)
  }
}, true)

document.addEventListener("click", function(event) {
  var toggle = event.target.closest("[data-delete-toggle]")
  if (!toggle) return
  var secret = toggle.closest("details.secret")
  var confirmation = secret.querySelector(".delete-confirm-body")
  if (!confirmation.hidden) {
    resetDeleteConfirmation(secret)
    toggle.focus({preventScroll: true})
    return
  }
  confirmation.hidden = false
  toggle.setAttribute("aria-expanded", "true")
  var input = confirmation.querySelector("[data-delete-name]")
  if (input) input.focus({preventScroll: true})
})

document.addEventListener("input", function(event) {
  if (!event.target.matches || !event.target.matches("[data-delete-name]")) return
  var form = event.target.closest("form")
  form.querySelector('button[type="submit"]').disabled = event.target.value !== event.target.dataset.deleteName
})

document.addEventListener("click", function(event) {
  if (!event.target.closest("[data-delete-cancel]")) return
  var secret = event.target.closest("details.secret")
  resetDeleteConfirmation(secret)
  secret.querySelector("[data-delete-toggle]").focus({preventScroll: true})
})

document.addEventListener("submit", function(event) {
  if (!event.target.matches || !event.target.matches("form.delete")) return
  var input = event.target.querySelector("[data-delete-name]")
  if (!input || input.value !== input.dataset.deleteName) event.preventDefault()
}, true)

window.addEventListener("keydown", function(event) {
  if (event.key !== "Escape") return
  var selector = "#add-secret[open], #secrets details.secret[open], #passkey-settings[open] #add-passkey[open], #passkey-settings[open] #passkeys details.secret[open]"
  var panel = event.target.closest(selector) || document.querySelector(selector)
  if (!panel) return
  event.preventDefault()
  event.stopImmediatePropagation()
  if (event.repeat) return
  panel.open = false
  if (panel.matches("#secrets details.secret")) resetDeleteConfirmation(panel)
  var filter = panel.matches("#add-secret, #secrets details.secret") && document.getElementById("filter")
  if (filter) filter.focus()
  else panel.querySelector("summary").focus({preventScroll: true})
}, true)
