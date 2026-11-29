// Browser presentation preferences stay local, never in authentication data.
var Preferences = (function() {
  var keys = {theme: "secrets-theme", auth: "secrets-auth-method"}

  function valid(key, value) {
    return key === "theme" && (value === "light" || value === "dark") || key === "auth" && (value === "password" || value === "passkey")
  }

  function get(key) {
    try {
      var value = localStorage.getItem(keys[key])
      return valid(key, value) ? value : null
    } catch (error) { return null }
  }

  function set(key, value) {
    if (!valid(key, value)) return
    try { localStorage.setItem(keys[key], value) } catch (error) {}
  }

  return {get: get, set: set}
})();

(function() {
  var savedTheme = Preferences.get("theme")
  var system = window.matchMedia("(prefers-color-scheme: dark)")

  function applyTheme(theme) {
    document.documentElement.dataset.activeTheme = theme
    document.documentElement.dataset.theme = theme
    var button = document.querySelector("[data-theme-toggle]")
    if (button) {
      var next = theme === "dark" ? "light" : "dark"
      button.setAttribute("aria-label", "Switch to " + next + " mode")
      button.setAttribute("title", "Switch to " + next + " mode")
    }
  }

  if (savedTheme === "light" || savedTheme === "dark") {
    applyTheme(savedTheme)
  } else {
    applyTheme(system.matches ? "dark" : "light")
    system.addEventListener("change", function(event) {
      if (savedTheme === null) applyTheme(event.matches ? "dark" : "light")
    })
  }

  document.addEventListener("DOMContentLoaded", function() {
    applyTheme(document.documentElement.dataset.activeTheme)
  })
  document.addEventListener("click", function(event) {
    if (!event.target.closest("[data-theme-toggle]")) return
    var next = document.documentElement.dataset.activeTheme === "dark" ? "light" : "dark"
    savedTheme = next
    applyTheme(next)
    Preferences.set("theme", next)
  })
})()
