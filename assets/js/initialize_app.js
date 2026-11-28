document.addEventListener("DOMContentLoaded", function() {
  new App(document.querySelector("meta[name=x-csrf-token]").content).initialize()
  AutoSuggest()
})
