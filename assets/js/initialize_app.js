document.addEventListener("DOMContentLoaded", function() {
  var app = new App(document.querySelector("meta[name=x-csrf-token]").content)
  app.initialize()
  AutoSuggest(function() { app.navigate("/vaults") })
})
