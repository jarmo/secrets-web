document.addEventListener("DOMContentLoaded", function() {
  var form = document.getElementById("activate")
  if (!form) return

  form.addEventListener("submit", function(event) {
    event.preventDefault()
    fetch(form.action, {
      method: "POST",
      body: new FormData(form),
      headers: {"X-Csrf-Token": document.querySelector('meta[name="x-csrf-token"]').content}
    }).then(function(response) {
      if (response.status === 429) throw "Too many attempts. Please try again in a minute."
      if (response.status !== 400 && response.status !== 412 && !response.ok) throw "Unable to activate account. Please try again."
      return response.text()
    }).then(function(html) {
      document.open()
      document.write(html)
      document.close()
    }).catch(function(error) {
      Toast.error(typeof error === "string" ? error : "Unable to activate account. Please try again.")
    })
  })
})
