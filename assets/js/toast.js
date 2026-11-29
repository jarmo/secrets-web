var Toast = (function() {
  function error(message) {
    document.querySelectorAll(".toast").forEach(function(toast) { toast.remove() })
    var toast = document.createElement("div")
    toast.className = "toast toast-error"
    toast.setAttribute("role", "alert")
    var text = document.createElement("p")
    text.textContent = message
    toast.appendChild(text)
    document.body.appendChild(toast)
  }

  return {error: error}
})()
