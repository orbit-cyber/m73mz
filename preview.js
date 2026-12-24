// This page is only a visual mockup of the m73mz desktop app's new look.
// The buttons and sidebar entries are not wired to anything; clicking one
// just says so, so nobody mistakes the mockup for the working app.
(function () {
  var toast = document.getElementById("toast");
  var timer = null;

  function showToast(message) {
    toast.textContent = message;
    toast.classList.add("show");
    window.clearTimeout(timer);
    timer = window.setTimeout(function () {
      toast.classList.remove("show");
    }, 2200);
  }

  var clickable = document.querySelectorAll(".nav-item, .btn:not([disabled])");
  for (var i = 0; i < clickable.length; i += 1) {
    clickable[i].addEventListener("click", function () {
      showToast("Visual mockup — this is only how the app looks.");
    });
  }
})();
