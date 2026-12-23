// Moves keyboard focus to the error summary so screen readers announce it and keyboard users start there.
const errorSummary = document.getElementById("error-summary");
if (errorSummary) {
  errorSummary.focus();
}

// A one-time password link carries its code after the #, which browsers never send. Put it in the form and drop it
// from the address bar and the history.
const linkCode = document.getElementById("link-code");
if (linkCode && location.hash.length > 1) {
  linkCode.value = location.hash.slice(1);
  history.replaceState(null, "", location.pathname);
}
