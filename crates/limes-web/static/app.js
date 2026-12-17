// Moves keyboard focus to the error summary so screen readers announce it and keyboard users start there.
const errorSummary = document.getElementById("error-summary");
if (errorSummary) {
  errorSummary.focus();
}
