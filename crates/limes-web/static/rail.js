// Loaded before the page is drawn, so that a collapsed sidebar does not open and close again on every page.
try {
  document.documentElement.classList.toggle("rail-collapsed", localStorage.getItem("rail") === "collapsed");
} catch {
  // Storage is off: the sidebar starts open.
}
