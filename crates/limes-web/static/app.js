// Moves keyboard focus to the error summary so screen readers announce it and keyboard users start there.
const errorSummary = document.getElementById("error-summary");
if (errorSummary) {
  errorSummary.focus();
}

// Zoom for the security graph. The drawing comes from the server; this only changes its displayed size.
const graph = document.querySelector("#map-fallback svg.graph");
const graphTools = document.querySelector(".graph-tools");
if (graph && graphTools) {
  const width = Number(graph.dataset.width);
  const height = Number(graph.dataset.height);
  let scale = 1;
  graphTools.hidden = false;
  graphTools.addEventListener("click", (event) => {
    const button = event.target.closest("button[data-zoom]");
    if (!button) {
      return;
    }
    if (button.dataset.zoom === "fit") {
      scale = graph.parentElement.clientWidth / width;
    } else {
      scale *= button.dataset.zoom === "in" ? 1.25 : 0.8;
    }
    scale = Math.min(2.5, Math.max(0.3, scale));
    graph.setAttribute("width", String(width * scale));
    graph.setAttribute("height", String(height * scale));
  });
}
