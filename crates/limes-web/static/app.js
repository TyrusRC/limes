// First-party page behaviour. Everything here improves a page that also works without it.
document.documentElement.classList.add("has-script");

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

// A link to a form that waits in a drawer, such as /scans#start-scan, opens it.
function openLinkedDrawer() {
  const target = location.hash.length > 1 && document.getElementById(location.hash.slice(1));
  if (target && target.matches(".drawer[popover]") && target.showPopover) {
    target.showPopover();
    history.replaceState(null, "", location.pathname + location.search);
  } else if (target && target.matches("details")) {
    target.open = true;
  }
}
openLinkedDrawer();
addEventListener("hashchange", openLinkedDrawer);

// The menus of the rail close with Escape and when something else is used.
document.addEventListener("keydown", (event) => {
  const menu = event.key === "Escape" && event.target.closest?.(".menu[open]");
  if (menu) {
    menu.open = false;
    menu.querySelector("summary").focus();
  }
});
document.addEventListener("click", (event) => {
  for (const menu of document.querySelectorAll(".menu[open]")) {
    if (!menu.contains(event.target)) {
      menu.open = false;
    }
  }
});

// On small screens the stylesheet shows each row as a card with the column names beside the values. The roles keep it
// a table for screen readers, which would otherwise lose it to `display: block`.
function stackTable(table) {
  const heads = [...table.querySelectorAll("thead th")];
  if (heads.length < 2 || table.classList.contains("stacked")) {
    return;
  }
  table.setAttribute("role", "table");
  for (const group of table.querySelectorAll("thead, tbody")) {
    group.setAttribute("role", "rowgroup");
  }
  for (const row of table.rows) {
    row.setAttribute("role", "row");
  }
  for (const head of heads) {
    head.setAttribute("role", "columnheader");
  }
  for (const row of table.querySelectorAll("tbody tr")) {
    [...row.cells].forEach((cell, index) => {
      cell.setAttribute("role", cell.tagName === "TH" ? "rowheader" : "cell");
      cell.dataset.label = heads[index]?.textContent.trim() || "";
      const inner = document.createElement("div");
      inner.className = "cell";
      inner.append(...cell.childNodes);
      cell.append(inner);
      cell.classList.toggle("is-empty", !inner.textContent.trim() && !inner.querySelector("input, button, svg"));
    });
  }
  table.classList.add("stacked");
}

// A table that shows all its rows, marked with data-sortable, sorts by any column. `data-sort` on a cell is its key.
function makeSortable(table) {
  const heads = [...table.querySelectorAll("thead th")];
  const body = table.tBodies[0];
  if (!body || body.rows.length < 2) {
    return;
  }
  const keyOf = (row, column) => {
    const cell = row.cells[column];
    return cell.dataset.sort ?? cell.textContent.trim();
  };
  heads.forEach((head, column) => {
    if (head.dataset.sortable === "no" || head.querySelector(".visually-hidden")) {
      return;
    }
    const button = document.createElement("button");
    button.type = "button";
    button.className = "sort-button";
    button.append(...head.childNodes);
    const mark = document.createElement("span");
    mark.className = "sort-mark";
    button.append(mark);
    head.append(button);
    button.addEventListener("click", () => {
      const rows = [...body.rows];
      const isNumeric = rows.every((row) => {
        const key = keyOf(row, column);
        return key === "" || !Number.isNaN(Number(key));
      });
      // Numbers are most useful from the largest, words from A.
      const current = head.getAttribute("aria-sort");
      const descending = current ? current === "ascending" : isNumeric;
      rows.sort((a, b) => {
        const [x, y] = [keyOf(a, column), keyOf(b, column)];
        const order = isNumeric ? Number(x || -1) - Number(y || -1) : x.localeCompare(y);
        return descending ? -order : order;
      });
      heads.forEach((other) => other.removeAttribute("aria-sort"));
      head.setAttribute("aria-sort", descending ? "descending" : "ascending");
      body.append(...rows);
    });
  });
}

function prepareTables(root) {
  root.querySelectorAll("table").forEach(stackTable);
  root.querySelectorAll("table[data-sortable]").forEach(makeSortable);
}
prepareTables(document);
document.addEventListener("htmx:load", (event) => prepareTables(event.detail.elt));

// Says how many rows are selected and offers the actions on them only when there are some.
for (const bar of document.querySelectorAll("[data-selection]")) {
  const boxes = [...bar.closest("form").querySelectorAll(`input[name="${bar.dataset.selection}"]`)];
  const text = bar.querySelector("[data-selection-text]");
  const initial = text.textContent;
  const update = () => {
    const count = boxes.filter((box) => box.checked).length;
    text.textContent = count ? `${count} selected` : initial;
    bar.querySelectorAll("button").forEach((button) => {
      button.disabled = count === 0;
    });
  };
  bar.closest("form").addEventListener("change", update);
  update();
}

// Collapses the sidebar to its icons on wide screens and remembers the choice in this browser.
const railToggle = document.querySelector("[data-rail-toggle]");
if (railToggle) {
  const show = (collapsed) => {
    document.documentElement.classList.toggle("rail-collapsed", collapsed);
    const name = collapsed ? "Expand the sidebar" : "Collapse the sidebar";
    railToggle.setAttribute("aria-pressed", String(collapsed));
    railToggle.setAttribute("aria-label", name);
    railToggle.title = name;
  };
  show(document.documentElement.classList.contains("rail-collapsed"));
  railToggle.addEventListener("click", () => {
    const collapsed = !document.documentElement.classList.contains("rail-collapsed");
    show(collapsed);
    try {
      localStorage.setItem("rail", collapsed ? "collapsed" : "open");
    } catch {
      // Storage is off: the choice lasts until the next page.
    }
  });
}

/* Info hint toggle */
document.addEventListener("click", function(e) {
  var btn = e.target.closest(".info-toggle");
  if (btn) {
    var bubble = document.getElementById(btn.getAttribute("aria-controls"));
    if (bubble) {
      var show = bubble.hidden;
      bubble.hidden = !show;
      btn.setAttribute("aria-expanded", show ? "true" : "false");
    }
    e.stopPropagation();
    return;
  }
  /* Close open bubbles when clicking outside */
  document.querySelectorAll(".info-bubble:not([hidden])").forEach(function(b) {
    b.hidden = true;
    var t = document.querySelector('[aria-controls="' + b.id + '"]');
    if (t) t.setAttribute("aria-expanded", "false");
  });
});
