// The security map: internet -> what stands in front -> server address -> host -> what it exposes. Everything
// starts folded; a click opens a node and shows what it can reach. All text goes in through textContent.
(() => {
  const root = document.getElementById("map");
  if (!root) {
    return;
  }
  const data = JSON.parse(root.dataset.map);
  const svg = root.querySelector("svg");
  const panel = root.querySelector(".map-panel");
  const onlyRisk = root.querySelector("#map-only-risk");
  const find = root.querySelector("#map-find");
  const SEVERITY = ["info", "low", "medium", "high", "critical"];
  // Where each column stands; `arrange` moves them so that no label runs into the next column.
  const COLUMN = { internet: 40, front: 140, address: 280, host: 450, detail: 720 };
  const COLUMNS = ["internet", "front", "address", "host", "detail"];
  const CHARACTER = 6.8;
  const GAP = 36;
  const ROW = 58;
  const PAGE = 30;
  const open = new Set(["internet"]);
  const shown = new Map(); // parent key -> how many children are drawn
  let selected = null;
  let chosen = null; // the entry of the path list that is shown
  const canvas = svg.parentElement;
  // The part of the drawing in the window: its top left corner and the zoom.
  const view = { x: 0, y: 0, scale: 1 };
  let content = { width: 1, height: 1 };
  const MIN_SCALE = 0.2;
  const MAX_SCALE = 2.5;
  let nodes = new Map();

  const hosts = data.hosts;
  const DIRECT = "Direct";
  const UNRESOLVED = "Does not resolve";
  const NO_ADDRESS = "No address";
  // Without an address, an outside name or a front there is nothing to reach: that is not a direct way in.
  const isReachable = (host) => host.front.length > 0 || host.ips.length > 0 || host.cnames.length > 0;
  const isDirect = (host) => !host.front.length && isReachable(host);
  const frontOf = (host) => host.front.join(", ") || (isReachable(host) ? DIRECT : UNRESOLVED);
  const addressOf = (host) => host.ips[0] || host.cnames[0] || NO_ADDRESS;
  const worst = (list) => list.reduce((max, host) => Math.max(max, host.sev), -1);
  const total = (list) => list.reduce((sum, host) => sum + host.findings, 0);
  const groupBy = (list, key) => {
    const groups = new Map();
    for (const host of list) {
      const name = key(host);
      if (!groups.has(name)) {
        groups.set(name, []);
      }
      groups.get(name).push(host);
    }
    // Worst first, then the busiest.
    return [...groups].sort((a, b) => worst(b[1]) - worst(a[1]) || b[1].length - a[1].length);
  };
  const shownHosts = () => (onlyRisk.checked ? hosts.filter((host) => host.sev >= 0) : hosts);
  // A chosen path is drawn alone: everything else would bury it.
  const visibleHosts = () => (chosen ? chosen.hosts : shownHosts());
  const plural = (count, word) => `${count} ${word}${count === 1 ? "" : "s"}`;

  // The tree of what is open. Shared things (a second address, a technology) are one node with several parents.
  function build() {
    nodes = new Map();
    const links = [];
    let row = 0;
    const add = (key, node, parent) => {
      let found = nodes.get(key);
      if (!found) {
        found = { key, parents: [], y: null, ...node };
        nodes.set(key, found);
      }
      if (parent && !found.parents.includes(parent.key)) {
        found.parents.push(parent.key);
        links.push([parent, found]);
      }
      return found;
    };
    const place = (node, children) => {
      if (children.length === 0) {
        row += 1;
        node.y = row * ROW;
      } else {
        node.y = (children[0].y + children[children.length - 1].y) / 2;
      }
    };
    const paged = (parent, items, make) => {
      const limit = shown.get(parent.key) || PAGE;
      const children = items.slice(0, limit).map(make).filter(Boolean);
      if (items.length > limit) {
        const more = add(
          `more:${parent.key}`,
          { kind: "more", column: children[0].column, label: `+${items.length - limit} more`, of: parent.key, sev: -1 },
          parent,
        );
        place(more, []);
        children.push(more);
      }
      return children;
    };

    const all = visibleHosts();
    const internet = add("internet", {
      kind: "internet", column: "internet", label: "Internet", hosts: all, sev: worst(all),
    });
    const fronts = paged(internet, groupBy(all, frontOf), ([name, members]) => {
      const front = add(`front:${name}`, {
        kind: "front", column: "front", label: name, hosts: members, sev: worst(members), count: members.length,
      }, internet);
      const addresses = open.has(front.key)
        ? paged(front, groupBy(members, addressOf), ([address, behind]) => hostsOf(front, address, behind))
        : [];
      place(front, addresses);
      return front;
    });
    place(internet, fronts);

    function hostsOf(front, address, behind) {
      const node = add(`address:${address}`, {
        kind: "address", column: "address", label: address,
        hosts: all.filter((host) => host.ips.includes(address) || addressOf(host) === address),
        sev: worst(behind), count: behind.length,
      }, front);
      if (node.y !== null) {
        return null;
      }
      const children = open.has(node.key)
        ? paged(node, [...behind].sort((a, b) => b.sev - a.sev || b.findings - a.findings), (host) => hostNode(node, host))
        : [];
      place(node, children);
      return node;
    }

    function hostNode(parent, host) {
      const node = add(`host:${host.id}`, {
        kind: "host", column: "host", label: host.name, hosts: [host], sev: host.sev, count: host.findings,
        takeover: host.takeover,
      }, parent);
      const details = [];
      if (open.has(node.key)) {
        const detail = (key, spec) => {
          const fresh = !nodes.has(key);
          const child = add(key, { column: "detail", ...spec }, node);
          if (fresh) {
            place(child, []);
            details.push(child);
          }
        };
        for (const finding of host.top) {
          detail(`finding:${finding.id}`, {
            kind: "finding", label: finding.title, sev: finding.sev, hosts: [host], finding: finding.id,
          });
        }
        for (const service of host.services) {
          detail(`service:${host.id}:${service}`, { kind: "service", label: service, sev: -1, hosts: [host] });
        }
        for (const tech of host.tech) {
          detail(`tech:${tech}`, {
            kind: "tech", label: tech, sev: -1, hosts: all.filter((other) => other.tech.includes(tech)),
          });
        }
        for (const name of host.cnames) {
          detail(`cname:${name}`, {
            kind: "name", label: name, sev: -1, hosts: all.filter((other) => other.cnames.includes(name)),
          });
        }
      }
      place(node, details);
      return node;
    }

    // Addresses a host also answers on.
    for (const node of [...nodes.values()].filter((node) => node.kind === "host")) {
      for (const ip of node.hosts[0].ips.slice(1)) {
        const other = nodes.get(`address:${ip}`);
        if (other) {
          links.push([other, node]);
          node.parents.push(other.key);
        }
      }
    }
    return { links, height: (row + 1) * ROW };
  }

  const NS = "http://www.w3.org/2000/svg";
  const element = (name, attributes, parent) => {
    const made = document.createElementNS(NS, name);
    for (const [key, value] of Object.entries(attributes)) {
      made.setAttribute(key, String(value));
    }
    parent.appendChild(made);
    return made;
  };
  const GLYPH = {
    internet: "WWW", front: "CDN", address: "IP", host: "HOST", service: "PORT", tech: "</>", name: "DNS",
    finding: "!", more: "...",
  };
  const GROUP_GLYPH = { [DIRECT]: "\u2192", [UNRESOLVED]: "?", [NO_ADDRESS]: "?" };
  const shorten = (text, max) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);

  // Everything on a way from the internet to the node, and everything the node leads to.
  function pathOf(key) {
    const keys = new Set([key]);
    const up = [key];
    while (up.length) {
      for (const parent of nodes.get(up.pop())?.parents || []) {
        if (!keys.has(parent)) {
          keys.add(parent);
          up.push(parent);
        }
      }
    }
    const down = new Set([key]);
    for (let grew = true; grew;) {
      grew = false;
      for (const node of nodes.values()) {
        if (!down.has(node.key) && node.parents.some((parent) => down.has(parent))) {
          down.add(node.key);
          grew = true;
        }
      }
    }
    return new Set([...keys, ...down]);
  }

  const labelOf = (node) => {
    const count = node.count > 1 || (node.kind === "host" && node.count) ? ` (${node.count})` : "";
    return shorten(node.label, node.column === "detail" ? 40 : 28) + count;
  };

  // Labels are centred on their node, except in the last column, where they stand right of it.
  function arrange() {
    const half = Object.fromEntries(COLUMNS.map((column) => [column, 17]));
    for (const node of nodes.values()) {
      if (node.column !== "detail") {
        half[node.column] = Math.max(half[node.column], (labelOf(node).length * CHARACTER) / 2);
      }
    }
    let x = half.internet + 10;
    let before = half.internet;
    COLUMN.internet = x;
    for (const column of COLUMNS.slice(1)) {
      x += before + half[column] + GAP;
      COLUMN[column] = x;
      before = half[column];
    }
  }

  function show() {
    const width = canvas.clientWidth || 800;
    const height = canvas.clientHeight || 600;
    svg.setAttribute("viewBox", `${view.x} ${view.y} ${width / view.scale} ${height / view.scale}`);
  }

  // Zooms about a point of the window, so what is under the pointer stays there.
  function zoom(factor, atX = canvas.clientWidth / 2, atY = canvas.clientHeight / 2) {
    const scale = Math.min(MAX_SCALE, Math.max(MIN_SCALE, view.scale * factor));
    view.x += atX / view.scale - atX / scale;
    view.y += atY / view.scale - atY / scale;
    view.scale = scale;
    show();
  }

  // The whole drawing if it stays readable, else its start.
  function fit() {
    const width = canvas.clientWidth || 800;
    const height = canvas.clientHeight || 600;
    view.scale = Math.min(1.2, Math.max(0.55, Math.min(width / content.width, height / content.height)));
    view.x = Math.min(0, (content.width - width / view.scale) / 2);
    // A tall map starts below the zoom buttons.
    view.y = Math.min(-48 / view.scale, (content.height - height / view.scale) / 2);
    show();
  }

  function centre(node) {
    view.x = COLUMN[node.column] - canvas.clientWidth / view.scale / 2;
    view.y = node.y - canvas.clientHeight / view.scale / 2;
    show();
  }

  function draw(focus) {
    const { links, height } = build();
    if (selected && !nodes.has(selected)) {
      selected = null;
    }
    const path = selected ? pathOf(selected) : null;
    arrange();
    svg.replaceChildren();
    const drawn = [...nodes.values()].map((node) => COLUMN[node.column] + (node.column === "detail" ? 330 : 140));
    content = { width: Math.max(...drawn), height };
    show();
    for (const [from, to] of links) {
      const x1 = COLUMN[from.column] + 17;
      const x2 = COLUMN[to.column] - 17;
      const middle = (x1 + x2) / 2;
      const classes = ["g-edge"];
      if (to.sev >= 3) {
        classes.push("risk");
      }
      if (to.parents[0] !== from.key) {
        classes.push("shared");
      }
      if (path && !(path.has(from.key) && path.has(to.key))) {
        classes.push("dim");
      }
      element("path", { class: classes.join(" "), d: `M${x1} ${from.y} C${middle} ${from.y} ${middle} ${to.y} ${x2} ${to.y}` }, svg);
    }
    for (const node of nodes.values()) {
      const classes = ["g-node", "map-node", `g-${node.kind === "name" ? "external" : node.kind === "address" ? "service" : node.kind}`];
      if (node.kind === "finding") {
        classes.push(`sev-fill-${SEVERITY[node.sev]}`);
      } else if (node.sev >= 2) {
        classes.push(`ring-${SEVERITY[node.sev]}`);
      }
      if (node.takeover) {
        classes.push("g-takeover");
      }
      if (node.key === selected) {
        classes.push("selected");
      }
      if (path && !path.has(node.key)) {
        classes.push("dim");
      }
      const group = element("g", { class: classes.join(" "), tabindex: 0, role: "button", "data-key": node.key }, svg);
      const x = COLUMN[node.column];
      element("title", {}, group).textContent = node.label;
      element("circle", { cx: x, cy: node.y, r: 16 }, group);
      element("text", { class: "g-glyph", x, y: node.y }, group).textContent =
        GROUP_GLYPH[node.label] || GLYPH[node.kind];
      const detail = node.column === "detail";
      const below = node.kind === "internet" || node.kind === "front";
      element("text", {
        class: "g-label",
        x: detail ? x + 24 : x,
        y: detail ? node.y + 4 : below ? node.y + 30 : node.y - 21,
        "text-anchor": detail ? "start" : "middle",
      }, group).textContent = labelOf(node);
    }
    if (focus) {
      const again = [...svg.querySelectorAll(".map-node")].find((group) => group.dataset.key === focus);
      again?.focus();
    }
    describe();
  }

  const line = (tag, text, className) => {
    const made = document.createElement(tag);
    made.textContent = text;
    if (className) {
      made.className = className;
    }
    panel.appendChild(made);
    return made;
  };
  const link = (list, text, href, className) => {
    const item = document.createElement("li");
    const anchor = document.createElement("a");
    anchor.textContent = text;
    anchor.href = href;
    item.appendChild(anchor);
    if (className) {
      item.className = className;
    }
    list.appendChild(item);
  };

  // What the selected node means for an attacker who holds it.
  function describe() {
    panel.replaceChildren();
    const node = selected && nodes.get(selected);
    if (!node) {
      if (chosen) {
        describePath();
      } else {
        line("p", "Choose a path, or select a node to see how it is reached and what else falls with it.", "muted");
      }
      return;
    }
    line("h2", node.label);
    let reach = node.hosts;
    if (node.kind === "host") {
      const [host] = node.hosts;
      reach = shownHosts().filter((other) => other.id === host.id || other.ips.some((ip) => host.ips.includes(ip)));
      line("p", isReachable(host)
        ? `Reached from the internet ${host.front.length ? `through ${frontOf(host)}` : "directly"}${host.ips.length ? `, at ${host.ips.join(", ")}` : ""}.`
        : "No address was found for this name, so there is no known way to reach it.");
      if (host.takeover) {
        line("p", "Its DNS name may be claimable by someone else.", "sev-high");
      }
    }
    const others = reach.length;
    const counted = `${plural(others, "host")}, with ${plural(total(reach), "open finding")}.`;
    // The internet and these groups are not things that somebody can take over.
    if (node.kind === "internet") {
      line("p", counted);
    } else if (node.label === DIRECT) {
      line("p", `Nothing was found in front of these hosts: ${counted}`);
    } else if (node.label === UNRESOLVED || node.label === NO_ADDRESS) {
      line("p", `No address was found for these names: ${counted}`);
    } else {
      line("h3", "If this is compromised");
      line("p", node.kind === "host" && others === 1
        ? "No other host shares its address."
        : `${plural(others, "host")} ${others === 1 ? "is" : "are"} in reach, with ${plural(total(reach), "open finding")}.`);
    }
    const hostList = line("ul", "");
    for (const host of [...reach].sort((a, b) => b.sev - a.sev).slice(0, 15)) {
      link(hostList, host.name, `${data.base}/assets/${host.id}`, host.sev >= 0 ? `sev-${SEVERITY[host.sev]}` : "");
    }
    const findings = reach.flatMap((host) => host.top.map((finding) => ({ ...finding, host: host.name })));
    if (findings.length) {
      line("h3", "Ways in");
      const list = line("ul", "");
      for (const finding of findings.sort((a, b) => b.sev - a.sev).slice(0, 10)) {
        link(list, `${finding.title} on ${finding.host}`, `${data.base}/findings/${finding.id}`, `sev-${SEVERITY[finding.sev]}`);
      }
    }
    if (node.kind === "host") {
      const list = line("ul", "");
      link(list, "Show only this asset", `${data.base}/attack-paths?asset=${node.hosts[0].id}`);
    }
  }

  // One entry per problem: the hosts whose worst finding is the same share one fix.
  const paths = groupBy(hosts.filter((host) => host.sev >= 3), (host) => host.top[0].title)
    .map(([title, members]) => ({
      title,
      hosts: members,
      sev: worst(members),
      direct: members.filter(isDirect).length,
    }))
    .sort((a, b) => b.sev - a.sev || b.direct - a.direct || b.hosts.length - a.hosts.length);

  const chain = (host) => ["Internet", frontOf(host), addressOf(host), host.name].join(" \u2192 ");

  // The steps of the chosen path, and what stops it.
  function describePath() {
    const [why, fix] = data.advice[chosen.title] || ["", ""];
    line("h2", chosen.title);
    if (why) {
      line("p", why);
    }
    const [first] = chosen.hosts;
    line("h3", "Steps");
    const steps = line("ol", "");
    for (const text of [
      first.front.length
        ? `The request passes ${frontOf(first)}. That protects only while the server behind it cannot be reached directly.`
        : isDirect(first)
          ? "Nothing stands in front: the server answers the internet itself."
          : "No way in is known now: the name does not resolve.",
      isReachable(first) ? `${first.name} points at ${addressOf(first)}.` : `No address was found for ${first.name}.`,
      first.services.length ? `It answers on ${first.services.join(", ")}.` : "No open port is recorded for it.",
      `The weakness: ${chosen.title}.`,
    ]) {
      const item = document.createElement("li");
      item.textContent = text;
      steps.appendChild(item);
    }
    if (fix) {
      line("h3", "How to stop it");
      line("p", fix);
    }
    line("h3", plural(chosen.hosts.length, "host"));
    const list = line("ul", "");
    for (const host of chosen.hosts) {
      link(list, host.name, `${data.base}/findings/${host.top[0].id}`);
    }
  }

  function choose(entry, button) {
    chosen = entry;
    selected = null;
    open.clear();
    open.add("internet");
    shown.clear();
    shown.set("internet", hosts.length);
    reveal(entry.hosts.slice(0, PAGE));
    for (const host of entry.hosts.slice(0, PAGE)) {
      shown.set(`front:${frontOf(host)}`, hosts.length);
      shown.set(`address:${addressOf(host)}`, hosts.length);
    }
    for (const other of root.querySelectorAll(".map-paths button")) {
      other.setAttribute("aria-pressed", String(other === button));
    }
    draw();
    fit();
  }

  const pathList = root.querySelector(".map-paths ol");
  for (const entry of paths) {
    const item = document.createElement("li");
    const button = document.createElement("button");
    button.type = "button";
    button.setAttribute("aria-pressed", "false");
    const part = (text, className) => {
      const span = document.createElement("span");
      span.textContent = text;
      span.className = className;
      button.appendChild(span);
    };
    part(SEVERITY[entry.sev], `badge sev-${SEVERITY[entry.sev]}`);
    part(entry.title, "path-title");
    part(entry.hosts.length === 1 ? chain(entry.hosts[0]) : `${entry.hosts.length} hosts, ${entry.direct} with nothing in front`, "muted");
    button.addEventListener("click", () => choose(entry, button));
    item.appendChild(button);
    pathList.appendChild(item);
  }
  if (!paths.length) {
    const item = document.createElement("li");
    item.textContent = "No host has an open high or critical finding.";
    pathList.appendChild(item);
  }

  function activate(key) {
    const node = nodes.get(key);
    if (!node) {
      return;
    }
    if (node.kind === "more") {
      shown.set(node.of, (shown.get(node.of) || PAGE) + PAGE);
      draw();
      return;
    }
    // The first click selects and opens; clicking the selected node again folds it.
    if (selected === key && open.has(key) && key !== "internet") {
      open.delete(key);
    } else {
      open.add(key);
    }
    selected = key;
    draw(key);
  }

  function reveal(hostList) {
    for (const host of hostList) {
      open.add(`front:${frontOf(host)}`);
      open.add(`address:${addressOf(host)}`);
    }
  }

  // Drag to move, wheel to zoom, as in other graph tools. A drag must not also count as a click on a node.
  let drag = null;
  let dragged = false;
  canvas.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) {
      return;
    }
    drag = { x: event.clientX, y: event.clientY, viewX: view.x, viewY: view.y };
    dragged = false;
  });
  canvas.addEventListener("pointermove", (event) => {
    if (!drag) {
      return;
    }
    const moveX = event.clientX - drag.x;
    const moveY = event.clientY - drag.y;
    if (!dragged && Math.hypot(moveX, moveY) < 5) {
      return;
    }
    if (!dragged) {
      dragged = true;
      canvas.setPointerCapture(event.pointerId);
      canvas.classList.add("dragging");
    }
    view.x = drag.viewX - moveX / view.scale;
    view.y = drag.viewY - moveY / view.scale;
    show();
  });
  for (const type of ["pointerup", "pointercancel"]) {
    canvas.addEventListener(type, () => {
      drag = null;
      canvas.classList.remove("dragging");
    });
  }
  canvas.addEventListener("wheel", (event) => {
    event.preventDefault();
    const box = canvas.getBoundingClientRect();
    zoom(Math.exp(-event.deltaY * 0.0015), event.clientX - box.left, event.clientY - box.top);
  }, { passive: false });
  canvas.addEventListener("keydown", (event) => {
    const step = { ArrowLeft: [-60, 0], ArrowRight: [60, 0], ArrowUp: [0, -60], ArrowDown: [0, 60] }[event.key];
    if (step) {
      event.preventDefault();
      view.x += step[0] / view.scale;
      view.y += step[1] / view.scale;
      show();
    } else if (event.key === "+" || event.key === "=") {
      zoom(1.25);
    } else if (event.key === "-") {
      zoom(0.8);
    } else if (event.key === "0") {
      fit();
    }
  });
  for (const button of root.querySelectorAll("[data-map-zoom]")) {
    button.addEventListener("click", () => {
      const action = button.dataset.mapZoom;
      if (action === "fit") {
        fit();
      } else if (action === "full") {
        if (document.fullscreenElement) {
          document.exitFullscreen();
        } else {
          root.requestFullscreen?.();
        }
      } else {
        zoom(action === "in" ? 1.25 : 0.8);
      }
    });
  }
  window.addEventListener("resize", show);
  document.addEventListener("fullscreenchange", () => fit());

  svg.addEventListener("click", (event) => {
    if (dragged) {
      return;
    }
    const group = event.target.closest(".map-node");
    if (group) {
      activate(group.dataset.key);
    }
  });
  svg.addEventListener("keydown", (event) => {
    const group = event.target.closest(".map-node");
    if (group && (event.key === "Enter" || event.key === " ")) {
      event.preventDefault();
      activate(group.dataset.key);
    }
  });
  onlyRisk.addEventListener("change", () => draw());
  const hostField = root.querySelector("#map-host");
  hostField.addEventListener("input", () => hostField.setCustomValidity(""));
  find.noValidate = true;
  find.addEventListener("submit", (event) => {
    event.preventDefault();
    const wanted = new FormData(find).get("host").trim().toLowerCase();
    const host = hosts.find((h) => h.name === wanted) || hosts.find((h) => wanted && h.name.includes(wanted));
    if (!host) {
      hostField.setCustomValidity("No host on the map matches.");
      hostField.reportValidity();
      return;
    }
    onlyRisk.checked = false;
    chosen = null;
    reveal([host]);
    for (const key of [`front:${frontOf(host)}`, `address:${addressOf(host)}`]) {
      shown.set(key, hosts.length);
    }
    shown.set("internet", hosts.length);
    selected = `host:${host.id}`;
    open.add(selected);
    draw(selected);
    centre(nodes.get(selected));
  });
  root.querySelector("[data-map-action='risk']").addEventListener("click", () => {
    reveal(visibleHosts().filter((host) => host.sev >= 3));
    draw();
    fit();
  });
  root.querySelector("[data-map-action='fold']").addEventListener("click", () => {
    open.clear();
    open.add("internet");
    shown.clear();
    selected = null;
    chosen = null;
    for (const other of root.querySelectorAll(".map-paths button")) {
      other.setAttribute("aria-pressed", "false");
    }
    draw();
    fit();
  });

  root.hidden = false;
  // One entry point says nothing on its own: open it.
  const entries = groupBy(hosts, frontOf);
  if (entries.length === 1) {
    open.add(`front:${entries[0][0]}`);
  }
  // One asset alone: show it opened up.
  if (hosts.length === 1) {
    reveal(hosts);
    open.add(`host:${hosts[0].id}`);
  }
  draw();
  fit();
})();
