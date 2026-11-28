// Progressive enhancement only. Every page works without this file.

// Headline widows: join the last 2 words of each heading with a no-break space, so a heading never
// ends on 1 stranded word. Skipped when the pair is long (over 24 characters) or when joining would
// push the heading wider than its box. Without JS, headings still wrap (balanced or greedy) as in CSS.
(() => {
  const headings = document.querySelectorAll(
    "h1, h2:not(.footer-heading):not(.visually-hidden), h3, .next-title, .family-name, .pager-title",
  );
  const bind = (root) => {
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode: (n) => (n.parentElement.closest(".tag") ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT),
    });
    let last = null;
    for (let n = walker.nextNode(); n; n = walker.nextNode()) if (/\S/.test(n.data)) last = n;
    if (!last) return null;
    const text = last.data.replace(/\s+$/, "");
    const cut = text.lastIndexOf(" ");
    if (cut < 0 || text.length - text.lastIndexOf(" ", cut - 1) - 1 > 24) return null;
    const before = last.data;
    last.data = text.slice(0, cut) + "\u00a0" + text.slice(cut + 1) + last.data.slice(text.length);
    return () => (last.data = before);
  };
  const run = () => {
    for (const h of headings) {
      // Headings that already carry a no-break space were joined by hand or at build time (render.ts).
      if (h.textContent.includes("\u00a0")) continue;
      for (const part of h.querySelectorAll(".line").length ? h.querySelectorAll(".line") : [h]) {
        const undo = bind(part);
        if (undo && h.scrollWidth > h.clientWidth + 1) undo();
      }
    }
  };
  (document.fonts ? document.fonts.ready : Promise.resolve()).then(run);
})();

// Floating header: html.is-floating once the page has scrolled past 4rem. Browsers with scroll-driven
// animations morph the header in CSS and ignore this; it is the fallback and the reduced-motion path.
// A sentinel watched by IntersectionObserver flips it, so there is no scroll listener and no jitter.
(() => {
  if (!("IntersectionObserver" in window)) return;
  const sentinel = document.createElement("div");
  sentinel.setAttribute("aria-hidden", "true");
  sentinel.style.cssText = "position:absolute;top:0;left:0;width:1px;height:4rem;pointer-events:none;visibility:hidden";
  document.body.prepend(sentinel);
  new IntersectionObserver(([entry]) => {
    document.documentElement.classList.toggle("is-floating", !entry.isIntersecting);
  }).observe(sentinel);
})();

// Compact menu: the <details> works without JS; this closes it on an outside click, on Escape, and
// when keyboard focus leaves it.
(() => {
  const menu = document.querySelector(".nav-menu");
  if (!menu) return;
  document.addEventListener("click", (event) => {
    if (menu.open && !menu.contains(event.target)) menu.open = false;
  });
  menu.addEventListener("focusout", (event) => {
    if (menu.open && !menu.contains(event.relatedTarget)) menu.open = false;
  });
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && menu.open) {
      menu.open = false;
      menu.querySelector("summary").focus();
    }
  });
})();

// Long inline code (over 24 characters) may break anywhere so it never overflows a phone column;
// shorter code stays on 1 line (styles.css). Hand-written pages also mark their long literals.
for (const code of document.querySelectorAll(".prose code:not(pre code)")) {
  if (code.textContent.length > 24) code.classList.add("code-wrap");
}

// Copy buttons on command blocks (pre.cmd). Without JS the commands stay selectable as usual.
(() => {
  if (!navigator.clipboard) return;
  for (const pre of document.querySelectorAll("pre.cmd")) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "copy-button";
    button.textContent = "Copy";
    button.setAttribute("aria-label", pre.dataset.copy === "code" ? "Copy this code" : "Copy these commands");
    button.addEventListener("click", async () => {
      const text = pre.querySelector("code").innerText.replace(/\n+$/, "");
      try {
        await navigator.clipboard.writeText(text + "\n");
        button.textContent = "Copied";
      } catch {
        button.textContent = "Select and copy";
      }
      setTimeout(() => (button.textContent = "Copy"), 2000);
    });
    const wrap = document.createElement("div");
    wrap.className = "cmd-wrap";
    pre.before(wrap);
    wrap.append(pre, button);
  }
})();

// On pages with an "On this page" list, mark the section currently in view.
(() => {
  const links = [...document.querySelectorAll('.toc a[href^="#"]')];
  if (!links.length || !("IntersectionObserver" in window)) return;

  const byId = new Map(links.map((link) => [link.getAttribute("href").slice(1), link]));
  const visible = new Set();

  const update = () => {
    const current = [...byId.keys()].find((id) => visible.has(id));
    for (const link of links) link.removeAttribute("aria-current");
    if (current) byId.get(current).setAttribute("aria-current", "true");
  };

  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) visible.add(entry.target.id);
        else visible.delete(entry.target.id);
      }
      update();
    },
    { rootMargin: "-90px 0px -55% 0px" },
  );

  for (const id of byId.keys()) {
    const section = document.getElementById(id);
    if (section) observer.observe(section);
  }
})();
