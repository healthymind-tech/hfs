/* Floating panels that escape their containers (hm/fix-clipped-menus).

   Every <details> dropdown in the console — the shared `.menu` (endpoint
   card ⋮, account, endpoint switcher, row menus, chart picker, …) and the
   non-modal `.addbox` panels — positions its panel `absolute` under its
   <summary>. That panel is clipped by any `overflow: hidden|auto` ancestor
   (an endpoint card, a table wrapper, a scrolling pane) and can sit under a
   later stacking context (a CodeMirror editor), and nothing keeps it inside
   the viewport.

   When such a <details> opens, this script lifts its panel out of the flow:
   it measures where the CSS put the panel relative to its summary, then
   shows the panel in the top layer (the native Popover API, `popover=manual`)
   — falling back to plain `position: fixed` where the API is missing — at
   that same offset, flipped above the trigger when there is no room below
   (or below when a drop-up has no room above), clamped inside the viewport,
   and capped to the free height with its own scrollbar when neither side
   fits. It follows the trigger on scroll and resize, and puts everything
   back when the <details> closes.

   The panel stays where it is in the DOM, so focus order, `box.contains()`
   outside-click checks, forms and htmx targets are unchanged; addbox.js still
   owns Esc / outside-click / focus return for `.menu` and `.addbox`, and this
   script does the same for any other floated <details>. Without JavaScript
   nothing changes: the panels open in place as before.

   Opt out with `data-float="off"` on the <details>. A modal add-box
   (`.addbox--modal`, a centred dialog) is left alone. */
(function () {
  "use strict";

  var MARGIN = 8; // minimum distance kept from every viewport edge
  var HAS_POPOVER = typeof HTMLElement !== "undefined" &&
    Object.prototype.hasOwnProperty.call(HTMLElement.prototype, "popover");
  var floating = []; // { box, panel, summary, dx, gap, below, width }
  var frame = 0;

  function panelOf(box) {
    for (var i = 0; i < box.children.length; i++) {
      if (box.children[i].tagName !== "SUMMARY") return box.children[i];
    }
    return null;
  }

  function summaryOf(box) {
    for (var i = 0; i < box.children.length; i++) {
      if (box.children[i].tagName === "SUMMARY") return box.children[i];
    }
    return null;
  }

  function entryFor(box) {
    for (var i = 0; i < floating.length; i++) if (floating[i].box === box) return floating[i];
    return null;
  }

  /* Where the CSS laid the panel out, ignoring transforms: an opening
     animation (`hm-pop` scales from 0.96) must not shrink the measured box. */
  function layoutRect(panel) {
    var op = panel.offsetParent;
    var width = panel.offsetWidth;
    var height = panel.offsetHeight;
    if (!op) {
      var r = panel.getBoundingClientRect();
      return { left: r.left, top: r.top, width: width, height: height, bottom: r.top + height };
    }
    var o = op.getBoundingClientRect();
    var left = o.left + op.clientLeft + panel.offsetLeft - op.scrollLeft;
    var top = o.top + op.clientTop + panel.offsetTop - op.scrollTop;
    return { left: left, top: top, width: width, height: height, bottom: top + height };
  }

  function lift(box) {
    if (entryFor(box) || box.getAttribute("data-float") === "off") return;
    var panel = panelOf(box);
    var summary = summaryOf(box);
    if (!panel || !summary) return;
    var position = window.getComputedStyle(panel).position;
    // `absolute` is the drop-down every menu uses; `fixed` is what some
    // phone rules switch a wide panel to (`.content .menu__panel--right`),
    // still hanging from its static position and still able to run off the
    // bottom. A modal add-box is a dialog, not a drop-down.
    if (position !== "absolute" && !(position === "fixed" && !box.matches(".addbox--modal"))) return;
    var trig = summary.getBoundingClientRect();
    var nat = layoutRect(panel);
    if (!nat.width && !nat.height) return;
    // Where the CSS hangs the panel: under the trigger, over it, or beside
    // it (a flyout such as the collapsed sidebar's endpoint switcher, whose
    // panel opens to the right of the rail level with its trigger). A side
    // panel keeps its own vertical offset; only a drop-down/drop-up flips.
    var side = nat.top < trig.bottom - 1 && nat.bottom > trig.top + 1;
    var below = nat.top >= trig.top + trig.height / 2;
    var entry = {
      box: box,
      panel: panel,
      summary: summary,
      dx: nat.left - trig.left,
      dy: nat.top - trig.top,
      side: side,
      gap: Math.max(0, below ? nat.top - trig.bottom : trig.top - nat.bottom),
      below: below,
      width: nat.width,
      style: panel.getAttribute("style")
    };
    floating.push(entry);
    panel.setAttribute("data-floating", side ? "side" : below ? "below" : "above");
    var s = panel.style;
    s.position = "fixed";
    s.inset = "auto";
    s.margin = "0";
    s.minWidth = "0";
    s.width = entry.width + "px";
    s.maxWidth = "calc(100vw - " + 2 * MARGIN + "px)";
    if (HAS_POPOVER) {
      panel.setAttribute("popover", "manual");
      try { panel.showPopover(); } catch (e) { /* already shown / detached */ }
    }
    place(entry);
    if (floating.length === 1) listen(true);
    if (window.ResizeObserver) {
      entry.observer = new ResizeObserver(function () { schedule(); });
      entry.observer.observe(panel);
    }
  }

  function drop(entry) {
    var i = floating.indexOf(entry);
    if (i < 0) return;
    floating.splice(i, 1);
    var panel = entry.panel;
    if (entry.observer) entry.observer.disconnect();
    if (HAS_POPOVER && panel.hasAttribute("popover")) {
      try { panel.hidePopover(); } catch (e) { /* not showing */ }
      panel.removeAttribute("popover");
    }
    panel.removeAttribute("data-floating");
    // Back to exactly the inline style the panel had before it was lifted.
    if (entry.style === null) panel.removeAttribute("style");
    else panel.setAttribute("style", entry.style);
    if (!floating.length) listen(false);
  }

  function place(entry) {
    var panel = entry.panel;
    if (!entry.box.isConnected || !entry.box.open) { drop(entry); return; }
    var vw = document.documentElement.clientWidth || window.innerWidth;
    var vh = window.innerHeight;
    var trig = entry.summary.getBoundingClientRect();
    // The trigger scrolled out of view: a menu hanging from nothing is noise.
    if (trig.bottom < 0 || trig.top > vh || (!trig.width && !trig.height)) {
      entry.box.open = false;
      return;
    }
    var s = panel.style;
    s.maxHeight = "";
    s.overflowY = "";
    var width = Math.min(entry.width, vw - 2 * MARGIN);
    var height = Math.max(panel.scrollHeight, panel.offsetHeight);
    // Keep the CSS's own horizontal offset, then clamp inside the viewport.
    var left = Math.max(MARGIN, Math.min(trig.left + entry.dx, vw - MARGIN - width));
    if (entry.side) {
      // Level with the trigger as the CSS put it, slid up just enough to
      // stay on screen, capped to the viewport height when even that fails.
      if (height > vh - 2 * MARGIN) {
        height = vh - 2 * MARGIN;
        s.maxHeight = height + "px";
        s.overflowY = "auto";
      }
      var sideTop = Math.max(MARGIN, Math.min(trig.top + entry.dy, vh - MARGIN - height));
      s.left = Math.round(left) + "px";
      s.top = Math.round(sideTop) + "px";
      return;
    }
    var roomBelow = vh - trig.bottom - entry.gap - MARGIN;
    var roomAbove = trig.top - entry.gap - MARGIN;
    var below = entry.below;
    if (below && height > roomBelow && roomAbove > roomBelow) below = false;
    else if (!below && height > roomAbove && roomBelow > roomAbove) below = true;
    var room = below ? roomBelow : roomAbove;
    if (height > room) {
      s.maxHeight = Math.max(room, 80) + "px";
      s.overflowY = "auto";
      height = Math.max(room, 80);
    }
    var top = below ? trig.bottom + entry.gap : trig.top - entry.gap - height;
    top = Math.max(MARGIN, Math.min(top, vh - MARGIN - height));
    s.left = Math.round(left) + "px";
    s.top = Math.round(top) + "px";
    panel.setAttribute("data-floating", below ? "below" : "above");
  }

  function placeAll() {
    frame = 0;
    floating.slice().forEach(place);
  }

  function schedule() {
    if (!frame) frame = window.requestAnimationFrame(placeAll);
  }

  function listen(on) {
    var method = on ? "addEventListener" : "removeEventListener";
    window[method]("scroll", schedule, true);
    window[method]("resize", schedule);
  }

  document.addEventListener("toggle", function (event) {
    var box = event.target;
    if (!box || box.tagName !== "DETAILS") return;
    if (box.open) {
      lift(box);
    } else {
      var entry = entryFor(box);
      if (entry) drop(entry);
    }
  }, true);

  /* A <details> rendered open, or reopened by script before this ran. */
  document.querySelectorAll("details[open]").forEach(lift);

  /* An htmx swap that removes an open menu leaves its entry behind. */
  document.addEventListener("htmx:afterSwap", function () {
    floating.slice().forEach(function (entry) {
      if (!entry.box.isConnected) drop(entry);
    });
  });

  /* Esc and outside clicks for floated <details> addbox.js does not own. */
  function foreign(entry) {
    return !entry.box.matches(".menu, .addbox");
  }

  document.addEventListener("keydown", function (event) {
    if (event.key !== "Escape" || event.defaultPrevented) return;
    var open = floating.filter(foreign);
    if (!open.length) return;
    event.preventDefault();
    open.forEach(function (entry) {
      var refocus = entry.box.contains(document.activeElement);
      entry.box.open = false;
      if (refocus) entry.summary.focus();
    });
  });

  document.addEventListener("click", function (event) {
    floating.filter(foreign).forEach(function (entry) {
      if (!entry.box.contains(event.target)) entry.box.open = false;
    });
  });

  window.HfsMenuFloat = { refresh: placeAll };
})();
