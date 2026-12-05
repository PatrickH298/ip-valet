// Keeps the page current while workers apply the person's registrations:
// as long as any is still being applied (or removed), it asks /status every
// few seconds and updates the states in place, the device panel with them.
// It stops once none is, after five minutes, or at the first error, such as
// an ended session. When detect.js has looked for the device's other
// address, it asks straight away, so that the panel covers that address
// too. Without it, reloading the page shows the same.
(function () {
  "use strict";
  if (!window.fetch) {
    return;
  }
  var settling = ["pending", "removing"];
  var started = Date.now();
  var timer = null;
  var slice = function (list) {
    return Array.prototype.slice.call(list);
  };
  var rows = function () {
    return slice(document.querySelectorAll("li[data-entry]"));
  };
  var waiting = function () {
    return rows().some(function (li) {
      return settling.indexOf(li.getAttribute("data-state")) >= 0;
    });
  };
  var update = function (entries) {
    var byID = {};
    entries.forEach(function (e) {
      byID[e.id] = e;
    });
    rows().forEach(function (li) {
      var e = byID[li.getAttribute("data-entry")];
      if (!e) {
        return;
      }
      li.setAttribute("data-state", e.state);
      var badge = li.querySelector(".badge");
      if (badge) {
        badge.className = "badge state-" + e.state;
        badge.textContent = e.label;
      }
      var detail = li.querySelector(".detail");
      if (detail) {
        detail.textContent = e.detail || "";
      }
    });
  };

  // The device panel.
  var el = function (tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) {
      e.className = cls;
    }
    if (text) {
      e.textContent = text;
    }
    return e;
  };
  var space = function (li) {
    li.appendChild(document.createTextNode(" "));
  };
  var place = function (p) {
    var li = el("li");
    li.setAttribute("data-entry", p.id);
    li.setAttribute("data-state", p.state);
    li.appendChild(el("strong", "", p.where));
    space(li);
    li.appendChild(el("span", "badge state-" + p.state, p.label));
    space(li);
    li.appendChild(el("span", "muted", p.expires));
    space(li);
    li.appendChild(el("small", "muted detail", p.detail));
    return li;
  };
  var device = function (d) {
    var panel = document.getElementById("device");
    if (!panel || !d) {
      return;
    }
    var verdict = panel.querySelector(".verdict");
    if (verdict) {
      verdict.setAttribute("data-state", d.state);
      verdict.querySelector(".verdict-title").textContent = d.title;
      verdict.querySelector(".verdict-line").textContent = d.line;
    }
    var button = panel.querySelector("[data-device-button]");
    if (button && d.button) {
      button.textContent = d.button;
    }
    // With a Continue button, it leads once the device is registered.
    var next = panel.querySelector("[data-continue]");
    if (next && button) {
      var ready = d.state === "registered";
      next.classList.toggle("secondary", !ready);
      button.classList.toggle("secondary", ready);
    }
    var covered = {};
    (d.families || []).forEach(function (f) {
      (f.prefixes || []).forEach(function (p) {
        covered[p] = true;
      });
      var list = panel.querySelector('.addr-row[data-family="' + f.family + '"] .device-places');
      if (!list) {
        return;
      }
      while (list.firstChild) {
        list.removeChild(list.firstChild);
      }
      if (!f.places || !f.places.length) {
        var none = el("li", "device-none");
        none.appendChild(el("span", "badge state-none", "Not registered"));
        list.appendChild(none);
        return;
      }
      f.places.forEach(function (p) {
        list.appendChild(place(p));
      });
    });
    // Mark the registrations that cover this device, and list them first.
    var regs = document.querySelector("ul.registrations");
    if (!regs) {
      return;
    }
    var mine = [];
    slice(regs.children).forEach(function (li) {
      var on = covered[li.getAttribute("data-prefix")] === true;
      var tag = li.querySelector(".device-tag");
      var name = li.querySelector(".reg-name");
      if (on && !tag && name) {
        name.appendChild(el("span", "tag device-tag", "this device"));
      }
      if (!on && tag) {
        tag.parentNode.removeChild(tag);
      }
      if (on) {
        mine.push(li);
      }
    });
    mine.reverse().forEach(function (li) {
      regs.insertBefore(li, regs.firstChild);
    });
  };

  var refresh = function (then, failed) {
    var proofs = slice(document.querySelectorAll('#register input[name="proof"]')).map(function (input) {
      return "proof=" + encodeURIComponent(input.value);
    });
    fetch("/status" + (proofs.length ? "?" + proofs.join("&") : ""), {
      credentials: "same-origin",
      cache: "no-store",
      headers: { Accept: "application/json" },
    })
      .then(function (r) {
        if (!r.ok || r.redirected) {
          throw new Error("status " + r.status);
        }
        return r.json();
      })
      .then(function (d) {
        update(d.entries || []);
        device(d.device);
        then();
      })
      .catch(function () {
        if (failed) {
          failed();
        }
      });
  };
  // One timer at a time, however the asking started.
  var schedule = function (ms) {
    if (timer === null) {
      timer = setTimeout(poll, ms);
    }
  };
  var poll = function () {
    timer = null;
    if (!waiting() || Date.now() - started > 5 * 60 * 1000) {
      return;
    }
    refresh(function () {
      schedule(3000);
    });
  };
  document.addEventListener("ipvalet:detected", function (ev) {
    refresh(
      function () {
        schedule(3000);
      },
      function () {
        if (typeof ev.detail === "function") {
          ev.detail();
        }
      }
    );
  });
  schedule(2000);
})();
