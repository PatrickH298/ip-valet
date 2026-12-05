// Fills in the address this page's own connection cannot show: for each
// address family the server could not see, it asks a host reachable over
// that family only. The host answers with the address it saw and a signed
// proof, which the register form sends back, so the server registers only
// addresses it saw itself. Without this script the page still registers
// the address of its own connection.
//
// Meanwhile the device panel says it is checking. Once every host has
// answered or failed, an "ipvalet:detected" event asks status.js to bring
// the panel up to date. Its detail puts back the server's own verdict, for
// the address of the page's connection, should that fail.
(function () {
  "use strict";
  var verdict = document.querySelector("#device .verdict[data-fallback-state]");
  var fallback = function () {
    if (!verdict || verdict.getAttribute("data-state") !== "checking") {
      return;
    }
    verdict.setAttribute("data-state", verdict.getAttribute("data-fallback-state"));
    verdict.querySelector(".verdict-title").textContent = verdict.getAttribute("data-fallback-title");
    verdict.querySelector(".verdict-line").textContent = verdict.getAttribute("data-fallback-line");
    // A Continue button leads once the device is registered.
    var next = document.querySelector("#device [data-continue]");
    var button = document.querySelector("#device [data-device-button]");
    if (next && button && verdict.getAttribute("data-fallback-state") === "registered") {
      next.classList.remove("secondary");
      button.classList.add("secondary");
    }
  };
  var form = document.getElementById("register");
  if (!form || !window.fetch || !window.URL || !window.CustomEvent) {
    fallback();
    return;
  }
  var token = form.getAttribute("data-detect-token");
  var rows = form.querySelectorAll(".addr-row[data-detect-url]");
  if (!rows.length) {
    fallback();
  }
  var left = rows.length;
  var settled = function () {
    left -= 1;
    if (left === 0) {
      document.dispatchEvent(new CustomEvent("ipvalet:detected", { detail: fallback }));
    }
  };
  Array.prototype.forEach.call(rows, function (row) {
    var out = row.querySelector(".addr");
    var select = row.querySelector("select");
    var url;
    try {
      url = new URL(row.getAttribute("data-detect-url"));
    } catch (e) {
      settled();
      return;
    }
    url.searchParams.set("t", token);
    row.setAttribute("data-state", "detecting");
    out.textContent = "Detecting…";
    var done = false;
    var finish = function () {
      if (!done) {
        done = true;
        settled();
      }
    };
    var fail = function () {
      if (done) {
        return;
      }
      row.setAttribute("data-state", "none");
      out.textContent = "Not detected";
      finish();
    };
    var timer = setTimeout(fail, 10000);
    fetch(url.toString(), { mode: "cors", credentials: "omit", cache: "no-store" })
      .then(function (r) {
        if (!r.ok) {
          throw new Error("status " + r.status);
        }
        return r.json();
      })
      .then(function (d) {
        clearTimeout(timer);
        // A host that answers over the other family is set up wrong:
        // its address belongs to the other row, which already has one.
        if (!d.address || !d.proof || d.family !== row.getAttribute("data-family")) {
          fail();
          return;
        }
        row.setAttribute("data-state", "detected");
        out.textContent = d.address;
        var tag = row.querySelector(".private-tag");
        if (tag) {
          tag.hidden = !d.private;
        }
        if (select) {
          select.disabled = false;
        }
        var proof = document.createElement("input");
        proof.type = "hidden";
        proof.name = "proof";
        proof.value = d.proof;
        form.appendChild(proof);
        if (done) {
          // An answer after the time-out: the panel was settled without it.
          document.dispatchEvent(new CustomEvent("ipvalet:detected", { detail: fallback }));
        }
        finish();
      })
      .catch(function () {
        clearTimeout(timer);
        fail();
      });
  });
})();
