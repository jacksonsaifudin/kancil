"use strict";
document.body.classList.add("loaded");

/* reveal on scroll */
(function () {
  var els = document.querySelectorAll(".rv");
  if (!("IntersectionObserver" in window) ||
      window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    els.forEach(function (e) { e.classList.add("in"); });
    return;
  }
  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (en) {
      if (en.isIntersecting) { en.target.classList.add("in"); io.unobserve(en.target); }
    });
  }, { threshold: 0.12, rootMargin: "0px 0px -6% 0px" });
  els.forEach(function (e) { io.observe(e); });
})();

/* count-up stats */
(function () {
  var els = document.querySelectorAll("[data-count]");
  if (!els.length) return;
  var reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  function run(el) {
    var target = parseFloat(el.getAttribute("data-count"));
    var dec = parseInt(el.getAttribute("data-decimals") || "0", 10);
    if (reduced || !isFinite(target)) { el.textContent = target.toFixed(dec); return; }
    var t0 = null;
    function frame(t) {
      if (!t0) t0 = t;
      var p = Math.min(1, (t - t0) / 1100);
      var eased = 1 - Math.pow(1 - p, 3);
      el.textContent = (target * eased).toFixed(dec);
      if (p < 1) requestAnimationFrame(frame);
    }
    requestAnimationFrame(frame);
  }
  if (!("IntersectionObserver" in window)) { els.forEach(run); return; }
  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (en) {
      if (en.isIntersecting) { run(en.target); io.unobserve(en.target); }
    });
  }, { threshold: 0.4 });
  els.forEach(function (e) { io.observe(e); });
})();

function copyText(text, done) {
  function fallback() {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); done(true); } catch (e) { done(false); }
    ta.remove();
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(function () { done(true); }, fallback);
  } else fallback();
}

/* ---------- budget calculator ---------- */
(function () {
  var FIELDS = ["pin", "pout", "tin", "tout", "agents", "calls", "cap"];
  if (!document.getElementById("pin")) return;
  var $ = function (id) { return document.getElementById(id); };
  var money = function (v, dec) {
    return "$" + v.toLocaleString("en-US", {
      minimumFractionDigits: dec, maximumFractionDigits: dec
    });
  };
  function val(id) {
    var v = parseFloat($(id).value);
    return isFinite(v) && v > 0 ? v : 0;
  }
  function currentPreset() {
    var active = document.querySelector('.preset[aria-pressed="true"]');
    return active ? active.getAttribute("data-preset") : "custom";
  }
  function setPreset(name) {
    document.querySelectorAll(".preset").forEach(function (b) {
      b.setAttribute("aria-pressed", b.getAttribute("data-preset") === name ? "true" : "false");
    });
  }
  function calc() {
    var pin = val("pin"), pout = val("pout"), tin = val("tin"), tout = val("tout");
    var agents = Math.max(1, val("agents")), calls = val("calls"), cap = val("cap");
    var perCall = (pin * tin + pout * tout) / 1e6;
    var callsPerDay = agents * calls;
    var perDay = perCall * callsPerDay;
    var perMonth = perDay * 30;
    var untilCap = perCall > 0 && cap > 0 ? Math.floor(cap / perCall) : 0;
    var pct = cap > 0 ? (perDay / cap) * 100 : 0;

    $("perDay").textContent = money(perDay, 2);
    $("perCall").textContent = money(perCall, 4);
    $("perMonth").textContent = money(perMonth, 2);
    $("untilCap").textContent = untilCap.toLocaleString("en-US");
    $("callsPerDay").textContent = Math.round(callsPerDay).toLocaleString("en-US");
    $("capPct").textContent = Math.round(pct) + "% of " + money(cap, 2);

    var fill = $("meterFill");
    fill.style.transform = "scaleX(" + Math.min(1, pct / 100) + ")";
    fill.className = "meter-fill " + (pct > 100 ? "over" : pct > 75 ? "" : "safe");
    $("capMeter").setAttribute("aria-valuenow", String(Math.min(100, Math.round(pct))));

    var verdict = $("verdict");
    if (perDay === 0) {
      verdict.className = "verdict";
      verdict.textContent = "Set your prices and call volume. The damage shows up here.";
    } else if (pct > 100) {
      verdict.className = "verdict bad";
      verdict.textContent = "Over the cap. At this pace the team burns " + money(perDay, 2) +
        " a day against a " + money(cap, 2) + " line — Kancil would refuse the calls that cross it.";
    } else if (pct > 75) {
      verdict.className = "verdict warn";
      verdict.textContent = "Close to the line. One runaway loop eats the rest of the day. " +
        "The cap is doing real work here — keep it hard.";
    } else {
      verdict.className = "verdict ok";
      verdict.textContent = "Inside the cap with room to spare. Keep it that way — enforce it in code, not in hope.";
    }

    /* 30-day cumulative chart against the monthly cap allowance */
    var bars = $("chartBars");
    if (bars) {
      var allowance = cap * 30;
      var html = "";
      for (var d = 1; d <= 30; d++) {
        var cum = perDay * d;
        var h = allowance > 0 ? Math.max(3, Math.min(100, (cum / allowance) * 100)) : 3;
        html += '<i class="' + (cum > allowance && allowance > 0 ? "over" : "") +
          '" style="height:' + h + '%"></i>';
      }
      bars.innerHTML = html;
      $("chartNote").textContent = money(perMonth, 2) + " by day 30 · cap allows " +
        money(allowance, 0);
    }

    var perTask = Math.max(0.01, perCall * 10);
    $("toml").textContent =
      "# kancil.toml — hard caps, enforced before every provider call\n" +
      "[budget]\n" +
      "max_cost_usd_per_day = " + cap.toFixed(2) + "\n" +
      "max_cost_usd_per_task = " + perTask.toFixed(2) + "\n" +
      "\n" +
      "# estimated from your numbers: " + money(perCall, 4) + " per call, " +
      Math.round(callsPerDay) + " calls/day across " + Math.round(agents) + " agents";
  }
  function syncPair(id, fromRange) {
    var num = $(id), range = $(id + "Range");
    if (!range) return;
    if (fromRange) num.value = range.value;
    else range.value = Math.min(parseFloat(range.max), Math.max(parseFloat(range.min), val(id)));
  }
  FIELDS.forEach(function (id) {
    $(id).addEventListener("input", function () {
      syncPair(id, false);
      if (id === "pin" || id === "pout") setPreset("custom");
      calc();
    });
    var range = $(id + "Range");
    if (range) range.addEventListener("input", function () {
      syncPair(id, true);
      if (id === "pin" || id === "pout") setPreset("custom");
      calc();
    });
  });
  document.querySelectorAll(".preset").forEach(function (b) {
    b.addEventListener("click", function () {
      setPreset(b.getAttribute("data-preset"));
      if (b.hasAttribute("data-pin")) {
        $("pin").value = b.getAttribute("data-pin");
        $("pout").value = b.getAttribute("data-pout");
        syncPair("pin", false); syncPair("pout", false);
      }
      calc();
    });
  });

  var statusTimer;
  function showStatus(msg) {
    var s = $("status");
    s.textContent = msg;
    clearTimeout(statusTimer);
    statusTimer = setTimeout(function () { s.textContent = ""; }, 4200);
  }
  $("copyBtn").addEventListener("click", function () {
    copyText($("toml").textContent, function (ok) {
      showStatus(ok ? "Copied. Go enforce it." : "Copy failed — select the text manually.");
    });
  });
  $("shareBtn").addEventListener("click", function () {
    var q = new URLSearchParams();
    FIELDS.forEach(function (id) { q.set(id, $(id).value); });
    q.set("preset", currentPreset());
    var url = location.origin + location.pathname + "?" + q.toString() + "#calculator";
    try { history.replaceState(null, "", url); } catch (e) {}
    copyText(url, function (ok) {
      showStatus(ok ? "Share link copied — your numbers ride in the URL."
                    : "Copy failed — the URL in your address bar has your numbers.");
    });
  });
  $("downloadBtn").addEventListener("click", function () {
    var blob = new Blob([$("toml").textContent + "\n"], { type: "text/plain;charset=utf-8" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "kancil.toml";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 800);
    showStatus("kancil.toml downloaded.");
  });

  /* restore from share link */
  var q = new URLSearchParams(location.search);
  var touched = false;
  FIELDS.forEach(function (id) {
    if (q.has(id)) {
      var v = parseFloat(q.get(id));
      if (isFinite(v) && v >= 0 && v <= 10000000) { $(id).value = v; touched = true; }
    }
  });
  var preset = q.get("preset");
  if (preset && ["cheap", "mid", "frontier", "custom"].indexOf(preset) >= 0) setPreset(preset);
  else if (touched) setPreset("custom");
  FIELDS.forEach(function (id) { syncPair(id, false); });
  calc();
})();

/* ---------- ultra steps ---------- */
(function () {
  var c1 = document.getElementById("c1");
  if (!c1) return;
  var c2 = document.getElementById("c2");
  var post = document.getElementById("post");
  var KEY = "kancil-ultra-progress";
  var $ = function (id) { return document.getElementById(id); };

  function postOk() {
    return /^https:\/\/(x\.com|twitter\.com)\/[^/\s]+\/status\/\d+/.test(post.value.trim());
  }
  function render() {
    var done = [c1.checked, c2.checked, postOk()];
    var n = done.filter(Boolean).length;
    $("progressText").textContent = n + " of 3 done";
    $("progressFill").style.width = (n / 3 * 100) + "%";
    ["card1", "card2", "card3"].forEach(function (id, i) {
      $(id).classList.toggle("done", done[i]);
    });
    var hint = $("postHint");
    if (!post.value.trim()) {
      hint.className = "hint";
      hint.textContent = "Paste the link to your post. It stays in your browser — nothing is sent anywhere.";
      post.className = "post-in";
    } else if (postOk()) {
      hint.className = "hint good";
      hint.textContent = "That link looks right. Step 3 done.";
      post.className = "post-in valid";
    } else {
      hint.className = "hint bad";
      hint.textContent = "That does not look like an X post link yet — it should contain /status/ and a number.";
      post.className = "post-in invalid";
    }
    var open = n === 3;
    document.querySelectorAll(".form-card .btn").forEach(function (b) {
      b.setAttribute("aria-disabled", open ? "false" : "true");
      if (open) b.removeAttribute("tabindex"); else b.setAttribute("tabindex", "-1");
    });
    var tag = $("lockTag");
    tag.textContent = open ? "Unlocked" : "Locked";
    tag.className = "tag" + (open ? " open" : "");
    $("unlockHint").textContent = open
      ? "All three done. Apply with your real project — approval is decided by OpenAI and Anthropic, not by this page."
      : "Finish all three steps and the official forms unlock below.";
    try {
      localStorage.setItem(KEY, JSON.stringify({
        c1: c1.checked, c2: c2.checked, post: post.value
      }));
    } catch (e) {}
  }
  try {
    var saved = JSON.parse(localStorage.getItem(KEY) || "null");
    if (saved) {
      c1.checked = !!saved.c1;
      c2.checked = !!saved.c2;
      post.value = saved.post || "";
    }
  } catch (e) {}
  [c1, c2].forEach(function (c) { c.addEventListener("change", render); });
  post.addEventListener("input", render);
  $("resetBtn").addEventListener("click", function () {
    c1.checked = false; c2.checked = false; post.value = "";
    try { localStorage.removeItem(KEY); } catch (e) {}
    render();
  });
  var copyBtn = $("copySample");
  if (copyBtn) copyBtn.addEventListener("click", function () {
    copyText($("sampleText").textContent.trim(), function (ok) {
      var s = $("sampleStatus");
      s.textContent = ok ? "Copied." : "Copy failed — select it manually.";
      setTimeout(function () { s.textContent = ""; }, 3000);
    });
  });
  render();
})();
