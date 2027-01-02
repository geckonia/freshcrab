// Vanilla islands for the operator UI: keyboard navigation,
// bulk reviewer decisions, the mutation forms, and the
// liveness stream trigger.
// Server-rendered markup is the truth; these islands never
// render domain content or hold domain state. Liveness
// events only ask htmx to re-fetch server-rendered
// fragments, and bulk decisions post to the same
// revision-checked endpoint the item page uses.

// Keyboard navigation: j/k move between decision links,
// a/d choose approve/decline on a decision form (with
// confirm), e focuses the prepared-body editor when the
// page carries one. Never hijacks typing in a field,
// and modified keys keep their browser meaning.
document.addEventListener("keydown", function (event) {
  if (event.metaKey || event.ctrlKey || event.altKey) return;
  var target = event.target;
  // Only text-like fields guard: a focused bulk checkbox
  // or decision radio must not kill j/k/a/d (after a
  // cancelled a/d confirm the radio keeps focus, and the
  // retry is the same key).
  var inputType = target && target.tagName === "INPUT"
    ? (target.type || "text").toLowerCase() : "";
  if (target && (target.isContentEditable ||
      target.tagName === "TEXTAREA" || target.tagName === "SELECT" ||
      (target.tagName === "INPUT" &&
        !["checkbox", "radio", "button", "submit", "reset"].includes(inputType)))) return;
  var links = Array.from(document.querySelectorAll("[data-needs-you-item] a, [data-next-item]"));
  if (event.key === "j" || event.key === "k") {
    if (!links.length) return;
    var index = links.indexOf(document.activeElement);
    var next = event.key === "j"
      ? links[Math.min(index + 1, links.length - 1)]
      : links[Math.max(index - 1, 0)];
    if (next) { next.focus(); event.preventDefault(); }
  } else if (event.key === "a" || event.key === "d") {
    var value = event.key === "a" ? "approved" : "declined";
    var radio = document.querySelector(
      "form[data-decide] input[name=decision][value=" + value + "]");
    if (!radio) return;
    radio.checked = true;
    radio.focus();
    if (window.confirm("Record decision: " + value + "?")) {
      radio.form.requestSubmit();
    }
    event.preventDefault();
  } else if (event.key === "e") {
    var editor = document.querySelector("[data-prepared-body]");
    if (editor) { editor.focus(); event.preventDefault(); }
  }
});

// Bulk reviewer decisions: post each selected item to the
// revision-bound review-decide endpoint in turn and report
// every item's outcome with its refusal detail; the buttons
// disable in flight, recorded rows leave the list and count
// at once, and a partial failure leaves the failures listed
// and does not reload over them. Delegated, so buttons in a
// fragment swapped in by htmx work without rebinding.

// Bulk selection state: the count and the decision/clear
// buttons always reflect the ticked reviewer items, so a
// button never looks live with nothing selected.
function updateBulkSelection() {
  var count = document.querySelectorAll("[data-bulk-item]:checked").length;
  var label = document.querySelector("[data-bulk-count]");
  if (label) label.textContent = count + " selected";
  document.querySelectorAll("[data-bulk-decision], [data-bulk-clear]").forEach(function (button) {
    button.disabled = count === 0 || !!document.body.dataset.bulkInFlight;
  });
}
document.addEventListener("change", function (event) {
  if (event.target.matches("[data-bulk-item]")) updateBulkSelection();
});
document.addEventListener("click", function (event) {
  if (!event.target.closest("[data-bulk-clear]")) return;
  document.querySelectorAll("[data-bulk-item]:checked").forEach(function (box) { box.checked = false; });
  updateBulkSelection();
  var first = document.querySelector("[data-bulk-item]");
  if (first) first.focus();
});

document.addEventListener("click", async function (event) {
  var button = event.target.closest("[data-bulk-decision]");
  if (!button) return;
  var buttons = Array.from(document.querySelectorAll("[data-bulk-decision]"));
  // The in-flight guard lives on the body, not on the
  // buttons a fragment swap could replace with enabled
  // copies: a second click can never double-post while
  // the sequential posts run.
  if (document.body.dataset.bulkInFlight) return;
  if (button.disabled) return;
  var selected = Array.from(document.querySelectorAll("[data-bulk-item]:checked"));
  var results = document.querySelector("[data-bulk-results]");
  if (!results) return;
  if (!selected.length) {
    results.replaceChildren();
    var empty = document.createElement("li");
    empty.textContent = "Nothing selected.";
    results.append(empty);
    return;
  }
  // Clear the previous outcomes only after confirmation:
  // cancelling a new bulk decision posts nothing and must
  // not erase a partial failure's per-item results.
  if (!window.confirm(button.textContent.trim() + " — " + selected.length + " item(s)?")) return;
  results.replaceChildren();
  var headers = { "Content-Type": "application/json" };
  var csrf = document.querySelector('meta[name="csrf-token"]');
  if (csrf) headers["X-CSRF-Token"] = csrf.content;
  // In flight: every bulk button disabled, so a second
  // click cannot double-post the same revision-bound
  // decisions while the sequential posts run.
  document.body.dataset.bulkInFlight = "true";
  buttons.forEach(function (button) { button.setAttribute("aria-busy", "true"); });
  updateBulkSelection();
  var failed = 0;
  try {
    for (var box of selected) {
      var li = document.createElement("li");
      try {
        var response = await fetch("/api/review-decide", {
          method: "POST", headers: headers,
          body: JSON.stringify({
            instance: box.dataset.instance,
            reference: box.dataset.reference,
            decision_revision: box.dataset.decisionRevision,
            decision: button.dataset.bulkDecision
          })
        });
        var data = await response.json().catch(function () { return null; });
        if (response.status === 503 ||
            (response.ok && (!data || typeof data.recorded !== "boolean"))) {
          // The proxy can answer 503 after sending the
          // decision but timing out on the reply, and a
          // successful response with unreadable JSON is
          // the same unknown: the daemon may already have
          // recorded it, never a refusal.
          failed++;
          li.textContent = box.dataset.reference + ": unknown — whether the decision was recorded is unknown, check before retrying.";
        } else if (response.ok && data && data.recorded === true) {
          li.textContent = box.dataset.reference + ": recorded.";
          // A recorded item leaves the list and the count
          // at once, even when a sibling fails and the
          // page does not reload.
          var row = box.closest("[data-needs-you-item]");
          if (row) row.remove();
          var counter = document.querySelector("[data-needs-you-count]");
          if (counter) counter.textContent = String(Math.max(0, parseInt(counter.textContent, 10) - 1));
        } else {
          failed++;
          // The refusal detail, as the single-decision
          // script reads it: stale question, namespace
          // mismatch, and recorded-false outcomes are
          // distinguishable, never a bare status.
          var detail = data && (data.kind === "stale_decision" || data.error === "stale decision")
            ? "stale question — reload to see the current question"
            : data && data.error && data.error.indexOf("namespace mismatch") !== -1
              ? "dry-run namespace mismatch — restart the daemon to change mode"
              : data && data.recorded === false
                ? "outcome " + (data.outcome || "unknown") + ", nothing persisted"
                : data && data.error
                  ? data.error
                  : "HTTP " + response.status;
          li.textContent = box.dataset.reference + ": not recorded (" + detail + ").";
        }
      } catch (error) {
        failed++;
        li.textContent = box.dataset.reference + ": unknown — daemon unreachable, check before retrying.";
      }
      results.append(li);
    }
  } finally {
    delete document.body.dataset.bulkInFlight;
    buttons.forEach(function (button) { button.removeAttribute("aria-busy"); });
    updateBulkSelection();
  }
  if (!failed) {
    window.location.reload();
  } else {
    // Partial failure: the results stay listed (the swap
    // preserves them), and the list re-fetches the
    // server truth the suppressed in-flight swaps held
    // back, so recorded rows and the count settle.
    document.body.dispatchEvent(new Event("liveness"));
  }
});

// Mutation forms (decision, priority, prepared action and
// the releaser mode switch): one delegated submit handler,
// like bulk decisions above, so a form swapped in by htmx
// works without rebinding and no per-section inline script
// has to run before the submit can move. The submit button
// starts disabled in the markup and is enabled here, on
// load and after every htmx swap, only once this handler
// is attached -- without the script the form cannot submit
// at all. A submit already in flight (aria-busy) is skipped
// by the enable pass and refused by the handler, so an htmx
// swap elsewhere, or a keyboard resubmit, cannot post the
// same mutation twice. The handler POSTs the form
// fields as JSON to the form's endpoint, with the
// session CSRF token header when the page carries one, and reads the 2xx back before
// navigating or reloading: a decision only on
// `recorded: true`, a priority only when the read-back
// `effective` priority is the one submitted, a releaser
// mode only when the read-back mode matches. A network
// error or an unconfirmed 503 is unknown, never a refusal:
// the daemon may have acted before the answer was lost, so
// the wording says to reload and check before retrying. A
// decision form whose revision is missing or empty never
// submits: empty fields drop out of the serialized body,
// so posting would record the decision without its binding.
var MUTATION_FORM_SELECTOR =
  "form[data-decide], form[data-priority], form[data-role-mode], form[data-prepared]";
function enableMutationForms(root) {
  var scope = root && root.querySelectorAll ? root : document;
  var forms = Array.from(scope.querySelectorAll(MUTATION_FORM_SELECTOR));
  if (scope.matches && scope.matches(MUTATION_FORM_SELECTOR)) forms.push(scope);
  forms.forEach(function (form) {
    var button = form.querySelector("button[type=submit]");
    if (button && button.getAttribute("aria-busy") !== "true") button.disabled = false;
  });
}
document.addEventListener("submit", function (event) {
  var form = event.target;
  if (!form.matches || !form.matches(MUTATION_FORM_SELECTOR)) return;
  event.preventDefault();
  var result = form.querySelector("[data-result]");
  var button = form.querySelector("button[type=submit]");
  if (button && button.getAttribute("aria-busy") === "true") return;
  var priority = form.dataset.priority;
  var roleMode = form.dataset.roleMode;
  var prepared = form.dataset.prepared;
  if (!priority && !roleMode) {
    var revisionInput = form.querySelector(prepared ? "[name=prepared_revision]" : "[name=decision_revision]");
    if (!revisionInput || !revisionInput.value.trim()) {
      result.textContent = "This form carries no decision binding; the decision was not recorded. Reload the page to see the current question.";
      return;
    }
  }
  var fields = new FormData(form);
  var body = {};
  var bodyField = form.querySelector("textarea[name=body]");
  fields.forEach(function (value, key) {
    if (prepared && key === "body") {
      // The textarea previews the prepared body scrubbed
      // where private content stands. Untouched, omit it:
      // approval posts the original exactly. Changed --
      // including cleared to empty -- send the edit so
      // validation judges it instead of approving the
      // original by omission.
      if (bodyField && value.replace(/\r\n/g, "\n") !== bodyField.defaultValue.replace(/\r\n/g, "\n")) body[key] = value;
    } else if (value || key === "instance") body[key] = value;
  });
  var headers = { "Content-Type": "application/json" };
  var csrf = document.querySelector('meta[name="csrf-token"]');
  if (csrf) headers["X-CSRF-Token"] = csrf.content;
  result.textContent = priority || roleMode ? "Saving…" : "Recording…";
  button.disabled = true;
  button.setAttribute("aria-busy", "true");
  fetch(priority || roleMode || prepared || form.dataset.decide, {
    method: "POST",
    headers: headers,
    body: JSON.stringify(body)
  }).then(function (response) {
    return response.json().catch(function () { return null; }).then(function (data) {
      if (roleMode) {
        if (response.ok && data && data.mode === body.mode) { window.location.reload(); return; }
        button.removeAttribute("aria-busy");
        button.disabled = false;
        result.textContent = response.ok
          ? "The daemon answered without confirming the mode switch; reload the page to check."
          : response.status === 503
            ? "The daemon response could not be confirmed (503); whether the releaser mode changed is unknown. Reload the page to check before retrying."
            : "Refused (" + response.status + "): the releaser mode was not changed. Reload the page and try again.";
        return;
      }
      if (priority) {
        if (response.ok && data && data.effective === body.priority && !data.warning) { window.location.reload(); return; }
        button.removeAttribute("aria-busy");
        button.disabled = false;
        if (response.ok && data && data.warning) {
          result.textContent = "Priority stored, but the daemon warns: " + data.warning + ". Reload the page to check.";
          return;
        }
        if (response.ok) {
          result.textContent = "The daemon answered without confirming the priority was stored; reload the page to check.";
          return;
        }
        if (response.status === 503) {
          result.textContent = "The daemon response could not be confirmed (503); whether the priority changed is unknown. Reload the page to check before retrying.";
          return;
        }
        result.textContent = "Refused (" + response.status + "): the priority was not changed. Reload the page and try again.";
        return;
      }
      if (response.ok && data && data.recorded === true) {
        var next = document.querySelector("[data-next-item]");
        window.location.assign(next ? next.href : "/?tab=needs-you");
        return;
      }
      button.removeAttribute("aria-busy");
      button.disabled = false;
      if (response.ok && data && data.recorded === false) {
        result.textContent = "Not recorded: outcome " + (data.outcome || "unknown") + " — nothing was persisted.";
        return;
      }
      if (response.ok) {
        result.textContent = "The daemon answered without confirming the decision was recorded; reload the page to check.";
        return;
      }
      if (response.status === 503) {
        result.textContent = "The daemon response could not be confirmed (503); whether the decision was recorded is unknown. Reload the page to check before retrying.";
        return;
      }
      if (data && data.error && data.error.indexOf("namespace mismatch") !== -1) {
        result.textContent = "Dry-run namespace mismatch: the decision was not recorded. Restart the daemon to change mode, then reload.";
        return;
      }
      if (data && (data.kind === "stale_decision" || data.error === "stale decision")) {
        result.textContent = "Stale question: this escalation changed since this page loaded; the decision was not recorded. Reload the page to see the current question.";
        return;
      }
      if (response.status === 404) {
        result.textContent = "This item no longer exists; the decision was not recorded. Reload the page.";
        return;
      }
      result.textContent = "Refused (" + response.status + "): the decision was not recorded. Reload the page and check the escalation is still current.";
    });
  }).catch(function () {
    button.removeAttribute("aria-busy");
    button.disabled = false;
    result.textContent = roleMode
      ? "The daemon could not be reached; whether the releaser mode changed is unknown. Reload the page to check before retrying."
      : priority
        ? "The daemon could not be reached; whether the priority changed is unknown. Reload the page to check before retrying."
        : "The daemon could not be reached; whether the decision was recorded is unknown. Reload the page to check before retrying.";
  });
});
document.addEventListener("htmx:afterSwap", function () {
  // Document-wide: an outerHTML swap detaches the target
  // the event names, and the replacement is what needs
  // its submit enabled.
  enableMutationForms(document);
  updateBulkSelection();
});
enableMutationForms(document);
updateBulkSelection();

// Liveness: the server pushes a bare needs-you count when
// the needs-you set or the trust strip changes. The island
// announces the count and triggers the htmx fragment
// refresh; the fragments themselves are server-rendered.
// Focus, bulk selections and the bulk results list inside
// a swapped fragment are restored by identity, so a
// refresh never drops the operator's place, selection or
// per-item outcomes; a needs-you swap is held back while
// a bulk loop is in flight, so it cannot detach the
// results the loop is appending to or re-enable its
// buttons mid-flight.
(function () {
  if (!document.querySelector("[data-liveness]")) return;
  if (!window.EventSource || !window.htmx) return;
  // Pending swap state keyed by target, queued per target:
  // the needs-you and trust-strip swaps may interleave in
  // any order (a swap delay or view transition would make
  // that real), and one shared slot would lose both.
  var pending = new Map();
  function bulkKey(box) {
    return [box.dataset.instance, box.dataset.reference,
      box.dataset.decisionRevision].join("\n");
  }
  function focusIdentity(active, target) {
    if (!active || !target.contains(active)) return null;
    if (active.matches("[data-bulk-item]")) {
      return { kind: "bulk-item", key: bulkKey(active) };
    }
    if (active.matches("[data-bulk-decision]")) {
      return { kind: "bulk-decision", key: active.dataset.bulkDecision };
    }
    if (active.id) return { kind: "id", key: active.id };
    var href = active.getAttribute && active.getAttribute("href");
    if (href) {
      var same = Array.from(target.querySelectorAll(
        'a[href="' + CSS.escape(href) + '"]'));
      return { kind: "href", key: href, index: same.indexOf(active) };
    }
    return null;
  }
  function findFocus(scope, identity) {
    if (!identity) return null;
    if (identity.kind === "bulk-item") {
      return Array.from(scope.querySelectorAll("[data-bulk-item]"))
        .find(function (box) { return bulkKey(box) === identity.key; }) || null;
    }
    if (identity.kind === "bulk-decision") {
      return scope.querySelector(
        '[data-bulk-decision="' + CSS.escape(identity.key) + '"]');
    }
    if (identity.kind === "id") return document.getElementById(identity.key);
    var same = scope.querySelectorAll(
      'a[href="' + CSS.escape(identity.key) + '"]');
    return same[Math.min(identity.index, same.length - 1)] || null;
  }
  document.addEventListener("htmx:beforeSwap", function (event) {
    var target = event.detail && event.detail.target;
    if (!target) return;
    // htmx fires beforeSwap even when it will not swap
    // (a 503 or 204 fragment): queueing capture state
    // here would shift stale selection, focus and
    // results onto the next successful refresh.
    if (event.detail.shouldSwap === false) return;
    if (target.id === "needs-you" && document.body.dataset.bulkInFlight) {
      // Held back, not lost: the bulk loop re-triggers
      // the refresh when it finishes with failures, and
      // reloads on full success.
      event.detail.shouldSwap = false;
      return;
    }
    var results = target.id === "needs-you"
      ? target.querySelector("[data-bulk-results]") : null;
    var state = {
      focus: focusIdentity(document.activeElement, target),
      checked: Array.from(
        target.querySelectorAll("[data-bulk-item]:checked")
      ).map(bulkKey),
      // The results node itself, carried across the swap
      // when it lists outcomes: the fragment's fresh
      // empty list must never erase a partial failure's
      // per-item detail seconds after it was reported.
      results: results && results.children.length ? results : null
    };
    if (!pending.has(target)) pending.set(target, []);
    pending.get(target).push(state);
  });
  document.addEventListener("htmx:afterSwap", function (event) {
    var target = event.detail && event.detail.target;
    if (!target) return;
    var queue = pending.get(target);
    var state = queue && queue.shift();
    if (queue && !queue.length) pending.delete(target);
    if (!state) return;
    // An outerHTML swap detaches the old target; the
    // replacement carries its id, so restore inside it,
    // never against the whole document.
    var scope = target.isConnected ? target
      : (target.id && document.getElementById(target.id)) || document;
    if (state.results) {
      var placeholder = scope.querySelector("[data-bulk-results]");
      if (placeholder && placeholder !== state.results) {
        placeholder.replaceWith(state.results);
      } else if (!placeholder) {
        // No bulk bar in the fresh fragment (the last
        // bulk item left): the outcomes still stand,
        // under the heading.
        var heading = scope.querySelector("h2");
        if (heading) heading.after(state.results);
        else scope.append(state.results);
      }
    }
    if (state.checked.length) {
      scope.querySelectorAll("[data-bulk-item]").forEach(function (box) {
        if (state.checked.includes(bulkKey(box))) box.checked = true;
      });
    }
    updateBulkSelection();
    var active = document.activeElement;
    var focusSurvived = active && active !== document.body &&
      scope.contains(active);
    if (!focusSurvived) {
      var match = findFocus(scope, state.focus);
      if (match) match.focus({ preventScroll: true });
    }
  });
  // A dead stream must never leave the count and rows
  // looking live. Terminal closure (an HTTP error such
  // as the general connection cap's 503, which
  // EventSource will not retry) and five consecutive
  // errors both mark the page stale in the status line,
  // made visible, with a reload action. Recovery is
  // bounded: an authenticated fragment probe separates
  // an authorization refusal (never retried; reload to
  // sign in again) from a capacity or network failure
  // (a bounded number of reconnects with backoff, so a
  // freed connection slot restores updates). Only a
  // liveness event clears the stale mark: a capacity
  // retry stream opens and closes without data and must
  // not claim the page is live again.
  var errors = 0;
  var reconnects = 0;
  var recovering = false;
  var MAX_RECONNECTS = 6;
  function statusEl() {
    return document.querySelector("[data-liveness-status]");
  }
  function markStale(message) {
    var status = statusEl();
    if (!status) return;
    status.classList.remove("visually-hidden");
    status.textContent = message + " ";
    var reload = document.createElement("button");
    reload.type = "button";
    reload.textContent = "Reload now";
    reload.addEventListener("click", function () {
      window.location.reload();
    });
    status.append(reload);
  }
  function clearStale(count) {
    var status = statusEl();
    if (!status) return;
    status.classList.add("visually-hidden");
    status.textContent = "Needs you: " + count;
  }
  function scheduleReconnect() {
    if (reconnects >= MAX_RECONNECTS) {
      recovering = false;
      return;
    }
    reconnects++;
    var delay = Math.min(5000 * Math.pow(2, reconnects - 1), 60000);
    window.setTimeout(function () {
      recovering = false;
      connect();
    }, delay);
  }
  function recover() {
    if (recovering) return;
    recovering = true;
    markStale("Live updates disconnected — this page may be stale." +
      " Reload to resume.");
    if (!window.fetch) { scheduleReconnect(); return; }
    window.fetch("/fragments/needs-you", {
      headers: { "Accept": "text/html" },
      credentials: "same-origin"
    }).then(function (response) {
      if (response.body && response.body.cancel) response.body.cancel();
      if (response.status === 401 || response.status === 403) {
        // Authorization refusal: retrying the stream
        // would only repeat it. Stay stale until reload.
        recovering = false;
        markStale("Live updates disconnected — sign in again." +
          " This page may be stale. Reload to resume.");
        return;
      }
      scheduleReconnect();
    }).catch(function () {
      scheduleReconnect();
    });
  }
  function connect() {
    errors = 0;
    var source = new EventSource("/events/liveness");
    // Open alone never resets the error count: a
    // capacity retry stream opens and closes with no
    // data, and resetting on open would auto-retry it
    // every few seconds forever, never marking stale
    // and bypassing the bounded reconnect. Only a
    // liveness event proves the stream is live.
    source.addEventListener("liveness", function (event) {
      errors = 0;
      reconnects = 0;
      if (/^[0-9]+$/.test(event.data)) clearStale(event.data);
      document.body.dispatchEvent(new Event("liveness"));
    });
    source.addEventListener("error", function () {
      // CLOSED is terminal: EventSource stops on an HTTP
      // error status, so waiting for its own reconnect
      // would leave the tab stale after a slot frees.
      if (source.readyState === EventSource.CLOSED) {
        recover();
        return;
      }
      // The stream is bounded server-side and reconnects
      // on its own; repeated failures mean the session
      // or the UI is gone, so stop and recover boundedly
      // instead of polling a refusal forever.
      errors++;
      if (errors >= 5) {
        source.close();
        recover();
      }
    });
  }
  connect();
})();
