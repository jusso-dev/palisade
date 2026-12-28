/* Palisade Web Console Client Runtime
 * Strict-CSP external script: zero eval, zero Function constructor, zero inline handlers.
 */
(function () {
  "use strict";

  var CSRF_HEADER = "X-Palisade-Csrf";
  var pendingSequenceKey = "";
  var sequenceTimer = null;

  function getCsrfToken() {
    var meta = document.querySelector('meta[name="palisade-csrf"]');
    if (meta && meta.content) {
      return meta.content;
    }
    var cookies = document.cookie ? document.cookie.split(";") : [];
    for (var i = 0; i < cookies.length; i++) {
      var part = cookies[i].trim();
      if (part.indexOf("__Host-palisade_csrf=") === 0) {
        return decodeURIComponent(part.slice("__Host-palisade_csrf=".length));
      }
    }
    return "";
  }

  function resetBodyPointerEvents() {
    if (document.body && document.body.style) {
      document.body.style.pointerEvents = "";
    }
  }

  function showToast(message, level) {
    var region = document.getElementById("palisade-toast-region");
    if (!region) {
      return;
    }
    var item = document.createElement("div");
    item.className = "badge badge-" + (level || "info");
    item.setAttribute("role", "status");
    item.textContent = message;
    region.appendChild(item);
    window.setTimeout(function () {
      if (item.parentNode === region) {
        region.removeChild(item);
      }
    }, 6000);
  }

  function openModal(modalId) {
    var el = document.getElementById(modalId);
    if (!el) {
      return;
    }
    el.hidden = false;
    var firstInput = el.querySelector("input, button, select, textarea");
    if (firstInput && typeof firstInput.focus === "function") {
      firstInput.focus();
    }
  }

  function closeModal(modalEl) {
    if (modalEl) {
      modalEl.hidden = true;
    }
    resetBodyPointerEvents();
  }

  function closeAllModals() {
    var modals = document.querySelectorAll(".modal-backdrop");
    for (var i = 0; i < modals.length; i++) {
      modals[i].hidden = true;
    }
    settleStepUp(false);
    settleReason(null);
    resetBodyPointerEvents();
  }

  function getActiveTenant() {
    var meta = document.querySelector('meta[name="palisade-tenant"]');
    return meta && meta.content ? meta.content : "";
  }

  function problemSlug(body) {
    var type = body && typeof body.type === "string" ? body.type : "";
    return type.slice(type.lastIndexOf("/") + 1);
  }

  /* Authenticated fetch wrapper: CSRF header, active tenant, step-up MFA retry, and 409 handling */
  function palisadeFetch(url, options) {
    var opts = Object.assign({}, options || {});
    var method = (opts.method || "GET").toUpperCase();
    var headers = new Headers(opts.headers || {});
    if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
      var token = getCsrfToken();
      if (token && !headers.has(CSRF_HEADER)) {
        headers.set(CSRF_HEADER, token);
      }
    }
    var tenant = getActiveTenant();
    if (tenant && !headers.has("Palisade-Tenant")) {
      headers.set("Palisade-Tenant", tenant);
    }
    opts.headers = headers;
    opts.credentials = "same-origin";

    return window.fetch(url, opts).then(function (resp) {
      if (resp.status === 409) {
        return resp
          .clone()
          .json()
          .catch(function () {
            return null;
          })
          .then(function (body) {
            var why = document.getElementById("conflict-modal-text");
            if (why && body && body.detail) {
              why.textContent = body.detail;
            }
            openModal("palisade-conflict-modal");
            return resp;
          });
      }
      if (resp.status !== 403) {
        return resp;
      }
      return resp
        .clone()
        .json()
        .catch(function () {
          return null;
        })
        .then(function (body) {
          if (problemSlug(body) !== "step-up-required" || opts.palisadeRetried) {
            return resp;
          }
          return promptStepUpMfa().then(function (confirmed) {
            if (!confirmed) {
              return resp;
            }
            return palisadeFetch(url, Object.assign({}, opts, { palisadeRetried: true }));
          });
        });
    });
  }

  /* Opens the re-authentication dialog; resolves true once the server accepts it. */
  var stepUpResolve = null;

  function settleStepUp(confirmed) {
    var done = stepUpResolve;
    stepUpResolve = null;
    if (done) {
      done(confirmed);
    }
  }

  function promptStepUpMfa() {
    var modal = document.getElementById("palisade-step-up-modal");
    if (!modal) {
      return Promise.resolve(false);
    }
    settleStepUp(false);
    openModal("palisade-step-up-modal");
    return new Promise(function (resolve) {
      stepUpResolve = resolve;
    });
  }

  /* Reason dialog for actions whose audit record needs a justification. */
  var reasonResolve = null;

  function settleReason(value) {
    var done = reasonResolve;
    reasonResolve = null;
    if (done) {
      done(value);
    }
  }

  /* Asks for a reason, or only for confirmation of `consequence`, or both. */
  function promptReason(label, consequence, needsReason, isDanger) {
    var modal = document.getElementById("palisade-reason-modal");
    if (!modal) {
      return Promise.resolve(null);
    }
    settleReason(null);
    document.getElementById("reason-modal-title").textContent = label;
    var text = document.getElementById("reason-modal-text");
    text.textContent = consequence || "";
    text.hidden = !consequence;
    var input = document.getElementById("reason-modal-input");
    input.value = "";
    input.required = needsReason;
    document.getElementById("reason-modal-label").hidden = !needsReason;
    var submit = document.getElementById("reason-modal-submit");
    submit.textContent = label;
    submit.className = isDanger ? "btn btn-danger" : "btn btn-primary";
    openModal("palisade-reason-modal");
    if (needsReason) {
      input.focus();
    }
    return new Promise(function (resolve) {
      reasonResolve = resolve;
    });
  }

  var FORBIDDEN_KEYS = { __proto__: true, prototype: true, constructor: true };

  function setPath(target, path, value) {
    var parts = path.split(".");
    for (var k = 0; k < parts.length; k++) {
      if (Object.prototype.hasOwnProperty.call(FORBIDDEN_KEYS, parts[k])) {
        return;
      }
    }
    var node = target;
    for (var i = 0; i < parts.length - 1; i++) {
      if (
        !Object.prototype.hasOwnProperty.call(node, parts[i]) ||
        !node[parts[i]] ||
        typeof node[parts[i]] !== "object"
      ) {
        node[parts[i]] = {};
      }
      node = node[parts[i]];
    }
    node[parts[parts.length - 1]] = value;
  }

  function parseBody(el) {
    var raw = el.getAttribute("data-api-body");
    return raw ? JSON.parse(raw) : {};
  }

  /* Reads named fields into JSON; data-type picks int, or list for checkboxes that fill one
     array. Blank fields are left out. */
  function formToJson(form) {
    var out = parseBody(form);
    for (var i = 0; i < form.elements.length; i++) {
      var field = form.elements[i];
      if (!field.name || field.disabled) {
        continue;
      }
      if (field.type === "checkbox" && field.getAttribute("data-type") === "list") {
        if (!Array.isArray(out[field.name])) {
          out[field.name] = [];
        }
        if (field.checked) {
          out[field.name].push(field.value);
        }
        continue;
      }
      if (field.type === "checkbox") {
        setPath(out, field.name, field.checked);
        continue;
      }
      var value = field.value;
      if (value.trim() === "" && !field.hasAttribute("data-keep-empty")) {
        continue;
      }
      setPath(out, field.name, field.getAttribute("data-type") === "int" ? parseInt(value, 10) : value);
    }
    return out;
  }

  /* Puts a new code or token into the commands that need it. */
  function fillFrom(id, value) {
    var targets = document.querySelectorAll('[data-fill-from="' + id + '"]');
    for (var i = 0; i < targets.length; i++) {
      var el = targets[i];
      if (!el.dataset.template) {
        el.dataset.template = el.textContent;
      }
      el.textContent = el.dataset.template.split(el.dataset.fillText).join(value);
    }
  }

  function copyText(btn) {
    var source = document.getElementById(btn.getAttribute("data-copy"));
    if (!source || !navigator.clipboard) {
      return;
    }
    navigator.clipboard.writeText(source.textContent).then(function () {
      showToast("Copied", "ok");
    });
  }

  function isSafeSameOriginPath(path) {
    if (
      typeof path !== "string" ||
      path.length === 0 ||
      path.charAt(0) !== "/" ||
      path.charAt(1) === "/" ||
      path.charAt(1) === "\\" ||
      path.indexOf("\\") !== -1 ||
      /[\x00-\x1f\x7f]/.test(path)
    ) {
      return false;
    }
    var pathPart = path.split(/[?#]/)[0];
    var segments = pathPart.split("/");
    for (var i = 0; i < segments.length; i++) {
      if (/^(?:\.|%2e){1,2}$/i.test(segments[i])) {
        return false;
      }
    }
    return true;
  }

  /* Calls the REST endpoint named by an element's data-api-* attributes. */
  function callApi(el, body) {
    var path = el.getAttribute("data-api-path") || "";
    if (!isSafeSameOriginPath(path) || el.getAttribute("aria-busy") === "true") {
      return;
    }
    var opts = { method: el.getAttribute("data-api-method") || "POST" };
    if (body && Object.keys(body).length > 0) {
      opts.headers = { "Content-Type": "application/json" };
      opts.body = JSON.stringify(body);
    }
    el.setAttribute("aria-busy", "true");
    palisadeFetch(path, opts)
      .then(function (resp) {
        return resp
          .text()
          .then(function (text) {
            var data = null;
            try {
              data = text ? JSON.parse(text) : null;
            } catch (_err) {
              data = null;
            }
            if (resp.status === 409) {
              return;
            }
            if (!resp.ok) {
              showToast((data && (data.detail || data.title)) || "Request failed (" + resp.status + ")", "danger");
              return;
            }
            var resultId = el.getAttribute("data-api-result");
            var result = resultId ? document.getElementById(resultId) : null;
            if (result) {
              result.textContent = (data && data[el.getAttribute("data-api-result-field")]) || "";
              result.parentNode.hidden = false;
              fillFrom(resultId, result.textContent);
              return;
            }
            var next = el.getAttribute("data-api-next");
            try {
              window.sessionStorage.setItem("palisade-toast", el.getAttribute("data-api-done") || "Done");
            } catch (_err) {
              /* Storage may be disabled; the reload still shows the result */
            }
            if (next && isSafeSameOriginPath(next)) {
              var target = next.replace("{id}", encodeURIComponent((data && data.id) || ""));
              if (isSafeSameOriginPath(target)) {
                window.location.assign(target);
              } else {
                window.location.reload();
              }
            } else {
              window.location.reload();
            }
          });
      })
      .catch(function () {
        showToast("The server could not be reached. Nothing was changed.", "danger");
      })
      .then(function () {
        el.removeAttribute("aria-busy");
      });
  }

  function showStoredToast() {
    try {
      var message = window.sessionStorage.getItem("palisade-toast");
      if (message) {
        window.sessionStorage.removeItem("palisade-toast");
        showToast(message, "ok");
      }
    } catch (_err) {
      /* Storage may be disabled */
    }
  }

  function submitStepUp(form) {
    var errorBox = document.getElementById("step-up-error");
    errorBox.hidden = true;
    palisadeFetch("/api/v1/auth/step-up", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(formToJson(form)),
      palisadeRetried: true,
    })
      .then(function (resp) {
        if (resp.ok) {
          form.reset();
          document.getElementById("palisade-step-up-modal").hidden = true;
          settleStepUp(true);
          return;
        }
        errorBox.textContent = "That password or code was not accepted.";
        errorBox.hidden = false;
      })
      .catch(function () {
        errorBox.textContent = "The server could not be reached.";
        errorBox.hidden = false;
      });
  }

  function bindApiActions() {
    document.addEventListener("click", function (ev) {
      var copy = ev.target.closest("button[data-copy]");
      if (copy) {
        copyText(copy);
        return;
      }
      var btn = ev.target.closest("button[data-api-path]");
      if (!btn) {
        return;
      }
      ev.preventDefault();
      var body = parseBody(btn);
      var reasonField = btn.getAttribute("data-api-reason");
      var consequence = btn.getAttribute("data-api-confirm");
      if (!reasonField && !consequence) {
        callApi(btn, body);
        return;
      }
      var danger = /btn-danger/.test(btn.className);
      promptReason(btn.textContent, consequence, Boolean(reasonField), danger).then(function (reason) {
        if (reason === null) {
          return;
        }
        if (reasonField) {
          setPath(body, reasonField, reason);
        }
        callApi(btn, body);
      });
    });

    document.addEventListener("submit", function (ev) {
      var form = ev.target;
      if (form.id === "step-up-form") {
        ev.preventDefault();
        submitStepUp(form);
      } else if (form.id === "reason-form") {
        ev.preventDefault();
        var input = document.getElementById("reason-modal-input");
        var reason = input.value.trim();
        if (reason || !input.required) {
          document.getElementById("palisade-reason-modal").hidden = true;
          settleReason(reason);
        }
      } else if (form.hasAttribute("data-api-path")) {
        ev.preventDefault();
        var body = formToJson(form);
        var chosen = form.querySelector("option[data-confirm]:checked");
        if (!chosen || chosen.defaultSelected) {
          callApi(form, body);
          return;
        }
        promptReason(chosen.getAttribute("data-confirm-label"), chosen.getAttribute("data-confirm"), false, true).then(
          function (reason) {
            if (reason !== null) {
              callApi(form, body);
            }
          }
        );
      }
    });
  }

  /* Live badges: SSE events trigger a refresh, and a slow poll covers a dropped stream. */
  var LIVE_EVENTS = [
    "approval.created",
    "approval.updated",
    "approval.escalated",
    "policy.published",
    "policy.rolled_back",
    "deployment.started",
  ];
  var liveSource = null;
  var livePending = false;

  function setText(id, value) {
    var el = document.getElementById(id);
    if (el && typeof value === "number") {
      el.textContent = String(value);
    }
  }

  function refreshLiveBadges() {
    if (livePending) {
      return;
    }
    livePending = true;
    palisadeFetch("/live/summary", { method: "GET" })
      .then(function (resp) {
        return resp.ok ? resp.json() : null;
      })
      .then(function (data) {
        if (data) {
          ["approvals", "deploys"].forEach(function (what) {
            var count = data["pending_" + what];
            if (typeof count !== "number") {
              return;
            }
            var badge = document.getElementById("badge-pending-" + what);
            if (badge) {
              badge.textContent = String(count);
              badge.parentElement.className =
                count > 0 ? badge.parentElement.dataset.pendingClass : "badge badge-neutral";
            }
            var navBadge = document.getElementById("nav-badge-" + what);
            if (navBadge) {
              navBadge.textContent = String(count);
              navBadge.hidden = count <= 0;
            }
          });
        }
      })
      .catch(function () {
        /* Retried on the next event or tick */
      })
      .then(function () {
        livePending = false;
      });
  }

  function closeLiveStream() {
    if (liveSource) {
      liveSource.close();
      liveSource = null;
    }
  }

  function openLiveStream() {
    if (liveSource || typeof window.EventSource !== "function") {
      return;
    }
    liveSource = new window.EventSource("/api/v1/stream");
    LIVE_EVENTS.forEach(function (name) {
      liveSource.addEventListener(name, refreshLiveBadges);
    });
  }

  function startLiveUpdates() {
    if (!document.getElementById("badge-pending-approvals") && !document.getElementById("badge-pending-deploys")) {
      return;
    }
    openLiveStream();
    window.setInterval(refreshLiveBadges, 60000);
    window.addEventListener("pagehide", closeLiveStream);
    window.addEventListener("pageshow", function (ev) {
      if (ev.persisted) {
        openLiveStream();
        refreshLiveBadges();
      }
    });
  }

  /* Keyboard shortcuts: /, ?, g d, g c, g p, g f, g e, g a, g s, Escape */
  function isEditableTarget(target) {
    if (!target || !target.tagName) {
      return false;
    }
    var tag = target.tagName.toLowerCase();
    return tag === "input" || tag === "textarea" || tag === "select" || target.isContentEditable;
  }

  function bindKeyboardShortcuts() {
    var routes = {
      d: "/dashboard",
      c: "/computers",
      p: "/policies",
      f: "/files",
      e: "/events",
      a: "/approvals",
      s: "/settings",
    };

    document.addEventListener("keydown", function (ev) {
      if (ev.key === "Escape") {
        closeAllModals();
        return;
      }
      if (ev.metaKey || ev.ctrlKey || ev.altKey || isEditableTarget(ev.target)) {
        return;
      }
      if (ev.key === "/") {
        var search = document.getElementById("palisade-global-search");
        if (search) {
          ev.preventDefault();
          search.focus();
        }
        return;
      }
      if (ev.key === "?") {
        ev.preventDefault();
        openModal("palisade-shortcuts-modal");
        return;
      }
      if (pendingSequenceKey === "g" && routes[ev.key]) {
        ev.preventDefault();
        pendingSequenceKey = "";
        window.location.assign(routes[ev.key]);
        return;
      }
      if (ev.key === "g") {
        pendingSequenceKey = "g";
        if (sequenceTimer) {
          window.clearTimeout(sequenceTimer);
        }
        sequenceTimer = window.setTimeout(function () {
          pendingSequenceKey = "";
        }, 800);
      } else {
        pendingSequenceKey = "";
      }
    });
  }

  /* Confirmation dialogs & typed confirmations */
  function bindModalsAndConfirmations() {
    document.addEventListener("click", function (ev) {
      var printBtn = ev.target.closest("[data-print]");
      if (printBtn) {
        ev.preventDefault();
        window.print();
        return;
      }
      if (ev.target.closest("[data-reload]")) {
        ev.preventDefault();
        window.location.reload();
        return;
      }
      var navBtn = ev.target.closest(".nav-toggle");
      if (navBtn) {
        var open = navBtn.closest(".sidebar").classList.toggle("is-open");
        navBtn.setAttribute("aria-expanded", String(open));
        return;
      }
      var openBtn = ev.target.closest("[data-open-modal]");
      if (openBtn) {
        ev.preventDefault();
        openModal(openBtn.getAttribute("data-open-modal"));
        return;
      }

      var closeBtn = ev.target.closest("[data-close-modal]");
      if (closeBtn) {
        ev.preventDefault();
        closeModal(closeBtn.closest(".modal-backdrop"));
        settleStepUp(false);
        settleReason(null);
        return;
      }

      var diffToggle = ev.target.closest("[data-diff-mode]");
      if (diffToggle) {
        ev.preventDefault();
        var mode = diffToggle.getAttribute("data-diff-mode");
        var diffContainer = document.getElementById("policy-diff-container");
        if (diffContainer) {
          diffContainer.setAttribute("data-view", mode);
        }
        return;
      }

      var varBtn = ev.target.closest("[data-insert-var]");
      if (varBtn) {
        ev.preventDefault();
        var token = varBtn.getAttribute("data-insert-var");
        var bodyField = document.getElementById("designer-body-input");
        if (bodyField && token) {
          var start = bodyField.selectionStart;
          var end = bodyField.selectionEnd;
          bodyField.value =
            bodyField.value.slice(0, start) + token + bodyField.value.slice(end);
          bodyField.dispatchEvent(new Event("input", { bubbles: true }));
          bodyField.focus();
        }
      }
    });

    document.addEventListener("input", function (ev) {
      var confirmInput = ev.target.closest("[data-confirm-phrase]");
      if (confirmInput) {
        var expected = confirmInput.getAttribute("data-confirm-phrase") || "";
        var targetId = confirmInput.getAttribute("data-confirm-submit");
        var submitBtn = targetId ? document.getElementById(targetId) : null;
        if (submitBtn) {
          submitBtn.disabled = confirmInput.value.trim() !== expected;
        }
      }
    });
  }

  /* Live Dialog Designer Preview (#147) */
  function bindDialogDesigner() {
    var designer = document.getElementById("message-designer-root");
    if (!designer) {
      return;
    }
    var titleInput = document.getElementById("designer-title-input");
    var bodyInput = document.getElementById("designer-body-input");
    var bgInput = document.getElementById("designer-banner-bg");
    var fgInput = document.getElementById("designer-banner-fg");
    var themeSelect = document.getElementById("designer-preview-theme");
    var scaleSelect = document.getElementById("designer-preview-scale");

    var previewStage = document.getElementById("designer-preview-stage");
    var previewTitle = document.getElementById("designer-preview-title");
    var previewBody = document.getElementById("designer-preview-body");
    var previewBanner = document.getElementById("designer-preview-banner");

    function updatePreview() {
      if (titleInput && previewTitle) {
        previewTitle.textContent = titleInput.value || "Application Blocked";
      }
      if (bodyInput && previewBody) {
        previewBody.textContent = bodyInput.value;
      }
      paintBanner();
      if (previewStage && themeSelect) {
        previewStage.setAttribute("data-theme", themeSelect.value || "light");
      }
      if (previewStage && scaleSelect) {
        previewStage.setAttribute("data-scale", scaleSelect.value || "100");
      }
    }

    function paintBanner() {
      if (previewBanner) {
        if (bgInput && bgInput.value) {
          previewBanner.style.backgroundColor = bgInput.value;
        }
        if (fgInput && fgInput.value) {
          previewBanner.style.color = fgInput.value;
        }
      }
    }

    paintBanner();
    designer.addEventListener("input", updatePreview);
    designer.addEventListener("change", updatePreview);
  }

  /* The menu is taller than most screens: bring the current page into view. */
  function showCurrentNavItem() {
    var sidebar = document.querySelector(".sidebar");
    var current = sidebar && sidebar.querySelector('[aria-current="page"]');
    if (!current) {
      return;
    }
    var gap = current.getBoundingClientRect().bottom - sidebar.getBoundingClientRect().bottom;
    if (gap > 0) {
      sidebar.scrollTop += gap + sidebar.clientHeight / 3;
    }
  }

  /* A table that scrolls sideways must be reachable from the keyboard. */
  function labelScrollingTables() {
    document.querySelectorAll(".table-wrap").forEach(function (wrap) {
      if (wrap.scrollWidth > wrap.clientWidth && !wrap.hasAttribute("tabindex")) {
        var card = wrap.closest(".card");
        var title = (card && card.querySelector(".card-title")) || document.querySelector("h1");
        wrap.tabIndex = 0;
        wrap.setAttribute("role", "region");
        wrap.setAttribute("aria-label", title ? title.textContent : document.title);
      }
    });
  }

  function init() {
    resetBodyPointerEvents();
    bindKeyboardShortcuts();
    bindModalsAndConfirmations();
    bindDialogDesigner();
    showCurrentNavItem();
    labelScrollingTables();
    bindApiActions();
    showStoredToast();
    startLiveUpdates();
    window.palisadeConsole = {
      fetch: palisadeFetch,
      openModal: openModal,
      closeAllModals: closeAllModals,
      showToast: showToast,
    };
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
