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
    resetBodyPointerEvents();
  }

  /* Authenticated fetch wrapper with CSRF header, 401 step_up_required, and 409 conflict handling */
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
    opts.headers = headers;
    opts.credentials = "same-origin";

    return window.fetch(url, opts).then(function (resp) {
      if (resp.status === 401) {
        return resp
          .clone()
          .json()
          .then(function (body) {
            if (body && body.error === "step_up_required") {
              promptStepUpMfa(url, opts);
              return resp;
            }
            return resp;
          })
          .catch(function () {
            return resp;
          });
      }
      if (resp.status === 409) {
        openModal("palisade-conflict-modal");
      }
      return resp;
    });
  }

  function promptStepUpMfa(retryUrl, retryOpts) {
    var modal = document.getElementById("palisade-step-up-modal");
    if (!modal) {
      return;
    }
    modal.dataset.retryUrl = retryUrl || "";
    modal.dataset.retryMethod = (retryOpts && retryOpts.method) || "POST";
    openModal("palisade-step-up-modal");
  }

  /* SSE live updates with polling fallback */
  function startLiveUpdates() {
    var badgeApprovals = document.getElementById("badge-pending-approvals");
    var badgeDeploys = document.getElementById("badge-pending-deploys");
    var badgeNotifs = document.getElementById("badge-notifications");
    var lockdownBanner = document.getElementById("banner-lockdown");

    function applyEventPayload(data) {
      if (!data || typeof data !== "object") {
        return;
      }
      if (typeof data.pending_approvals === "number" && badgeApprovals) {
        badgeApprovals.textContent = String(data.pending_approvals);
      }
      if (typeof data.pending_deploys === "number" && badgeDeploys) {
        badgeDeploys.textContent = String(data.pending_deploys);
      }
      if (typeof data.unread_notifications === "number" && badgeNotifs) {
        badgeNotifs.textContent = String(data.unread_notifications);
      }
      if (typeof data.lockdown_active === "boolean" && lockdownBanner) {
        lockdownBanner.hidden = !data.lockdown_active;
      }
      if (typeof data.toast === "string" && data.toast.length > 0) {
        showToast(data.toast, data.toast_level || "info");
      }
    }

    if (typeof window.EventSource === "function") {
      try {
        var es = new window.EventSource("/api/v1/stream");
        es.onmessage = function (ev) {
          try {
            applyEventPayload(JSON.parse(ev.data));
          } catch (_err) {
            /* Ignore malformed frames */
          }
        };
        es.onerror = function () {
          es.close();
          startPollingFallback(applyEventPayload);
        };
        var closeStream = function () {
          try {
            es.close();
          } catch (_err) {
            /* Ignore close errors on unload */
          }
        };
        window.addEventListener("pagehide", closeStream);
        window.addEventListener("beforeunload", closeStream);
        window.addEventListener("pageshow", function (ev) {
          if (ev.persisted) {
            initLiveUpdates();
          }
        });
        return;
      } catch (_err) {
        /* Fall through to polling */
      }
    }
    startPollingFallback(applyEventPayload);
  }

  function startPollingFallback(applyFn) {
    window.setInterval(function () {
      palisadeFetch("/api/v1/stream/summary", { method: "GET" })
        .then(function (r) {
          return r.ok ? r.json() : null;
        })
        .then(function (data) {
          if (data) {
            applyFn(data);
          }
        })
        .catch(function () {
          /* Silently retry next tick */
        });
    }, 30000);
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
          var start = bodyField.selectionStart || bodyField.value.length;
          var end = bodyField.selectionEnd || bodyField.value.length;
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
      if (previewBanner) {
        if (bgInput && bgInput.value) {
          previewBanner.style.backgroundColor = bgInput.value;
        }
        if (fgInput && fgInput.value) {
          previewBanner.style.color = fgInput.value;
        }
      }
      if (previewStage && themeSelect) {
        previewStage.setAttribute("data-theme", themeSelect.value || "light");
      }
      if (previewStage && scaleSelect) {
        previewStage.setAttribute("data-scale", scaleSelect.value || "100");
      }
    }

    designer.addEventListener("input", updatePreview);
    designer.addEventListener("change", updatePreview);
  }

  function init() {
    resetBodyPointerEvents();
    bindKeyboardShortcuts();
    bindModalsAndConfirmations();
    bindDialogDesigner();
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
