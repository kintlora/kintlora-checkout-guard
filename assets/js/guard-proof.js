(function () {
  if (typeof window.KCGProofConfig === "undefined" || !window.KCGProofConfig.endpoint) {
    return;
  }

  var requestedAt = 0;
  function requestProof(force) {
    var now = Date.now();
    if (!force && requestedAt && now - requestedAt < 5400000) {
      return;
    }
    requestedAt = now;
    try {
      fetch(window.KCGProofConfig.endpoint, {
        method: "POST",
        credentials: "same-origin",
        cache: "no-store",
        headers: {
          "X-KCG-Client": "1"
        }
      }).catch(function () {
        // Silent graceful fallback; never block storefront browsing.
      });
    } catch (err) {
      // Ignore unexpected browser fetch exceptions.
    }
  }

  requestProof(true);

  document.addEventListener("visibilitychange", function () {
    if (document.visibilityState === "visible") {
      requestProof(false);
    }
  });
})();
