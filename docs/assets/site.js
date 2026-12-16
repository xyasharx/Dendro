/* Theme toggle, showcase screenshot parity, mobile disclosure menu, and copy buttons. */
(() => {
  "use strict";

  const root = document.documentElement;
  const themeButton = document.getElementById("theme-toggle");
  const lightQuery =
    typeof window.matchMedia === "function"
      ? window.matchMedia("(prefers-color-scheme: light)")
      : null;
  const lightSource = document.getElementById("showcase-source-light");
  const darkSource = document.getElementById("showcase-source-dark");
  const darkThemeMeta = document.getElementById("theme-color-dark");
  const lightThemeMeta = document.getElementById("theme-color-light");

  const activeTheme = () => {
    const explicit = root.getAttribute("data-theme");
    if (explicit === "light" || explicit === "dark") return explicit;
    return lightQuery && lightQuery.matches ? "light" : "dark";
  };

  const syncThemeUI = () => {
    const theme = activeTheme();
    const explicit = root.getAttribute("data-theme");
    if (themeButton) {
      themeButton.setAttribute(
        "aria-label",
        theme === "dark" ? "Switch to light theme" : "Switch to dark theme"
      );
      themeButton.setAttribute("aria-pressed", String(theme === "light"));
    }
    if (lightSource && darkSource) {
      if (explicit === "light") {
        lightSource.media = "all";
        darkSource.media = "not all";
      } else if (explicit === "dark") {
        lightSource.media = "not all";
        darkSource.media = "all";
      } else {
        lightSource.media = "(prefers-color-scheme: light)";
        darkSource.media = "all";
      }
    }
    if (lightThemeMeta && darkThemeMeta) {
      if (explicit === "light") {
        lightThemeMeta.media = "all";
        darkThemeMeta.media = "not all";
      } else if (explicit === "dark") {
        lightThemeMeta.media = "not all";
        darkThemeMeta.media = "all";
      } else {
        lightThemeMeta.media = "(prefers-color-scheme: light)";
        darkThemeMeta.media = "(prefers-color-scheme: dark)";
      }
    }
  };

  syncThemeUI();

  if (lightQuery) {
    lightQuery.addEventListener("change", () => {
      if (!root.getAttribute("data-theme")) {
        syncThemeUI();
      }
    });
  }

  if (themeButton) {
    themeButton.addEventListener("click", () => {
      const next = activeTheme() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      syncThemeUI();
      try {
        localStorage.setItem("dendro-theme", next);
      } catch {
        /* Storage can be disabled; the toggle still applies for this visit. */
      }
    });
  }

  /* Mobile disclosure navigation (WAI-ARIA disclosure pattern). */
  const navToggle = document.getElementById("nav-toggle");
  const navLinks = document.getElementById("site-nav-links");
  const header = document.querySelector(".site-header");

  const setMenuOpen = (open, returnFocus) => {
    if (!navToggle || !navLinks) return;
    navToggle.setAttribute("aria-expanded", String(open));
    navLinks.classList.toggle("is-open", open);
    if (!open && returnFocus) {
      navToggle.focus();
    }
  };

  if (navToggle && navLinks) {
    navToggle.addEventListener("click", () => {
      const expanded = navToggle.getAttribute("aria-expanded") === "true";
      setMenuOpen(!expanded, false);
    });

    navLinks.addEventListener("click", (event) => {
      const target = event.target;
      if (target instanceof Element && target.closest("a")) {
        setMenuOpen(false, false);
      }
    });

    document.addEventListener("keydown", (event) => {
      if (
        event.key === "Escape" &&
        navToggle.getAttribute("aria-expanded") === "true"
      ) {
        setMenuOpen(false, true);
      }
    });

    document.addEventListener("click", (event) => {
      const target = event.target;
      if (
        navToggle.getAttribute("aria-expanded") === "true" &&
        header &&
        target instanceof Node &&
        !header.contains(target)
      ) {
        setMenuOpen(false, false);
      }
    });

    if (typeof window.matchMedia === "function") {
      const desktopQuery = window.matchMedia("(min-width: 44.01rem)");
      desktopQuery.addEventListener("change", (event) => {
        if (event.matches) setMenuOpen(false, false);
      });
    }
  }

  /* Copy buttons using the standard async Clipboard API with visible error fallback. */
  const selectElementText = (element) => {
    if (
      typeof window.getSelection !== "function" ||
      typeof document.createRange !== "function"
    ) {
      return;
    }
    try {
      const selection = window.getSelection();
      if (!selection) return;
      const range = document.createRange();
      range.selectNodeContents(element);
      selection.removeAllRanges();
      selection.addRange(range);
    } catch {
      /* Selection is strictly a convenience fallback. */
    }
  };

  for (const block of document.querySelectorAll(".code-block")) {
    const btn = block.querySelector(".copy-btn");
    const status = block.querySelector(".copy-status");
    const pre = block.querySelector("pre");
    if (!btn || !pre) continue;

    let resetTimer = 0;
    let attemptId = 0;

    const showFeedback = (label, announcement, stateClass, durationMs) => {
      btn.textContent = label;
      btn.classList.remove("is-copied", "is-error");
      if (stateClass) {
        btn.classList.add(stateClass);
      }
      if (status) {
        status.textContent = "";
        status.textContent = announcement;
      }
      window.clearTimeout(resetTimer);
      resetTimer = window.setTimeout(() => {
        btn.textContent = "Copy";
        btn.classList.remove("is-copied", "is-error");
        if (status) {
          status.textContent = "";
        }
      }, durationMs);
    };

    btn.addEventListener("click", () => {
      const cmdNodes = pre.querySelectorAll(".cmd");
      const text = cmdNodes.length
        ? Array.from(cmdNodes, (node) => (node.textContent || "").trim())
            .filter(Boolean)
            .join("\n")
        : (pre.textContent || "").trim();
      if (!text) return;

      const currentAttempt = ++attemptId;
      if (
        !navigator.clipboard ||
        typeof navigator.clipboard.writeText !== "function"
      ) {
        selectElementText(pre);
        showFeedback(
          "Selected",
          "Copy unavailable; commands selected for manual copy",
          "is-error",
          2600
        );
        return;
      }

      navigator.clipboard.writeText(text).then(
        () => {
          if (currentAttempt !== attemptId) return;
          showFeedback("Copied", "Copied to clipboard", "is-copied", 1800);
        },
        () => {
          if (currentAttempt !== attemptId) return;
          selectElementText(pre);
          showFeedback(
            "Copy failed",
            "Copy failed; commands selected for manual copy",
            "is-error",
            2600
          );
        }
      );
    });
  }
})();
