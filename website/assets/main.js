(function () {
  const root = document.documentElement;
  const saved = localStorage.getItem("moren-theme");
  if (saved === "dark" || saved === "light") {
    root.setAttribute("data-theme", saved);
  } else {
    root.setAttribute("data-theme", "light");
  }

  function syncThemeButtons() {
    const current = root.getAttribute("data-theme") || "light";
    document.querySelectorAll("[data-set-theme]").forEach((btn) => {
      btn.classList.toggle("is-active", btn.getAttribute("data-set-theme") === current);
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    syncThemeButtons();

    // Theme switcher
    document.querySelectorAll("[data-set-theme]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const next = btn.getAttribute("data-set-theme");
        root.setAttribute("data-theme", next);
        localStorage.setItem("moren-theme", next);
        syncThemeButtons();
      });
    });

    // Mobile menu
    const menuBtn = document.querySelector("[data-menu-toggle]");
    const navLinks = document.querySelector(".nav-links");
    if (menuBtn && navLinks) {
      menuBtn.addEventListener("click", () => {
        navLinks.classList.toggle("is-open");
      });
    }

    // Tabs (Evidence viewer, guardrails, etc.)
    document.querySelectorAll("[data-tabs]").forEach((group) => {
      const buttons = group.querySelectorAll("[data-tab-target]");
      const panels = group.querySelectorAll("[data-tab-panel]");
      buttons.forEach((btn) => {
        btn.addEventListener("click", () => {
          const target = btn.getAttribute("data-tab-target");
          buttons.forEach((b) => b.classList.toggle("is-active", b === btn));
          panels.forEach((p) =>
            p.classList.toggle("is-active", p.getAttribute("data-tab-panel") === target)
          );
        });
      });
    });

    // Copy code buttons
    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const id = btn.getAttribute("data-copy-target");
        const el = document.getElementById(id);
        if (!el) return;
        try {
          await navigator.clipboard.writeText(el.innerText.trim());
          const doneLabel = window.MOREN_I18N ? window.MOREN_I18N.t("copy.done") : "Copied";
          const origLabel = window.MOREN_I18N ? window.MOREN_I18N.t("copy.btn") : btn.textContent;
          btn.textContent = doneLabel;
          setTimeout(() => {
            btn.textContent = origLabel;
          }, 1600);
        } catch {
          btn.textContent = "Error";
        }
      });
    });

    // Real screenshot switcher (auto-synced with light=warm / dark=dark theme) & lightbox
    const screenImg = document.getElementById("hero-screen-img");
    const screenTrigger = document.getElementById("hero-screen-trigger");
    const lightbox = document.getElementById("screen-lightbox");
    const lightboxImg = document.getElementById("lightbox-img");
    const screenButtons = Array.from(document.querySelectorAll("[data-screen-light]"));

    function syncActiveScreenshot() {
      if (!screenImg || screenButtons.length === 0) return;
      const activeBtn =
        screenButtons.find((b) => b.classList.contains("is-active")) || screenButtons[0];
      const theme = root.getAttribute("data-theme") || "light";
      const src =
        theme === "dark"
          ? activeBtn.getAttribute("data-screen-dark")
          : activeBtn.getAttribute("data-screen-light");
      const alt = activeBtn.getAttribute("data-screen-alt") || "墨刃工作台真实界面";
      if (src) {
        screenImg.src = src;
        screenImg.alt = alt;
        if (lightbox && lightbox.classList.contains("is-open") && lightboxImg) {
          lightboxImg.src = src;
          lightboxImg.alt = alt;
        }
      }
    }

    screenButtons.forEach((btn) => {
      btn.addEventListener("click", () => {
        screenButtons.forEach((b) => b.classList.toggle("is-active", b === btn));
        syncActiveScreenshot();
      });
    });

    syncActiveScreenshot();

    // Re-sync screenshot whenever theme changes
    document.querySelectorAll("[data-set-theme]").forEach((btn) => {
      btn.addEventListener("click", () => {
        syncActiveScreenshot();
      });
    });

    if (screenTrigger && screenImg && lightbox && lightboxImg) {
      screenTrigger.addEventListener("click", () => {
        lightboxImg.src = screenImg.src;
        lightboxImg.alt = screenImg.alt;
        lightbox.classList.add("is-open");
      });
      lightbox.addEventListener("click", () => {
        lightbox.classList.remove("is-open");
      });
    }

    // Demo booking modal
    const modal = document.getElementById("demo-modal");
    const openBtns = document.querySelectorAll("[data-open-demo]");
    const closeBtns = document.querySelectorAll("[data-close-demo]");
    const demoForm = document.getElementById("demo-form");
    const demoSuccess = document.getElementById("demo-success");

    function openModal() {
      if (!modal) return;
      modal.classList.add("is-open");
      if (demoSuccess) demoSuccess.classList.remove("is-visible");
      if (demoForm) demoForm.style.display = "block";
    }

    function closeModal() {
      if (!modal) return;
      modal.classList.remove("is-open");
    }

    openBtns.forEach((b) => b.addEventListener("click", openModal));
    closeBtns.forEach((b) => b.addEventListener("click", closeModal));
    if (modal) {
      modal.addEventListener("click", (e) => {
        if (e.target === modal) closeModal();
      });
    }
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closeModal();
    });

    if (demoForm) {
      demoForm.addEventListener("submit", (e) => {
        e.preventDefault();
        demoForm.style.display = "none";
        if (demoSuccess) demoSuccess.classList.add("is-visible");
      });
    }
  });
})();
