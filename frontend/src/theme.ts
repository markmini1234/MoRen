export type ThemeMode = "light" | "dark" | "system";
export type ResolvedTheme = "light" | "dark";

export const THEME_STORAGE_KEY = "aipentest.theme";
const THEME_LINK_ID = "aipentest-swiss-theme";
const THEME_ASSET = "/assets/swiss.css?v=20261224a";

const lightQuery = window.matchMedia("(prefers-color-scheme: light)");

export function getThemeMode(): ThemeMode {
  const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
  return stored === "light" || stored === "system" ? stored : "dark";
}

export function resolveTheme(mode: ThemeMode): ResolvedTheme {
  if (mode === "system") return lightQuery.matches ? "light" : "dark";
  return mode;
}

function syncThemeColor(resolved: ResolvedTheme) {
  const meta = document.querySelector('meta[name="theme-color"]');
  meta?.setAttribute("content", resolved === "light" ? "#f4f3ee" : "#0d0c0a");
}

export function applyTheme(mode: ThemeMode) {
  const resolved = resolveTheme(mode);
  const root = document.documentElement;
  root.dataset.theme = resolved;
  root.dataset.themeMode = mode;

  let link = document.getElementById(THEME_LINK_ID) as HTMLLinkElement | null;
  if (resolved === "light") {
    if (!link) {
      link = document.createElement("link");
      link.id = THEME_LINK_ID;
      link.rel = "stylesheet";
      link.href = THEME_ASSET;
    }
    // Always keep the light theme after the bundled stylesheet so its
    // :root variables win the cascade.
    document.head.appendChild(link);
  } else if (link) {
    link.remove();
  }
  syncThemeColor(resolved);
}

export function setThemeMode(mode: ThemeMode) {
  window.localStorage.setItem(THEME_STORAGE_KEY, mode);
  applyTheme(mode);
}

export function watchSystemTheme() {
  lightQuery.addEventListener("change", () => {
    if (getThemeMode() === "system") applyTheme("system");
  });
}
