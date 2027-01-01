export type ThemeMode = "light" | "dark" | "warm";

export const THEME_STORAGE_KEY = "aipentest.theme";
const LIGHT_ASSET = "/assets/swiss.css?v=20261224a";
const WARM_ASSET = "/assets/warm.css?v=20270101a";
const THEME_COLOR: Record<ThemeMode, string> = {
  dark: "#0d0c0a",
  light: "#f4f3ee",
  warm: "#f9f6ee",
};
const THEME_ASSET: Partial<Record<ThemeMode, string>> = {
  light: LIGHT_ASSET,
  warm: WARM_ASSET,
};

export function getThemeMode(): ThemeMode {
  const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
  return stored === "light" || stored === "warm" ? stored : "dark";
}

export function applyTheme(mode: ThemeMode) {
  const root = document.documentElement;
  root.dataset.theme = mode === "dark" ? "dark" : "light";
  root.dataset.themeMode = mode;

  const linkId = `aipentest-${mode}-theme`;
  for (const key of ["light", "warm"] as const) {
    if (key !== mode) document.getElementById(`aipentest-${key}-theme`)?.remove();
  }
  const asset = THEME_ASSET[mode];
  if (asset) {
    let link = document.getElementById(linkId) as HTMLLinkElement | null;
    if (!link) {
      link = document.createElement("link");
      link.id = linkId;
      link.rel = "stylesheet";
      link.href = asset;
    }
    // Always keep the override stylesheet after the bundled stylesheet so its
    // tokens win the cascade.
    document.head.appendChild(link);
  }
  document
    .querySelector('meta[name="theme-color"]')
    ?.setAttribute("content", THEME_COLOR[mode]);
}

export function setThemeMode(mode: ThemeMode) {
  window.localStorage.setItem(THEME_STORAGE_KEY, mode);
  applyTheme(mode);
}
