import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import App from "./App";
import { applyDocumentLang, getStoredLang, I18nProvider } from "./i18n";
import "./styles.css";
import { applyTheme, getThemeMode } from "./theme";

applyTheme(getThemeMode());
applyDocumentLang(getStoredLang());

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <I18nProvider>
      <App />
    </I18nProvider>
  </StrictMode>,
);
