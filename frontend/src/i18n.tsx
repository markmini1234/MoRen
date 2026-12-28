import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

export type AppLang = "zh" | "en";

export const LANG_STORAGE_KEY = "aipentest_lang";

export function getStoredLang(): AppLang {
  try {
    const raw = window.localStorage.getItem(LANG_STORAGE_KEY);
    return raw === "en" ? "en" : "zh";
  } catch {
    return "zh";
  }
}

export function applyDocumentLang(lang: AppLang): void {
  document.documentElement.lang = lang === "en" ? "en" : "zh-CN";
  document.title =
    lang === "en"
      ? "MoRen · AI Pentest Platform"
      : "墨刃 · AI 攻防协同平台";
}

interface I18nContextValue {
  lang: AppLang;
  isEn: boolean;
  setLang: (next: AppLang) => void;
  toggleLang: () => void;
  t: (zh: string, en: string) => string;
}

const I18nContext = createContext<I18nContextValue>({
  lang: "zh",
  isEn: false,
  setLang: () => {},
  toggleLang: () => {},
  t: (zh) => zh,
});

export function I18nProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<AppLang>(getStoredLang);

  const setLang = useCallback((next: AppLang) => {
    setLangState(next);
    try {
      window.localStorage.setItem(LANG_STORAGE_KEY, next);
    } catch {
      // ignore storage quota errors
    }
    applyDocumentLang(next);
  }, []);

  const toggleLang = useCallback(() => {
    setLang(lang === "zh" ? "en" : "zh");
  }, [lang, setLang]);

  useEffect(() => {
    applyDocumentLang(lang);
  }, [lang]);

  useEffect(() => {
    function onStorage(event: StorageEvent) {
      if (event.key === LANG_STORAGE_KEY) {
        setLangState(event.newValue === "en" ? "en" : "zh");
      }
    }
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const t = useCallback(
    (zh: string, en: string) => (lang === "en" ? en : zh),
    [lang],
  );

  const value = useMemo<I18nContextValue>(
    () => ({
      lang,
      isEn: lang === "en",
      setLang,
      toggleLang,
      t,
    }),
    [lang, setLang, toggleLang, t],
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}
