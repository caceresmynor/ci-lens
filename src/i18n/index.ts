import type { Locale } from "../shared/pipelineTypes";
import { UI_DICTIONARIES, type UiMessages } from "./messages";

export const LOCALE_STORAGE_KEY = "ci-lens-lang" as const;

export interface StorageLike {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

export function isLocale(value: unknown): value is Locale {
  return value === "es" || value === "en";
}

export function resolveNavigatorLocale(
  navigatorLanguage: string | undefined,
): Locale {
  if (typeof navigatorLanguage !== "string" || navigatorLanguage.length === 0) {
    return "en";
  }
  return navigatorLanguage.trim().toLowerCase().startsWith("es") ? "es" : "en";
}

interface GlobalBrowserEnvironment {
  readonly localStorage?: StorageLike;
  readonly navigator?: {
    readonly language?: string;
  };
}

export function detectInitialLocale(options?: {
  readonly storage?: Pick<StorageLike, "getItem"> | null;
  readonly navigatorLanguage?: string;
}): Locale {
  const browserEnv = globalThis as GlobalBrowserEnvironment;
  const storage =
    options !== undefined && "storage" in options
      ? options.storage
      : (browserEnv.localStorage ?? null);

  if (storage !== null && storage !== undefined) {
    try {
      const saved = storage.getItem(LOCALE_STORAGE_KEY);
      if (isLocale(saved)) {
        return saved;
      }
    } catch {
      // Defensive catch when storage is disabled or blocked by privacy settings.
    }
  }

  const navLang =
    options !== undefined && "navigatorLanguage" in options
      ? options.navigatorLanguage
      : browserEnv.navigator?.language;

  return resolveNavigatorLocale(navLang);
}

export function persistLocalePreference(
  locale: Locale,
  storage?: Pick<StorageLike, "setItem"> | null,
): void {
  const browserEnv = globalThis as GlobalBrowserEnvironment;
  const targetStorage =
    storage !== undefined ? storage : (browserEnv.localStorage ?? null);

  if (targetStorage === null) {
    return;
  }

  try {
    targetStorage.setItem(LOCALE_STORAGE_KEY, locale);
  } catch {
    // Ignore storage quota or SecurityError exceptions.
  }
}

export function getMessages(locale: Locale): UiMessages {
  return UI_DICTIONARIES[locale];
}

export type { UiMessages };
export { UI_DICTIONARIES };
export { PATCH_COPY, RULE_COPY } from "./ruleTranslations";
