export interface SuiteLinkEntry {
  readonly id: "hub" | "headerLens" | "certSim" | "githubRepo";
  readonly url: string;
}

/**
 * Centralized ecosystem & portfolio URLs for the Shift-Left / Open-Source suite.
 * Kept in a single configuration module to simplify future custom-domain migration.
 */
export const SUITE_LINKS = {
  hub: "https://caceresmynor-hub.caceresmynor.workers.dev/",
  headerLens: "https://header-lens.caceresmynor.workers.dev/",
  certSim: "https://cert-sim.caceresmynor.workers.dev/",
  githubRepo: "https://github.com/caceresmynor/ci-lens",
} as const;

export type SuiteLinkKey = keyof typeof SUITE_LINKS;
