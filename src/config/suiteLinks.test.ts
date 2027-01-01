import { describe, expect, it } from "vitest";
import { UI_DICTIONARIES } from "../i18n";
import { SERVICE_VERSION } from "../shared/pipelineTypes";
import { SUITE_LINKS } from "./suiteLinks";

describe("SUITE_LINKS centralized ecosystem configuration (v1.1.0)", () => {
  it("exposes the canonical HTTPS URLs for caceresmynor-hub, header-lens, cert-sim, and GitHub", () => {
    expect(SERVICE_VERSION).toBe("1.1.0");
    expect(SUITE_LINKS).toEqual({
      hub: "https://caceresmynor-hub.caceresmynor.workers.dev/",
      headerLens: "https://header-lens.caceresmynor.workers.dev/",
      certSim: "https://cert-sim.caceresmynor.workers.dev/",
      githubRepo: "https://github.com/caceresmynor/ci-lens",
    });

    for (const url of Object.values(SUITE_LINKS)) {
      const parsed = new URL(url);
      expect(parsed.protocol).toBe("https:");
    }
  });

  it("maintains bilingual ES/EN parity for accessible footer labels", () => {
    expect(UI_DICTIONARIES.es.footer.hubLabel).toBe("Mynor Cáceres · Hub");
    expect(UI_DICTIONARIES.en.footer.hubLabel).toBe("Mynor Cáceres · Hub");

    expect(UI_DICTIONARIES.es.footer.ecosystemLabel).not.toBe(
      UI_DICTIONARIES.en.footer.ecosystemLabel,
    );
    expect(UI_DICTIONARIES.es.footer.hubAriaLabel).not.toBe(
      UI_DICTIONARIES.en.footer.hubAriaLabel,
    );
    expect(UI_DICTIONARIES.es.footer.headerLensAriaLabel).not.toBe(
      UI_DICTIONARIES.en.footer.headerLensAriaLabel,
    );
    expect(UI_DICTIONARIES.es.footer.certSimAriaLabel).not.toBe(
      UI_DICTIONARIES.en.footer.certSimAriaLabel,
    );
    expect(UI_DICTIONARIES.es.footer.githubAriaLabel).not.toBe(
      UI_DICTIONARIES.en.footer.githubAriaLabel,
    );
  });
});
