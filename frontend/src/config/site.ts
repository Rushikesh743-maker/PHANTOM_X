/**
 * PHANTOM-X Production Site & SEO Configuration
 *
 * Configurable canonical production origin via environment variable VITE_SITE_URL.
 * If unset in development, defaults to current origin or canonical placeholder.
 */
export const SITE_CONFIG = {
  name: "PHANTOM-X",
  titleDefault: "PHANTOM-X | Autonomous Application Security Intelligence",
  tagline: "Autonomous Application Security Intelligence",
  description:
    "Discover, investigate, and verify application security vulnerabilities with PHANTOM-X, an autonomous security testing platform built for evidence-backed results.",
  canonicalOrigin:
    import.meta.env.VITE_SITE_URL ||
    (typeof window !== "undefined" && window.location.origin ? window.location.origin : "https://phantom-x.security"),
  defaultOgImage: "/og-image.svg",
  themeColor: "#07090e",
  version: "0.1.0",
  contactEmail: "inquiries@phantom-x.security",
  legalEntity: "PHANTOM-X Security Intelligence Systems",
};

export const getCanonicalUrl = (path: string): string => {
  const origin = SITE_CONFIG.canonicalOrigin.replace(/\/+$/, "");
  const cleanPath = path.startsWith("/") ? path : `/${path}`;
  return `${origin}${cleanPath}`;
};
