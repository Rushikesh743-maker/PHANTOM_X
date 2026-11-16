import React, { useEffect } from "react";
import { useLocation } from "react-router-dom";
import { SITE_CONFIG, getCanonicalUrl } from "../../config/site";

export interface SEOHeadProps {
  title: string;
  description: string;
  canonicalPath?: string;
  ogImage?: string;
  ogType?: "website" | "article";
  noIndex?: boolean;
  structuredData?: Record<string, any> | Record<string, any>[];
}

export const SEOHead: React.FC<SEOHeadProps> = ({
  title,
  description,
  canonicalPath,
  ogImage = SITE_CONFIG.defaultOgImage,
  ogType = "website",
  noIndex = false,
  structuredData,
}) => {
  const location = useLocation();
  const path = canonicalPath || location.pathname;
  const canonicalUrl = getCanonicalUrl(path);
  const fullTitle = title.includes("PHANTOM-X") ? title : `${title} | PHANTOM-X`;
  const absoluteOgImage = ogImage.startsWith("http") ? ogImage : getCanonicalUrl(ogImage);

  useEffect(() => {
    // 1. Update Document Title
    document.title = fullTitle;

    // Helper to set or create meta tag
    const setMetaTag = (attr: "name" | "property", key: string, value: string) => {
      let el = document.querySelector(`meta[${attr}="${key}"]`) as HTMLMetaElement | null;
      if (!el) {
        el = document.createElement("meta");
        el.setAttribute(attr, key);
        document.head.appendChild(el);
      }
      el.content = value;
    };

    // Helper to set or create link tag
    const setLinkTag = (rel: string, href: string) => {
      let el = document.querySelector(`link[rel="${rel}"]`) as HTMLLinkElement | null;
      if (!el) {
        el = document.createElement("link");
        el.rel = rel;
        document.head.appendChild(el);
      }
      el.href = href;
    };

    // 2. Standard Meta Tags
    setMetaTag("name", "description", description);
    setMetaTag("name", "robots", noIndex ? "noindex, nofollow" : "index, follow, max-image-preview:large");
    setMetaTag("name", "application-name", SITE_CONFIG.name);
    setMetaTag("name", "theme-color", SITE_CONFIG.themeColor);

    // 3. Canonical Tag
    setLinkTag("canonical", canonicalUrl);

    // 4. Open Graph Tags
    setMetaTag("property", "og:title", fullTitle);
    setMetaTag("property", "og:description", description);
    setMetaTag("property", "og:url", canonicalUrl);
    setMetaTag("property", "og:type", ogType);
    setMetaTag("property", "og:site_name", SITE_CONFIG.name);
    setMetaTag("property", "og:image", absoluteOgImage);
    setMetaTag("property", "og:image:width", "1200");
    setMetaTag("property", "og:image:height", "630");

    // 5. Twitter Card Tags
    setMetaTag("name", "twitter:card", "summary_large_image");
    setMetaTag("name", "twitter:title", fullTitle);
    setMetaTag("name", "twitter:description", description);
    setMetaTag("name", "twitter:image", absoluteOgImage);

    // 6. Structured Data (JSON-LD)
    const scriptId = "phantom-structured-data";
    let scriptTag = document.getElementById(scriptId) as HTMLScriptElement | null;

    // Default Organization & Software Schema
    const baseSchemas: Record<string, any>[] = [
      {
        "@context": "https://schema.org",
        "@type": "SoftwareApplication",
        "name": "PHANTOM-X",
        "applicationCategory": "SecurityApplication",
        "operatingSystem": "All (Web/API Cloud and On-Premises)",
        "description": SITE_CONFIG.description,
        "url": SITE_CONFIG.canonicalOrigin,
        "offers": {
          "@type": "Offer",
          "price": "0",
          "priceCurrency": "USD",
          "availability": "https://schema.org/InStock"
        }
      },
      {
        "@context": "https://schema.org",
        "@type": "Organization",
        "name": SITE_CONFIG.legalEntity,
        "url": SITE_CONFIG.canonicalOrigin,
        "logo": getCanonicalUrl("/favicon.svg"),
        "contactPoint": {
          "@type": "ContactPoint",
          "email": SITE_CONFIG.contactEmail,
          "contactType": "security inquiries"
        }
      }
    ];

    if (structuredData) {
      if (Array.isArray(structuredData)) {
        baseSchemas.push(...structuredData);
      } else {
        baseSchemas.push(structuredData);
      }
    }

    if (!scriptTag) {
      scriptTag = document.createElement("script");
      scriptTag.id = scriptId;
      scriptTag.type = "application/ld+json";
      document.head.appendChild(scriptTag);
    }
    scriptTag.textContent = JSON.stringify(baseSchemas);

    // Scroll to top on route change
    window.scrollTo(0, 0);
  }, [fullTitle, description, canonicalUrl, absoluteOgImage, ogType, noIndex, structuredData]);

  return null;
};

export default SEOHead;
