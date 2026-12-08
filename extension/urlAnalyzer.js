function analyzeUrl(href) {
  const flags = [];

  try {
    const parsed = new URL(href);
    const hostname = parsed.hostname.toLowerCase();

    // 1. Hostname is an IP address (IPv4 or IPv6)
    const isIpv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname) &&
      hostname.split(".").every((octet) => Number(octet) >= 0 && Number(octet) <= 255);
    const isIpv6 = hostname.startsWith("[") && hostname.endsWith("]");
    if (isIpv4 || isIpv6) {
      flags.push("ip_address");
    }

    // 2. More than 3 subdomain levels
    if (!isIpv4 && !isIpv6 && hostname) {
      const labels = hostname.split(".").filter(Boolean);
      const subdomainCount = Math.max(0, labels.length - 2);
      if (subdomainCount > 3) {
        flags.push("excessive_subdomains");
      }
    }

    // 3. @ in the URL
    if (href.includes("@")) {
      flags.push("at_symbol_in_url");
    }

    // 4. Punycode (xn--) in the hostname
    if (hostname.includes("xn--")) {
      flags.push("punycode_hostname");
    }

    // 5. More than 3 hyphens in the hostname
    const hyphenCount = (hostname.match(/-/g) || []).length;
    if (hyphenCount > 3) {
      flags.push("excessive_hyphens");
    }

    // 6. Non-HTTPS protocol
    if (parsed.protocol !== "https:") {
      flags.push("non_https_protocol");
    }

    // 7. Known URL-shortener domains
    const shorteners = ["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd"];
    if (shorteners.some((domain) => hostname === domain || hostname.endsWith(`.${domain}`))) {
      flags.push("url_shortener");
    }

    // 8. Brand impersonation
    const brands = [
      { name: "paypal", domains: ["paypal.com"] },
      { name: "google", domains: ["google.com"] },
      { name: "microsoft", domains: ["microsoft.com"] },
      { name: "amazon", domains: ["amazon.com"] },
      { name: "apple", domains: ["apple.com"] },
      { name: "netflix", domains: ["netflix.com"] },
      { name: "hdfc", domains: ["hdfc.com", "hdfcbank.com"] },
      { name: "sbi", domains: ["onlinesbi.sbi", "sbi.co.in"] },
      { name: "icici", domains: ["icicibank.com"] },
      { name: "paytm", domains: ["paytm.com"] },
      { name: "phonepe", domains: ["phonepe.com"] }
    ];
    for (const brand of brands) {
      if (!hostname.includes(brand.name)) {
        continue;
      }
      const isOfficial = brand.domains.some(
        (domain) => hostname === domain || hostname.endsWith(`.${domain}`)
      );
      if (!isOfficial) {
        flags.push(`brand impersonation: ${brand.name}`);
      }
    }

    // 8. Suspicious TLDs
    const suspiciousTlds = [".zip", ".top", ".xyz", ".click", ".tk"];
    if (suspiciousTlds.some((tld) => hostname.endsWith(tld))) {
      flags.push("suspicious_tld");
    }
  } catch {
    return { href, flags: [], suspicious: false };
  }

  return {
    href,
    flags,
    suspicious: flags.length > 0
  };
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { analyzeUrl };
}
