function assessRisk(flaggedLinks = [], visibleText = "") {
  const FLAG_POINTS = {
    ip_address: 30,
    at_symbol_in_url: 25,
    punycode_hostname: 25,
    url_shortener: 15,
    suspicious_tld: 15,
    non_https_protocol: 10,
    excessive_subdomains: 10,
    excessive_hyphens: 10
  };

  const FLAG_LABELS = {
    ip_address: "IP-based URL",
    at_symbol_in_url: "URL contains '@' symbol",
    punycode_hostname: "Punycode (xn--) domain",
    url_shortener: "Known URL shortener",
    suspicious_tld: "Suspicious top-level domain",
    non_https_protocol: "Non-HTTPS link",
    excessive_subdomains: "Excessive subdomain levels",
    excessive_hyphens: "Excessive hyphens in hostname"
  };

  const PHRASE_GROUPS = [
    {
      key: "urgency",
      label: "Urgency language detected",
      phrases: ["act now", "immediately", "within 24 hours", "account suspended"]
    },
    {
      key: "credentials",
      label: "Credential request language detected",
      phrases: ["verify your account", "confirm your password", "login to continue"]
    },
    {
      key: "otp_banking",
      label: "OTP or banking request detected",
      phrases: ["otp", "cvv", "pin number", "bank account"]
    },
    {
      key: "prize",
      label: "Prize or lottery lure detected",
      phrases: ["you have won", "claim your prize", "lottery"]
    }
  ];

  const flagCounts = {};
  let rawLinkScore = 0;

  if (Array.isArray(flaggedLinks)) {
    for (const link of flaggedLinks) {
      const flags = Array.isArray(link?.flags) ? link.flags : [];
      for (const flag of flags) {
        const isBrandImpersonation = typeof flag === "string" &&
          flag.startsWith("brand impersonation:");
        if (isBrandImpersonation) {
          rawLinkScore += 25;
          flagCounts[flag] = (flagCounts[flag] || 0) + 1;
        } else if (Object.prototype.hasOwnProperty.call(FLAG_POINTS, flag)) {
          rawLinkScore += FLAG_POINTS[flag];
          flagCounts[flag] = (flagCounts[flag] || 0) + 1;
        }
      }
    }
  }

  const linkScore = Math.min(70, rawLinkScore);

  const textSample = typeof visibleText === "string"
    ? visibleText.slice(0, 20000).toLowerCase()
    : "";

  const matchedGroups = new Set();
  let rawMessageScore = 0;

  for (const group of PHRASE_GROUPS) {
    if (group.phrases.some((phrase) => textSample.includes(phrase))) {
      matchedGroups.add(group.key);
      rawMessageScore += 10;
    }
  }

  const messageScore = Math.min(30, rawMessageScore);
  const score = Math.min(100, linkScore + messageScore);

  let level = "Low";
  if (score >= 60) {
    level = "High";
  } else if (score >= 30) {
    level = "Medium";
  }

  const reasons = [];
  for (const [flag, count] of Object.entries(flagCounts)) {
    const label = FLAG_LABELS[flag] || flag;
    reasons.push(`${label} (${count} ${count === 1 ? "link" : "links"})`);
  }
  for (const group of PHRASE_GROUPS) {
    if (matchedGroups.has(group.key)) {
      reasons.push(group.label);
    }
  }

  const tips = [];
  if (Object.keys(flagCounts).length > 0) {
    tips.push("Do not click flagged links on this page.");
  }
  if (matchedGroups.has("credentials") || matchedGroups.has("otp_banking")) {
    tips.push("Never share OTPs, PINs, or passwords on unverified pages.");
  }
  if (matchedGroups.has("urgency") || matchedGroups.has("prize")) {
    tips.push("Be skeptical of urgent demands or prize claims.");
  }
  tips.push("Verify the sender through an official website or app.");
  if (tips.length < 2) {
    tips.push("Check the full domain name and HTTPS status before proceeding.");
  }

  return {
    score,
    level,
    reasons,
    tips: tips.slice(0, 4)
  };
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { assessRisk };
}
