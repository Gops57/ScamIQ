from urllib.parse import urlparse


# Real VirusTotal and Google Safe Browsing lookups are planned and will replace this list when API keys are configured.
MOCK_BLOCKLIST = {
    "paypal-secure-login.xyz",
    "free-prize.xyz",
    "secure-login.example.com",
    "192.168.1.1",
    "evil.com",
}


def check_urls(urls):
    results = []

    for url in urls[:50]:
        malicious = False
        try:
            hostname = urlparse(url).hostname
            malicious = hostname.lower() in MOCK_BLOCKLIST if hostname else False
        except Exception:
            malicious = False

        results.append({
            "url": url,
            "source": "mock",
            "malicious": malicious,
        })

    return results
