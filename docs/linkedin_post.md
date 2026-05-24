# LinkedIn Post — CVE Intelligence Aggregator

Most vulnerability dashboards sort by CVSS score and call it prioritization.

After weeks of watching the npm supply chain compromise unfold — compromised packages, malicious CI workflows, maintainer accounts getting hijacked — I wanted a local feed I could filter and reason about myself.

So I built a CVE aggregator that pulls from:
• NVD API v2.0
• CISA KEV
• GitHub Security Advisories

Everything gets normalized into SQLite with a custom priority score that boosts actively exploited vulnerabilities above raw CVSS severity.

The implementation problems ended up being more interesting than the project itself.

NVD rate limits aggressively and returns random 403s without retry metadata. My first ingestion pipeline would just stall halfway through bulk syncs because I assumed normal rate-limit behavior.

Then the normalization problems started. The same CVE regularly appeared with conflicting severity values, different timestamps, inconsistent descriptions, and missing exploit metadata depending on the source. Naive insert logic silently overwrote better data.

I eventually moved to explicit source-precedence rules using SQLite `ON CONFLICT DO UPDATE` to handle merges between feeds.

The scheduler caused another issue. I originally ran APScheduler background syncs inside the same Flask process using shared SQLite connections. It worked fine locally until concurrent writes started deadlocking scheduled refreshes.

The fix ended up being a connection-per-request pattern with isolated transactions for scheduler jobs.

Even the watchlist system failed initially. Simple substring matching meant searching for "go" flagged almost every advisory mentioning Google. Regex word boundaries fixed it.

The final system is still small:
• Flask dashboard
• Rich CLI
• Scheduled feed syncs
• Exploit-aware prioritization

Building the aggregator changed how I think about vulnerability intelligence.

The difficult part isn't collecting CVEs. It's deciding which signals deserve trust.

https://github.com/Aayushbankar/cve_aggregator

#CyberSecurity #Python #SQLite #InfoSec #BackendEngineering
