// Package donate holds where AutoDPI can be supported: its GitHub page (for a
// star), the GitHub Sponsors page and two crypto addresses. The pages
// (internal/ui/web) get them from here; the macOS app keeps its own copy
// (macos-app/Sources/Donate.swift), and a test keeps the two the same.
package donate

const (
	// RepoURL is AutoDPI's page on GitHub, where it can be starred.
	RepoURL = "https://github.com/Shuushi0/AutoDPI"
	// SponsorsURL is the GitHub Sponsors page.
	SponsorsURL = "https://github.com/sponsors/Shuushi0"
	// BTC is a native SegWit address (bc1q…).
	BTC = "bc1q6pz0swjw3s9usvad8e5lc8vaqvecjf5lqltmxl"
	// USDT is a TRON address (T…), for USDT on TRON (TRC-20) only.
	USDT = "TQMT9wZdSivLBZ9Yp1K45c95um2bqSCBDS"
)
