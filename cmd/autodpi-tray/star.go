package main

import "time"

// The star card asks for a star on GitHub: first after some hours of use,
// then again after a while, longer after a press on one of its star buttons.
const (
	starFirst = 6 * time.Hour
	starLong  = 30 * 24 * time.Hour
)

// starWait is how long "Later" puts the card off; laters is how many times it
// was the answer before.
func starWait(laters int) time.Duration {
	const day = 24 * time.Hour
	switch laters {
	case 0:
		return day
	case 1:
		return 3 * day
	}
	return 7 * day
}

// starDue tells whether to ask now. next is when to (unix seconds; 0 until
// the service was first seen active).
func starDue(next int64, now time.Time) bool {
	return next > 0 && now.Unix() >= next
}
