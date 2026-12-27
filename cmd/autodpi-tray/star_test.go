package main

import (
	"testing"
	"time"
)

func TestStarIsAskedWhenItsTimeComes(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		name string
		next int64
		want bool
	}{
		{"never seen active", 0, false},
		{"not yet", now.Unix() + 1, false},
		{"now", now.Unix(), true},
	} {
		if got := starDue(c.next, now); got != c.want {
			t.Errorf("%s: starDue = %v", c.name, got)
		}
	}
	for laters, days := range []int{1, 3, 7, 7} {
		if got := starWait(laters); got != time.Duration(days)*24*time.Hour {
			t.Errorf("Later number %d waits %v", laters+1, got)
		}
	}
}
