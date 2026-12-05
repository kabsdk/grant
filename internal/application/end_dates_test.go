package application

import (
	"testing"
	"time"

	"grant/internal/clock"
)

// Days from a form or the database stay the day they name in every
// time_zone; only today depends on the zone.
func TestDaysStayPutInEveryZone(t *testing.T) {
	defer clock.SetZone(clock.Zone())
	for _, name := range []string{"America/Los_Angeles", "Pacific/Kiritimati", "UTC"} {
		zone, err := time.LoadLocation(name)
		if err != nil {
			t.Fatal(err)
		}
		clock.SetZone(zone)
		on := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.UTC) }
		day := on(2026, 12, 10)
		if got := dayPointer(&day); !got.Equal(day) {
			t.Errorf("%s: a last day of %s is kept as %s", name, dayText(&day), dayText(got))
		}
		if got := LimitEnd("1w", day); !got.Equal(on(2026, 12, 17)) {
			t.Errorf("%s: a week from %s ends %s", name, dayText(&day), dayText(&got))
		}
		if got := LimitEnd("1m", on(2027, 1, 31)); !got.Equal(on(2027, 2, 28)) {
			t.Errorf("%s: a month from 2027-01-31 ends %s", name, dayText(&got))
		}
		y, m, d := time.Now().In(zone).Date()
		today := Today()
		if !today.Equal(on(y, m, d)) {
			t.Errorf("%s: today is %s, want %04d-%02d-%02d", name, dayText(&today), y, m, d)
		}
		tomorrow := today.AddDate(0, 0, 1)
		if err := checkEnd("g_x", "1w", &tomorrow, today); err != nil {
			t.Errorf("%s: tomorrow is refused as a last day: %v", name, err)
		}
		latest := LimitEnd("1w", today)
		if err := checkEnd("g_x", "1w", &latest, today); err != nil {
			t.Errorf("%s: the week's last day is refused: %v", name, err)
		}
	}
}
