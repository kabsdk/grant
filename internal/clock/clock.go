// Package clock holds the time zone Grant shows times in, on both sites and
// in mail: time_zone in grant.yaml, else UTC. Every time shown names its zone.
package clock

import "time"

var zone = time.UTC

// SetZone sets the zone times are shown in; main does it once at start.
func SetZone(z *time.Location) { zone = z }

// Zone is the zone times are shown in.
func Zone() *time.Location { return zone }

// Stamp is a moment as pages show it, such as 2026-12-05 14:32 CET.
func Stamp(t time.Time) string { return t.In(zone).Format("2006-01-02 15:04 MST") }

// StampSeconds is Stamp to the second, for sync runs.
func StampSeconds(t time.Time) string { return t.In(zone).Format("2006-01-02 15:04:05 MST") }

// Clock is a time of day, such as 14:32 CET.
func Clock(t time.Time) string { return t.In(zone).Format("15:04 MST") }

// Moment is Stamp without the zone, for a column whose heading names it
// (ZoneName).
func Moment(t time.Time) string { return t.In(zone).Format("2006-01-02 15:04") }

// ZoneName is the zone's abbreviation now, such as CET, for a heading over
// Moments.
func ZoneName() string { return time.Now().In(zone).Format("MST") }
