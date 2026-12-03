package accounthttp

import (
	"log"
	"net/netip"
	"sync"
	"time"
)

// visitorBudget limits how fast one visitor's requests may take one of My
// account's few handler slots (selfservice_ui.concurrency). Without it, one
// client sending a few hundred cheap requests a second, even for the
// stylesheet or /ready, keeps every slot busy, and everyone else gets 503.
// The sign-in and recovery limits don't help there: they are checked inside
// a slot, and only for those forms.
//
// It is a token bucket per visitor, kept in memory: a restart forgets it,
// which is fine for a limit measured in seconds. A visitor is an IPv4
// address or an IPv6 /48: one household gets a /64 or more, up to a /48, and
// a /48 is free from tunnel brokers, so per /64 one attacker would count as
// 65,536 visitors (accounts.clientBudget counts /48s too). The budget only spreads the slots
// fairly; the database-backed limits still decide how often a visitor may
// try a password or ask for a reset link.
type visitorBudget struct {
	mu      sync.Mutex
	buckets map[netip.Prefix]*bucket
	lastLog time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

const (
	// Every page is the HTML, account.css and account.js, none of them cached
	// (Cache-Control: no-store), so a person clicking through My account
	// sends a few requests a second at most; scripted browsers, such as the
	// test journeys, several times that. The budget only has to stop the
	// hundreds a second that fill the slots: at 10 a second, one visitor
	// keeps a slot busy for a few percent of the time.
	budgetBurst  = 60
	budgetPerSec = 10
	// At most this many visitors are tracked, about 1 MiB. When it is full,
	// visitors whose bucket has refilled are forgotten first; if none has,
	// a new visitor is let through untracked rather than refused. A flood
	// from that many addresses is a distributed attack, which belongs to
	// the CDN or proxy in front; refusing newcomers then would refuse
	// everyone.
	budgetVisitors = 16384
)

// allow takes one request from the visitor's budget and reports whether there
// was one to take.
func (b *visitorBudget) allow(ip netip.Addr, now time.Time) bool {
	key := visitorKey(ip)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buckets == nil {
		b.buckets = map[netip.Prefix]*bucket{}
	}
	v, ok := b.buckets[key]
	if !ok {
		if len(b.buckets) >= budgetVisitors {
			b.forgetRefilled(now)
		}
		if len(b.buckets) >= budgetVisitors {
			return true
		}
		v = &bucket{tokens: budgetBurst, at: now}
		b.buckets[key] = v
	}
	v.tokens = min(budgetBurst, v.tokens+now.Sub(v.at).Seconds()*budgetPerSec)
	v.at = now
	if v.tokens < 1 {
		if now.Sub(b.lastLog) >= time.Minute {
			// Once a minute, and without the address: anyone can trigger it.
			b.lastLog = now
			log.Printf("selfservice: refused a request with 429: a visitor sent more than %d requests a second", budgetPerSec)
		}
		return false
	}
	v.tokens--
	return true
}

// forgetRefilled drops visitors whose bucket would be full again by now: they
// behave like new visitors, so forgetting them changes nothing.
func (b *visitorBudget) forgetRefilled(now time.Time) {
	for key, v := range b.buckets {
		if v.tokens+now.Sub(v.at).Seconds()*budgetPerSec >= budgetBurst {
			delete(b.buckets, key)
		}
	}
}

// visitorKey groups IPv6 addresses by /48.
func visitorKey(ip netip.Addr) netip.Prefix {
	if ip.Is4() {
		return netip.PrefixFrom(ip, 32)
	}
	prefix, _ := ip.Prefix(48)
	return prefix
}
