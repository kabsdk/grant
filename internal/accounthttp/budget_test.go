package accounthttp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"grant/internal/accountconfig"
)

func TestVisitorBudget(t *testing.T) {
	var b visitorBudget
	now := time.Now()
	a, other := netip.MustParseAddr("192.0.2.4"), netip.MustParseAddr("192.0.2.5")
	for i := range budgetBurst {
		if !b.allow(a, now) {
			t.Fatalf("request %d refused within the burst", i+1)
		}
	}
	if b.allow(a, now) {
		t.Fatal("a request past the burst was allowed")
	}
	if !b.allow(other, now) {
		t.Fatal("another visitor paid for the first one's requests")
	}
	if !b.allow(a, now.Add(time.Second/budgetPerSec)) {
		t.Fatal("the budget did not refill")
	}
	// One /48 is one visitor, whichever of its /64s it sends from.
	var v6 visitorBudget
	for range budgetBurst {
		v6.allow(netip.MustParseAddr("2001:db8:1:2::1"), now)
	}
	if v6.allow(netip.MustParseAddr("2001:db8:1:ffff::9"), now) {
		t.Fatal("another /64 in the same /48 had its own budget")
	}
	if !v6.allow(netip.MustParseAddr("2001:db8:2::1"), now) {
		t.Fatal("the next /48 shared the budget")
	}
}

// Memory stays bounded: refilled visitors are forgotten first, and when none
// has refilled a newcomer passes untracked instead of being refused.
func TestVisitorBudgetIsBounded(t *testing.T) {
	var b visitorBudget
	now := time.Now()
	for i := range budgetVisitors {
		b.allow(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), now)
	}
	newcomer := netip.MustParseAddr("192.0.2.9")
	if !b.allow(newcomer, now) || len(b.buckets) != budgetVisitors {
		t.Fatalf("a newcomer was refused or tracked past the limit: %d", len(b.buckets))
	}
	if !b.allow(newcomer, now.Add(time.Minute)) || len(b.buckets) != 1 {
		t.Fatalf("refilled visitors were kept: %d", len(b.buckets))
	}
}

func TestVisitorBudgetAnswers429BeforeASlot(t *testing.T) {
	h := New(config(t), nil)
	for range budgetBurst {
		h.ServeHTTP(httptest.NewRecorder(), request("/static/account.css"))
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, request("/static/account.css"))
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "1" {
		t.Fatalf("got %d, Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
}

// A slow body is read before the request takes a slot, so it can't keep
// other visitors out. With one slot, a request still waiting for its body
// mustn't make the next one wait or fail.
func TestSlowBodyHoldsNoSlot(t *testing.T) {
	h := New(site(t, accountconfig.Settings{PublicURL: "https://accounts.example.test", TrustedProxies: []string{"127.0.0.1/32"}, Concurrency: 1}), nil)
	body, writer := io.Pipe()
	slow := request("/login")
	slow.Method = "POST"
	slow.Header.Set("Origin", "https://accounts.example.test")
	slow.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	slow.Body = body
	done := make(chan struct{})
	go func() {
		h.ServeHTTP(httptest.NewRecorder(), slow)
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	// Still reading its body, and holding no slot meanwhile.
	select {
	case <-done:
		t.Fatal("the request was answered without its body being read first")
	default:
	}
	if len(h.slots) != 0 {
		t.Fatal("a request waiting for its body holds a slot")
	}
	w := httptest.NewRecorder()
	other := request("/")
	other.Header.Set("X-Forwarded-For", "192.0.2.5")
	h.ServeHTTP(w, other)
	if strings.TrimSpace(w.Body.String()) == "Unavailable." {
		t.Fatal("a request waiting for its body held the only slot")
	}
	writer.Close()
	<-done
}

// A body over MaxRequest without a Content-Length is refused while it is
// read, still before a slot.
func TestOversizedChunkedBody(t *testing.T) {
	h := New(config(t), nil)
	r := request("/login")
	r.Method = "POST"
	r.Header.Set("Origin", "https://accounts.example.test")
	r.ContentLength = -1
	r.Body = io.NopCloser(strings.NewReader(strings.Repeat("a", 33<<10)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("got %d", w.Code)
	}
}
