package exit

import "testing"

func TestRecordSharesHistoryAndKeepsTenPerURL(t *testing.T) {
	var r Record
	if got := r.Health("a"); !got.Alive || got.Delay != 0xffff {
		t.Fatal(got)
	}
	for i := 1; i <= 12; i++ {
		r.Add("a", uint16(i), true)
	}
	r.Add("b", 20, false)
	if got := r.Health("a"); !got.Alive || got.Delay != 12 {
		t.Fatal(got)
	}
	if got := r.Health("b"); got.Alive || got.Delay != 0xffff {
		t.Fatal(got)
	}
	r.mu.RLock()
	n := len(r.urls["a"].history)
	r.mu.RUnlock()
	if n != 10 {
		t.Fatal(n)
	}
	h := r.History()
	if h[len(h)-1].Delay != 0 {
		t.Fatal("failed probe looks successful in REST history")
	}
	h[0].Delay = 123
	if r.History()[0].Delay == 123 {
		t.Fatal("history aliases live state")
	}
}
