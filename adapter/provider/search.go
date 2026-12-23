package provider

import (
	"context"
	"sort"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// While the tests say that none of its proxies works, a group refuses or loses
// every connection, and the next round of tests may be a whole interval away. In
// a lab with our app's config, 40 s without a network were followed by another
// 60 without a page, although all proxies were back.
//
// So as long as somebody asks for a connection, the proxies are tried in turn
// until one works, a few at a time. This goes slower than a round of tests, and
// each of them is left alone for a while after a test: some carriers answer a
// burst of handshakes by blocking the address for a minute. The longer it takes,
// the slower it gets.
const searchAtOnce = 2

var (
	searchPause = slowing{2 * time.Second, 10 * time.Second, 64} // between tries
	searchRest  = slowing{5 * time.Second, time.Minute, 8}       // of one proxy
)

// slowing is a part of the time that the search has taken so far, within limits.
type slowing struct {
	atLeast, atMost time.Duration
	part            time.Duration
}

func (s slowing) after(elapsed time.Duration) time.Duration {
	switch d := elapsed / s.part; {
	case d < s.atLeast:
		return s.atLeast
	case d > s.atMost:
		return s.atMost
	default:
		return d
	}
}

type search struct {
	wanted  chan struct{} // a connection is asked for while no proxy works
	found   chan struct{} // one works again
	inRound atomic.Bool   // a round of tests is under way

	pause, rest slowing

	// used by findWorking only
	since, last time.Time
	tried       map[try]time.Time
}

type try struct {
	proxy C.Proxy
	url   string
}

func newSearch() *search {
	return &search{
		wanted: make(chan struct{}, 1),
		found:  make(chan struct{}, 1),
		pause:  searchPause,
		rest:   searchRest,
	}
}

// failedTests returns the tests that no proxy passes at the moment.
func (hc *HealthCheck) failedTests() (failed []proxyTest) {
	for _, test := range hc.tests() {
		if len(test.proxies) != 0 && !anyAlive(test) {
			failed = append(failed, test)
		}
	}
	return failed
}

func anyAlive(test proxyTest) bool {
	for _, proxy := range test.proxies {
		if proxy.AliveForTestUrl(test.url) {
			return true
		}
	}
	return false
}

// searches reports whether no proxy works and process looks for one.
func (hc *HealthCheck) searches() bool {
	return hc.auto() && len(hc.failedTests()) != 0
}

// wantWorking has process look for a proxy that works if none does.
func (hc *HealthCheck) wantWorking() {
	if hc.searches() {
		select {
		case hc.search.wanted <- struct{}{}:
		default:
		}
	}
}

// findWorking tries the proxies in turn until one works or nobody asks for a
// connection any more; the next one who does starts it again.
func (hc *HealthCheck) findWorking(rounds <-chan time.Time) {
	s := hc.search
	if now := time.Now(); now.Sub(s.last) > s.rest.atMost {
		s.since, s.tried = now, make(map[try]time.Time)
	}
	select {
	case <-s.found: // by the search before this one
	default:
	}
	for searched := false; ; searched = true {
		s.last = time.Now()
		failed := hc.failedTests()
		for _, test := range failed {
			for _, proxy := range s.next(test, s.last) {
				s.tried[try{proxy, test.url}] = s.last
				go hc.try(proxy, test)
			}
		}
		if len(failed) == 0 {
			s.last = time.Time{}
			if searched {
				go hc.check() // which one is the best now
			}
			return
		}

		pause := time.NewTimer(s.pause.after(s.last.Sub(s.since)))
		select {
		case <-s.found:
		case <-pause.C:
			if hc.lastTouch.Load().Before(s.last) {
				return
			}
		case <-rounds:
			go hc.check()
		case <-hc.ctx.Done():
			pause.Stop()
			return
		}
		pause.Stop()
	}
}

// next picks those whose turn it is: the one that has waited longest since its
// last test first, and in the first turn the ones that worked until now.
func (s *search) next(test proxyTest, now time.Time) (next []C.Proxy) {
	rest := s.rest.after(now.Sub(s.since))

	type candidate struct {
		proxy    C.Proxy
		tried    time.Time // in this search
		failures int       // since it worked
		delay    uint16
	}
	var candidates []candidate
	for _, proxy := range test.proxies {
		c := candidate{proxy: proxy, tried: s.tried[try{proxy, test.url}], delay: 0xffff}
		history := proxy.ExtraDelayHistories()[test.url].History
		if len(history) == 0 && s.inRound.Load() {
			continue // its turn comes, at the pace of a round
		}
		if len(history) != 0 && now.Sub(history[len(history)-1].Time) < rest || now.Sub(c.tried) < rest {
			continue
		}
		for i := len(history) - 1; i >= 0; i-- {
			if history[i].Delay != 0 {
				c.delay = history[i].Delay
				break
			}
			c.failures++
		}
		candidates = append(candidates, c)
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		switch {
		case !a.tried.Equal(b.tried):
			return a.tried.Before(b.tried)
		case a.failures != b.failures:
			return a.failures < b.failures
		default:
			return a.delay < b.delay
		}
	})
	for i := 0; i < len(candidates) && i < searchAtOnce; i++ {
		next = append(next, candidates[i].proxy)
	}
	return next
}

// lastTest returns the result of the last test of proxy with url.
func lastTest(proxy C.Proxy, url string) (last C.DelayHistory) {
	if history := proxy.ExtraDelayHistories()[url].History; len(history) != 0 {
		last = history[len(history)-1]
	}
	return last
}

func (hc *HealthCheck) try(proxy C.Proxy, test proxyTest) {
	ctx, cancel := context.WithTimeout(hc.ctx, hc.timeout)
	defer cancel()
	_, _ = proxy.URLTest(ctx, test.url, test.expectedStatus)
	if proxy.AliveForTestUrl(test.url) {
		log.Infoln("%s works again", proxy.Name())
		select {
		case hc.search.found <- struct{}{}:
		default:
		}
	}
}
