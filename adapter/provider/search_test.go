package provider

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/require"
)

const searchUrl = "https://example.com/204"

// searched is a proxy that notes when it is tested.
type searched struct {
	C.Proxy
	name string

	mu      sync.Mutex
	hangs   chan struct{} // its tests, until this is closed
	works   bool
	alive   bool
	history []C.DelayHistory
	tests   []time.Time
}

func (p *searched) Name() string { return p.name }

func (p *searched) AliveForTestUrl(string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.alive
}

func (p *searched) LastDelayForTestUrl(string) uint16 { return 0xffff }

func (p *searched) ExtraDelayHistories() map[string]C.ProxyState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return map[string]C.ProxyState{searchUrl: {Alive: p.alive, History: append([]C.DelayHistory(nil), p.history...)}}
}

func (p *searched) URLTest(context.Context, string, utils.IntRanges[uint16]) (uint16, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tests = append(p.tests, time.Now())
	if hangs := p.hangs; hangs != nil {
		p.mu.Unlock()
		<-hangs
		p.mu.Lock()
	}
	p.alive = p.works
	if !p.works {
		p.history = append(p.history, C.DelayHistory{Time: time.Now()})
		return 0, errors.New("no answer")
	}
	p.history = append(p.history, C.DelayHistory{Time: time.Now(), Delay: 10})
	return 10, nil
}

func (p *searched) hang(until chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hangs = until
}

func (p *searched) set(works bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.works = works
}

// passedAt returns when it passed a test for the first time.
func (p *searched) passedAt() time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, test := range p.history {
		if test.Delay != 0 {
			return test.Time
		}
	}
	return time.Time{}
}

func (p *searched) testTimes() []time.Time {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]time.Time(nil), p.tests...)
}

// newSearched starts the health check of a provider of dead proxies whose next
// round of tests is an hour away, and has a connection asked for all the time.
func newSearched(t *testing.T, count int, demand bool, configure func(*HealthCheck)) []*searched {
	var all []*searched
	var proxies []C.Proxy
	for i := 0; i < count; i++ {
		p := &searched{name: fmt.Sprintf("n%02d", i)}
		all, proxies = append(all, p), append(proxies, p)
	}
	hc := NewHealthCheck(proxies, searchUrl, 1000, 3600, true, nil)
	hc.search.pause = slowing{20 * time.Millisecond, 20 * time.Millisecond, 1}
	hc.search.rest = slowing{100 * time.Millisecond, 200 * time.Millisecond, 8}
	hc.singleDo = singledo.NewSingle[struct{}](0) // rounds may follow each other closely here
	if configure != nil {
		configure(hc)
	}
	pd, err := NewCompatibleProvider("search", proxies, hc)
	require.NoError(t, err)
	require.NoError(t, pd.Initial())
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for demand {
			select {
			case <-stop:
				return
			case <-time.After(5 * time.Millisecond):
				pd.Touch()
			}
		}
	}()
	t.Cleanup(func() {
		close(stop)
		wg.Wait()
		_ = pd.Close()
	})
	// the round at the start
	require.Eventually(t, func() bool {
		for _, p := range all {
			if len(p.testTimes()) == 0 {
				return false
			}
		}
		return true
	}, time.Second, time.Millisecond)
	return all
}

// The network was away and all proxies failed their tests. The next round is an
// hour away, and the user asks for a page every now and then.
func TestSearchFindsTheProxyThatIsBack(t *testing.T) {
	for _, index := range []int{0, 7, 14} { // whichever it is
		t.Run(fmt.Sprint(index), func(t *testing.T) {
			all := newSearched(t, 15, true, nil)
			time.Sleep(300 * time.Millisecond)
			require.False(t, all[index].AliveForTestUrl(searchUrl))
			all[index].set(true)
			require.Eventually(t, func() bool { return all[index].AliveForTestUrl(searchUrl) }, time.Second, time.Millisecond)

			// Then all of them are tested, as another one may be better.
			require.Eventually(t, func() bool {
				found := all[index].passedAt()
				for i, p := range all {
					tests := p.testTimes()
					if i != index && tests[len(tests)-1].Before(found) {
						return false
					}
				}
				return true
			}, 2*time.Second, time.Millisecond)

			// And it is over.
			time.Sleep(50 * time.Millisecond)
			count := len(all[index].testTimes())
			time.Sleep(250 * time.Millisecond)
			require.Equal(t, count, len(all[index].testTimes()))
		})
	}
}

// The network comes back while a round of tests still waits for answers.
func TestSearchGoesOnDuringARound(t *testing.T) {
	t.Run("that began during the search", func(t *testing.T) {
		var hc *HealthCheck
		all := newSearched(t, 12, true, func(h *HealthCheck) { hc = h })
		hangs := make(chan struct{})
		defer close(hangs)
		for _, p := range all[1:] {
			p.hang(hangs)
		}
		go hc.check()
		time.Sleep(50 * time.Millisecond)
		require.True(t, hc.search.inRound.Load())
		all[0].set(true)
		require.Eventually(t, func() bool { return all[0].AliveForTestUrl(searchUrl) }, time.Second, time.Millisecond)
		require.True(t, hc.search.inRound.Load())
	})
	t.Run("that began before the network went", func(t *testing.T) {
		var hc *HealthCheck
		all := newSearched(t, 12, true, func(h *HealthCheck) {
			hc = h
			hc.interval = 100 * time.Millisecond
			hc.proxies[0].(*searched).works = true
		})
		hangs := make(chan struct{})
		defer close(hangs)
		for _, p := range all[1:] {
			p.hang(hangs)
		}
		time.Sleep(300 * time.Millisecond)
		require.True(t, hc.search.inRound.Load())
		all[0].mu.Lock()
		all[0].works, all[0].alive = false, false
		all[0].mu.Unlock()
		time.Sleep(50 * time.Millisecond)
		all[0].set(true)
		require.Eventually(t, func() bool { return all[0].AliveForTestUrl(searchUrl) }, time.Second, time.Millisecond)
		require.True(t, hc.search.inRound.Load())
	})
}

// A round tests what nobody else has tested since it began, and the search does
// not run ahead of the first round.
func TestRoundAndSearchDoNotTestTwice(t *testing.T) {
	var proxies []C.Proxy
	hangs := make(chan struct{})
	for i := 0; i < 12; i++ {
		p := &searched{name: fmt.Sprintf("n%02d", i)}
		if i < 10 { // as many as a round tests at a time
			p.hangs = hangs
		}
		proxies = append(proxies, p)
	}
	hc := NewHealthCheck(proxies, searchUrl, 1000, 3600, true, nil)
	hc.search.pause = slowing{10 * time.Millisecond, 10 * time.Millisecond, 1}
	pd, err := NewCompatibleProvider("search", proxies, hc)
	require.NoError(t, err)
	require.NoError(t, pd.Initial())
	defer pd.Close()
	for i := 0; i < 20; i++ {
		pd.Touch()
		time.Sleep(5 * time.Millisecond)
	}
	require.Empty(t, proxies[10].(*searched).testTimes())
	_, _ = proxies[10].URLTest(context.Background(), searchUrl, nil)
	close(hangs)
	require.Eventually(t, func() bool { return !hc.search.inRound.Load() }, time.Second, time.Millisecond)
	require.Len(t, proxies[10].(*searched).testTimes(), 1)
	require.Len(t, proxies[11].(*searched).testTimes(), 1)
}

func TestSearchIsNoBurst(t *testing.T) {
	all := newSearched(t, 15, true, nil)
	time.Sleep(600 * time.Millisecond)
	var times []time.Time
	for _, p := range all {
		tests := p.testTimes()
		require.Greater(t, len(tests), 2, "%s never had its turn", p.name)
		for i := 1; i < len(tests); i++ {
			require.GreaterOrEqual(t, tests[i].Sub(tests[i-1]), 95*time.Millisecond, "%s got no rest", p.name)
		}
		times = append(times, tests[1:]...)
	}
	// 600 ms are 30 pauses of 20 ms, and more than two handshakes at once are a
	// burst for some carriers.
	require.LessOrEqual(t, len(times), 31*2)
}

// First those that worked until now, the fastest first, and then all in turn: the
// history of a proxy is short, and in a long search all have failed equally often.
func TestSearchTakesTurns(t *testing.T) {
	now := time.Now()
	results := func(delays ...uint16) (history []C.DelayHistory) {
		for _, delay := range delays {
			history = append(history, C.DelayHistory{Time: now.Add(-time.Hour), Delay: delay})
		}
		return
	}
	test := proxyTest{url: searchUrl, proxies: []C.Proxy{
		&searched{name: "never", history: results(0, 0, 0)},
		&searched{name: "long ago", history: results(20, 0, 0)},
		&searched{name: "slow", history: results(100, 0)},
		&searched{name: "fast", history: results(30, 0)},
	}}
	s := newSearch()
	s.since, s.tried = now, map[try]time.Time{}
	for turn := 0; turn < 3; turn++ {
		for _, expected := range [][]string{{"fast", "slow"}, {"long ago", "never"}} {
			now = now.Add(10 * time.Second)
			var names []string
			for _, proxy := range s.next(test, now) {
				s.tried[try{proxy, searchUrl}] = now
				names = append(names, proxy.Name())
			}
			require.Equal(t, expected, names)
		}
	}
}

// Without a network for hours, the search must not cost much.
func TestSearchSlowsDown(t *testing.T) {
	s := newSearch()
	now := time.Now()
	p := &searched{name: "n"}
	s.tried = map[try]time.Time{}
	rest := func(searching time.Duration) time.Duration {
		s.since = now.Add(-searching)
		for rest := time.Second; ; rest += time.Second {
			s.tried[try{p, searchUrl}] = now.Add(-rest)
			if len(s.next(proxyTest{url: searchUrl, proxies: []C.Proxy{p}}, now)) == 1 {
				return rest
			}
		}
	}
	require.Equal(t, 5*time.Second, rest(0))
	require.Equal(t, 5*time.Second, rest(40*time.Second))
	require.Equal(t, 15*time.Second, rest(2*time.Minute))
	require.Equal(t, time.Minute, rest(8*time.Minute))
	require.Equal(t, time.Minute, rest(24*time.Hour))

	require.Equal(t, 2*time.Second, s.pause.after(0))
	require.Equal(t, 2*time.Second, s.pause.after(2*time.Minute))
	require.Equal(t, 10*time.Second, s.pause.after(24*time.Hour))
}

func TestNoSearchWithoutDemand(t *testing.T) {
	all := newSearched(t, 5, false, nil)
	time.Sleep(300 * time.Millisecond)
	for _, p := range all {
		require.Len(t, p.testTimes(), 1)
	}
}

// Nobody asks for a page any more: the phone is in a pocket.
func TestSearchEndsWithTheDemand(t *testing.T) {
	var hc *HealthCheck
	all := newSearched(t, 5, false, func(h *HealthCheck) { hc = h })
	tests := func() (sum int) {
		for _, p := range all {
			sum += len(p.testTimes())
		}
		return
	}
	for turn := 0; turn < 2; turn++ {
		before := tests()
		for i := 0; i < 20; i++ {
			hc.touch()
			time.Sleep(10 * time.Millisecond)
		}
		require.Greater(t, tests(), before)
		time.Sleep(50 * time.Millisecond)
		before = tests()
		time.Sleep(300 * time.Millisecond)
		require.Equal(t, before, tests())
	}
}

func TestNoSearchWhileOneWorks(t *testing.T) {
	all := newSearched(t, 5, true, nil)
	all[3].set(true)
	require.Eventually(t, func() bool { return all[3].AliveForTestUrl(searchUrl) }, time.Second, time.Millisecond)
	time.Sleep(200 * time.Millisecond) // the round that follows
	before := len(all[0].testTimes())
	time.Sleep(300 * time.Millisecond)
	require.Equal(t, before, len(all[0].testTimes()))
}

// Groups with a filter test a part of the provider's proxies with their own URL.
// That the others work does not help them.
func TestSearchKeepsToTheFilter(t *testing.T) {
	all := newSearched(t, 6, true, func(hc *HealthCheck) {
		hc.url = ""
		hc.registerHealthCheckTask(searchUrl, nil, "n00`n0[45]", 0)
		other := hc.proxies[1].(*searched)
		other.alive, other.works = true, true
		// The round at the start skips these.
		for _, i := range []int{1, 2, 3} {
			p := hc.proxies[i].(*searched)
			p.tests = append(p.tests, time.Now())
		}
	})
	time.Sleep(300 * time.Millisecond)
	for i, p := range all {
		if i == 0 || i > 3 {
			require.Greater(t, len(p.testTimes()), 1, p.name)
		} else {
			require.Len(t, p.testTimes(), 1, p.name)
		}
	}
	all[5].set(true)
	require.Eventually(t, func() bool { return all[5].AliveForTestUrl(searchUrl) }, time.Second, time.Millisecond)
}

// The members of a filter are those of the provider's present proxies, and of the
// filters of all groups.
func TestMembersOfTheFilter(t *testing.T) {
	before := []C.Proxy{&searched{name: "a1"}, &searched{name: "b1"}}
	after := []C.Proxy{&searched{name: "b2"}, &searched{name: "a2"}}
	hc := NewHealthCheck(before, "", 1000, 0, true, nil)
	hc.registerHealthCheckTask(searchUrl, nil, "^a", 0)
	require.Equal(t, before[:1], hc.tests()[0].proxies)
	hc.setProxies(after)
	require.Equal(t, after[1:], hc.tests()[0].proxies)
	hc.registerHealthCheckTask(searchUrl, nil, "^b", 0)
	require.Equal(t, after, hc.tests()[0].proxies)
}

func TestSearchEndsWithTheProvider(t *testing.T) {
	var hc *HealthCheck
	all := newSearched(t, 3, true, func(h *HealthCheck) { hc = h })
	time.Sleep(150 * time.Millisecond)
	hc.close()
	time.Sleep(50 * time.Millisecond)
	before := len(all[0].testTimes())
	time.Sleep(300 * time.Millisecond)
	require.Equal(t, before, len(all[0].testTimes()))
}
