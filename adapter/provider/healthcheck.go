package provider

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/singledo"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/dlclark/regexp2"
	"golang.org/x/sync/errgroup"
)

type HealthCheckOption struct {
	URL      string
	Interval uint
}

type extraOption struct {
	expectedStatus utils.IntRanges[uint16]
	filters        map[string]struct{}
	members        []C.Proxy // that pass the filters; nil until they are asked for
}

type HealthCheck struct {
	ctx            context.Context
	ctxCancel      context.CancelFunc
	url            string
	extra          map[string]*extraOption
	mu             sync.Mutex
	proxies        []C.Proxy
	interval       time.Duration
	lazy           bool
	expectedStatus utils.IntRanges[uint16]
	lastTouch      atomic.TypedValue[time.Time]
	singleDo       *singledo.Single[struct{}]
	timeout        time.Duration
	search         *search
}

func (hc *HealthCheck) process() {
	ticker := time.NewTicker(hc.interval)
	go hc.check()
	for {
		select {
		case <-ticker.C:
			lastTouch := hc.lastTouch.Load()
			since := time.Since(lastTouch)
			if !hc.lazy || since < hc.interval {
				go hc.check()
			} else {
				log.Debugln("Skip once health check because we are lazy")
			}
		case <-hc.search.wanted:
			hc.findWorking(ticker.C)
		case <-hc.ctx.Done():
			ticker.Stop()
			return
		}
	}
}

func (hc *HealthCheck) setProxies(proxies []C.Proxy) {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	hc.proxies = proxies
	for _, option := range hc.extra {
		option.members = nil
	}
}

func (hc *HealthCheck) registerHealthCheckTask(url string, expectedStatus utils.IntRanges[uint16], filter string, interval uint) {
	url = strings.TrimSpace(url)
	if len(url) == 0 || url == hc.url {
		log.Debugln("ignore invalid health check url: %s", url)
		return
	}

	hc.mu.Lock()
	defer hc.mu.Unlock()

	// if the provider has not set up health checks, then modify it to be the same as the group's interval
	if hc.interval == 0 {
		hc.interval = time.Duration(interval) * time.Second
	}

	if hc.extra == nil {
		hc.extra = make(map[string]*extraOption)
	}

	// prioritize the use of previously registered configurations, especially those from provider
	if _, ok := hc.extra[url]; ok {
		// provider default health check does not set filter
		if url != hc.url && len(filter) != 0 {
			splitAndAddFiltersToExtra(filter, hc.extra[url])
		}

		log.Debugln("health check url: %s exists", url)
		return
	}

	option := &extraOption{filters: map[string]struct{}{}, expectedStatus: expectedStatus}
	splitAndAddFiltersToExtra(filter, option)
	hc.extra[url] = option
}

func splitAndAddFiltersToExtra(filter string, option *extraOption) {
	option.members = nil
	filter = strings.TrimSpace(filter)
	if len(filter) != 0 {
		for _, regex := range strings.Split(filter, "`") {
			regex = strings.TrimSpace(regex)
			if len(regex) != 0 {
				option.filters[regex] = struct{}{}
			}
		}
	}
}

func (hc *HealthCheck) auto() bool {
	return hc.interval != 0
}

func (hc *HealthCheck) touch() {
	hc.lastTouch.Store(time.Now())
	hc.wantWorking()
}

// proxyTest is one test and the proxies that have to pass it.
type proxyTest struct {
	url            string
	expectedStatus utils.IntRanges[uint16]
	proxies        []C.Proxy
}

func (hc *HealthCheck) tests() (tests []proxyTest) {
	hc.mu.Lock()
	defer hc.mu.Unlock()
	if len(hc.proxies) == 0 {
		return nil
	}

	// default health check
	if url := strings.TrimSpace(hc.url); len(url) != 0 {
		tests = append(tests, proxyTest{url, hc.expectedStatus, hc.proxies})
	}

	// extra health check
	for url, option := range hc.extra {
		tests = append(tests, proxyTest{url, option.expectedStatus, option.filter(hc.proxies)})
	}
	return tests
}

// filter skips proxies that do not require health check
func (option *extraOption) filter(proxies []C.Proxy) []C.Proxy {
	if len(option.filters) == 0 {
		return proxies
	}
	if option.members == nil {
		filters := make([]string, 0, len(option.filters))
		for filter := range option.filters {
			filters = append(filters, filter)
		}
		filterReg := regexp2.MustCompile(strings.Join(filters, "|"), regexp2.None)

		option.members = []C.Proxy{}
		for _, proxy := range proxies {
			if match, _ := filterReg.MatchString(proxy.Name()); match {
				option.members = append(option.members, proxy)
			}
		}
	}
	return option.members
}

func (hc *HealthCheck) check() {
	tests := hc.tests()
	if len(tests) == 0 {
		return
	}

	_, _, _ = hc.singleDo.Do(func() (struct{}, error) {
		hc.search.inRound.Store(true)
		defer hc.search.inRound.Store(false)
		start := time.Now()

		id := utils.NewUUIDV4().String()
		log.Debugln("Start New Health Checking {%s}", id)
		b := new(errgroup.Group)
		b.SetLimit(10)

		for _, test := range tests {
			hc.execute(b, id, test, start)
		}
		_ = b.Wait()
		log.Debugln("Finish A Health Checking {%s}", id)
		return struct{}{}, nil
	})
}

func (hc *HealthCheck) execute(b *errgroup.Group, uid string, test proxyTest, start time.Time) {
	url := test.url
	for _, proxy := range test.proxies {
		p := proxy
		b.Go(func() error {
			if lastTest(p, url).Time.After(start) {
				return nil // by another group, or by the search for a proxy that works
			}
			ctx, cancel := context.WithTimeout(hc.ctx, hc.timeout)
			defer cancel()
			log.Debugln("Health Checking, proxy: %s, url: %s, id: {%s}", p.Name(), url, uid)
			_, _ = p.URLTest(ctx, url, test.expectedStatus)
			log.Debugln("Health Checked, proxy: %s, url: %s, alive: %t, delay: %d ms uid: {%s}", p.Name(), url, p.AliveForTestUrl(url), p.LastDelayForTestUrl(url), uid)
			return nil
		})
	}
}

func (hc *HealthCheck) close() {
	hc.ctxCancel()
}

func NewHealthCheck(proxies []C.Proxy, url string, timeout uint, interval uint, lazy bool, expectedStatus utils.IntRanges[uint16]) *HealthCheck {
	if url == "" {
		expectedStatus = nil
		interval = 0
	}
	if timeout == 0 {
		timeout = 5000
	}
	ctx, cancel := context.WithCancel(context.Background())

	return &HealthCheck{
		ctx:            ctx,
		ctxCancel:      cancel,
		proxies:        proxies,
		url:            url,
		timeout:        time.Duration(timeout) * time.Millisecond,
		extra:          map[string]*extraOption{},
		interval:       time.Duration(interval) * time.Second,
		lazy:           lazy,
		expectedStatus: expectedStatus,
		singleDo:       singledo.NewSingle[struct{}](time.Second),
		search:         newSearch(),
	}
}
