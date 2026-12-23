package outboundgroup

import (
	"context"
	"sync"
	"time"

	C "github.com/metacubex/mihomo/constant"
)

const awaitPoll = 50 * time.Millisecond

// awaiting is shared by the dials that wait for a member that works.
type awaiting struct {
	mu   sync.Mutex
	over chan struct{}
}

// pick returns what choose returns, unless the group can only refuse a
// connection because none of its members works. The provider is looking for one
// then - always so in the first second after the start, and after a long rest -,
// and as a dial may take C.DefaultTCPTimeout anyway, it can as well wait for it.
func (gb *GroupBase) pick(ctx context.Context, url string, choose func() C.Proxy) C.Proxy {
	proxy := choose()
	if !gb.refuses(proxy) {
		return proxy
	}
	limit := time.NewTimer(C.DefaultTCPTimeout)
	defer limit.Stop()
	for gb.refuses(proxy) {
		select {
		case <-gb.worksAgain(url):
			proxy = choose()
		case <-limit.C:
			return proxy
		case <-ctx.Done():
			return proxy
		}
	}
	return proxy
}

func (gb *GroupBase) refuses(proxy C.Proxy) bool {
	if proxy != gb.emptyFallback || proxy.Type() != C.Reject && proxy.Type() != C.RejectDrop {
		return false
	}
	return gb.GetProxies(false)[0] != proxy // is there anything to wait for
}

// worksAgain returns a channel that is closed when a member works, and at the
// latest after C.DefaultTCPTimeout.
func (gb *GroupBase) worksAgain(url string) <-chan struct{} {
	gb.awaiting.mu.Lock()
	defer gb.awaiting.mu.Unlock()
	if gb.awaiting.over == nil {
		over := make(chan struct{})
		gb.awaiting.over = over
		go func() {
			for end := time.Now().Add(C.DefaultTCPTimeout); !gb.anotherAlive(nil, url) && time.Now().Before(end); {
				time.Sleep(awaitPoll)
			}
			gb.awaiting.mu.Lock()
			gb.awaiting.over = nil
			gb.awaiting.mu.Unlock()
			close(over)
		}()
	}
	return gb.awaiting.over
}
