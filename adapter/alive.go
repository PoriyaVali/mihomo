package adapter

import (
	"github.com/metacubex/mihomo/common/atomic"
	"github.com/metacubex/mihomo/common/queue"
	C "github.com/metacubex/mihomo/constant"
)

// SetAlive overrides what the last test for url said about the proxy, until the
// next one ends. A group uses it for a member whose test takes suspiciously long.
func (p *Proxy) SetAlive(url string, alive bool) {
	state, _ := p.extra.LoadOrStoreFn(url, func() *internalProxyState {
		return &internalProxyState{
			history: queue.New[C.DelayHistory](defaultHistoriesNum),
			alive:   atomic.NewBool(true),
		}
	})
	state.alive.Store(alive)
}
