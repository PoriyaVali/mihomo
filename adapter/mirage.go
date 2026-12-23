package adapter

import (
	"context"

	"github.com/metacubex/mihomo/component/mirage"
	C "github.com/metacubex/mihomo/constant"
)

// mirageAdapter is the adapter a Proxy dials through: real traffic, URL tests
// and whatever else calls the DialContext of the embedded adapter all get what
// adaptive Mirage does for a dial.
//
// It is a type of its own, not a few lines in Proxy.DialContext and
// Proxy.urlTest, because the apps build this core with patches of theirs on
// top, and those rewrite exactly those lines.
type mirageAdapter struct{ C.ProxyAdapter }

func (a mirageAdapter) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	dial := func(ctx context.Context) (C.Conn, error) {
		return a.ProxyAdapter.DialContext(ctx, metadata)
	}
	conn, err := mirage.Dial(ctx, dial)
	if mirage.IsDropped(err) && ctx.Err() == nil && ctx.Value(urlTestDialKey{}) != nil {
		// The node may be fine and the shape of the ClientHello not. The tunnel
		// repeats a failed dial, so a test that did not would report a node dead
		// that carries traffic.
		return mirage.Dial(ctx, dial)
	}
	return conn, err
}

// urlTestDialKey marks the context of a URL test.
type urlTestDialKey struct{}

func withURLTestDial(ctx context.Context) context.Context {
	return context.WithValue(ctx, urlTestDialKey{}, true)
}

func withoutMirage(adapter C.ProxyAdapter) C.ProxyAdapter {
	if m, ok := adapter.(mirageAdapter); ok {
		return m.ProxyAdapter
	}
	return adapter
}
