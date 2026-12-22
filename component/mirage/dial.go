package mirage

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
)

// Adaptive Mirage inside a dial (Doctor Mobile). The sing-box fork does the same
// in common/tls/mirage_dialer.go.
//
// Moving a server to the next ClientHello shape helps the connections opened
// after that. The dial that found out was given up at the end of its five
// seconds, with somebody's page behind it.
//
// So a dial whose hello is met with silence makes one more connection beside
// the first, in the shape the server is on by then. The first stays, because its
// answer may only be late; whichever is through first is the result. A hello that
// is reset, closed or refused fails its dial at once, and the callers repeat a
// failed dial themselves.
//
// One more, not one for every shape: the censor measured on MCI in September
// 2026 answered six fragmented attempts in a row by refusing every connection
// for most of a minute.

// Dial runs dial, and once more beside it when the server has left a
// ClientHello of the first unanswered for the silence limit. dial must be safe to
// run twice at a time and has to pass its context on to WrapContextName.
func Dial[T io.Closer](ctx context.Context, dial func(context.Context) (T, error)) (T, error) {
	if !enabled || !auto.Load() {
		return dial(ctx)
	}
	race := new(dialRace[T])
	first := &hellos{}
	first.overdue = func() {
		secondCtx, started := race.start(context.WithValue(ctx, hellosKey{}, (*hellos)(nil)))
		if !started {
			return
		}
		conn, err := dial(secondCtx)
		if race.finish(conn, err) {
			first.close()
		} else if err == nil {
			_ = conn.Close()
		}
	}
	conn, err := dial(context.WithValue(ctx, hellosKey{}, first))
	if err == nil {
		if race.win() {
			return conn, nil
		}
		_ = conn.Close()
		return race.conn, nil
	}
	if race.wait() {
		return race.conn, nil
	}
	if first.dropped() {
		err = &droppedError{err}
	}
	var none T
	return none, err
}

// IsDropped reports whether a dial failed because its ClientHello was reset,
// closed, refused or met with silence. The next one may go out in another shape.
func IsDropped(err error) bool {
	var dropped *droppedError
	return errors.As(err, &dropped)
}

type droppedError struct{ error }

func (e *droppedError) Unwrap() error { return e.error }

type hellosKey struct{}

// hellos are the connections of one dial that send a ClientHello through
// adaptive Mirage: one, or one for each TLS server in a chain of proxies.
type hellos struct {
	mu      sync.Mutex
	conns   []*AdaptiveConn
	once    sync.Once
	overdue func()
}

// watch adds conn to the hellos of the dial that ctx belongs to, if any.
func watch(ctx context.Context, conn net.Conn) net.Conn {
	adaptive, ok := conn.(*AdaptiveConn)
	if !ok {
		return conn
	}
	h, _ := ctx.Value(hellosKey{}).(*hellos)
	if h == nil {
		return conn
	}
	h.mu.Lock()
	h.conns = append(h.conns, adaptive)
	h.mu.Unlock()
	adaptive.OnOverdue(func() { h.once.Do(h.overdue) })
	return conn
}

func (h *hellos) snapshot() []*AdaptiveConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]*AdaptiveConn(nil), h.conns...)
}

func (h *hellos) dropped() bool {
	for _, conn := range h.snapshot() {
		if conn.Dropped() {
			return true
		}
	}
	return false
}

// close ends a dial that waits for an answer.
func (h *hellos) close() {
	for _, conn := range h.snapshot() {
		_ = conn.Close()
	}
}

// dialRace is between the two connections of a dial whose first was met with
// silence. The second is made on another goroutine.
type dialRace[T io.Closer] struct {
	mu      sync.Mutex
	over    bool // the first has ended the dial
	started bool
	done    chan struct{} // closed once the second has ended
	cancel  context.CancelFunc

	// The outcome of the second, once done is closed.
	won  bool
	conn T
}

// start is called when the first has been met with silence. It returns the
// context for the second, unless the first has ended the dial meanwhile.
func (r *dialRace[T]) start(ctx context.Context) (context.Context, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.over {
		return nil, false
	}
	r.started = true
	r.done = make(chan struct{})
	// Not cancelled when the second wins: its connection may still be tied to
	// it. The caller's own context ends it then.
	ctx, r.cancel = context.WithCancel(ctx)
	return ctx, true
}

// win is called when the first is through. It reports whether it is the
// result, which it is unless the second was before it.
func (r *dialRace[T]) win() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.won {
		return false
	}
	r.over = true
	if r.started {
		r.cancel()
	}
	return true
}

// finish is called with the outcome of the second and reports whether it is the
// result of the dial.
func (r *dialRace[T]) finish(conn T, err error) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	defer close(r.done)
	if r.over || err != nil {
		r.cancel()
		return false
	}
	r.won, r.conn = true, conn
	return true
}

// wait is called when the first has failed. If there is a second it waits for
// it, and reports whether that one is the result.
func (r *dialRace[T]) wait() bool {
	r.mu.Lock()
	if !r.started {
		r.over = true
		r.mu.Unlock()
		return false
	}
	r.mu.Unlock()
	<-r.done
	return r.won
}
