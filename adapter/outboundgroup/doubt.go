package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
	"github.com/metacubex/mihomo/common/utils"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// A member that went silent between two rounds of tests kept its place in the
// group until five dials had failed, after five seconds each, and until its turn
// in a round of tests had come and timed out as well. That took 14 to 18 s, and
// up to a whole interval for a member whose dials do not wait for an answer.
//
// The connections know first. When one of them fails or has waited for a while,
// its member is tested at once - one test, for all of them -, and when that has
// to wait too, the group goes on without this member until the test has ended.
// The test decides and not the connection, as it may be the site that does not
// answer. What still waits for the member then is given up: the tunnel repeats
// the dial, through another member, and the client asks again.
//
// Without another member that works there is nothing to gain, and none of this
// happens.
const (
	// doubtDial and doubtTest together are less than C.DefaultTCPTimeout, so
	// that there is time left to repeat the dial.
	doubtDial   = 2 * time.Second
	doubtAnswer = 3 * time.Second
	doubtTest   = 2 * time.Second

	// A test takes some seven round trips, handshakes included.
	doubtTestTrips  = 7
	doubtTestAtMost = 8 * time.Second

	// doubtRest is how long a member that passed is not doubted again.
	doubtRest = 30 * time.Second
)

// errMemberLeft is not the member's failure but the group's decision.
var errMemberLeft = errors.New("does not answer")

type doubts struct {
	dial, answer, test, rest time.Duration

	// by the name of the member
	mu      sync.Mutex
	until   map[string]time.Time
	waiting map[string]map[*waiter]struct{}
}

func newDoubts() *doubts {
	return &doubts{
		dial: doubtDial, answer: doubtAnswer, test: doubtTest, rest: doubtRest,
		until:   make(map[string]time.Time),
		waiting: make(map[string]map[*waiter]struct{}),
	}
}

// waiter is a dial, or a connection whose first answer is overdue.
type waiter struct {
	giveUp func()
}

func (d *doubts) wait(name string, w *waiter) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.waiting[name] == nil {
		d.waiting[name] = make(map[*waiter]struct{})
	}
	d.waiting[name][w] = struct{}{}
}

func (d *doubts) done(name string, w *waiter) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.waiting[name], w)
	if len(d.waiting[name]) == 0 {
		delete(d.waiting, name)
	}
}

func (d *doubts) giveUp(name string) {
	d.mu.Lock()
	waiting := d.waiting[name]
	delete(d.waiting, name)
	d.mu.Unlock()
	for w := range waiting {
		w.giveUp()
	}
}

// memberTest is how a group tests its members.
type memberTest struct {
	url            string
	expectedStatus string
	changed        func() // called when a member has turned out to be alive or dead
}

// dial dials through a member of the group and doubts it if that fails or takes
// long.
func (gb *GroupBase) dial(ctx context.Context, proxy C.Proxy, metadata *C.Metadata, test memberTest) (C.Conn, error) {
	switch proxy.Type() {
	case C.Direct, C.Reject, C.RejectDrop, C.Compatible, C.Pass, C.PassRule, C.Rematch, C.Dns:
		return proxy.DialContext(ctx, metadata)
	}

	dialCtx, cancel := context.WithCancel(ctx)
	var left atomic.Bool
	dial := &waiter{giveUp: func() {
		left.Store(true)
		cancel()
	}}
	gb.doubts.wait(proxy.Name(), dial)
	overdue := time.AfterFunc(gb.doubts.dial, func() { gb.doubt(proxy, test, dial) })
	conn, err := proxy.DialContext(dialCtx, metadata)
	overdue.Stop()
	gb.doubts.done(proxy.Name(), dial)
	if err != nil {
		cancel()
		switch {
		case ctx.Err() != nil || errors.Is(err, C.ErrNotSupport):
		case left.Load():
			err = fmt.Errorf("%s %w", proxy.Name(), errMemberLeft)
		default:
			go gb.doubt(proxy, test, nil)
		}
		return conn, err
	}

	c := &doubtingConn{Conn: conn, wait: gb.doubts.answer, closed: cancel}
	answer := &waiter{giveUp: func() { _ = conn.Close() }}
	c.overdue = func() {
		gb.doubts.wait(proxy.Name(), answer)
		if c.answered.Load() {
			gb.doubts.done(proxy.Name(), answer)
			return
		}
		gb.doubt(proxy, test, answer)
	}
	c.late = func() { gb.doubts.done(proxy.Name(), answer) }
	return c, nil
}

// doubt tests the member that waiter waits for, unless that has just been done.
func (gb *GroupBase) doubt(proxy C.Proxy, test memberTest, waiter *waiter) {
	if !gb.anotherAlive(proxy, test.url) {
		return
	}
	if !proxy.AliveForTestUrl(test.url) { // the group has left it already
		if waiter != nil {
			waiter.giveUp()
		}
		return
	}
	expectedStatus, err := utils.NewUnsignedRanges[uint16](test.expectedStatus)
	if err != nil {
		return
	}
	d, name := gb.doubts, proxy.Name()
	d.mu.Lock()
	now := time.Now()
	if now.Before(d.until[name]) {
		d.mu.Unlock()
		return
	}
	d.until[name] = now.Add(d.rest)
	d.mu.Unlock()

	patience := d.test
	if delay := proxy.LastDelayForTestUrl(test.url); delay != 0xffff {
		if trips := doubtTestTrips * time.Duration(delay) * time.Millisecond; trips > patience {
			patience = trips
		}
	}
	if patience > doubtTestAtMost {
		patience = doubtTestAtMost
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(gb.testTimeout)*time.Millisecond)
	defer cancel()
	result := make(chan bool, 1)
	go func() {
		_, err := proxy.URLTest(ctx, test.url, expectedStatus)
		result <- err == nil
	}()

	silent := time.NewTimer(patience)
	defer silent.Stop()
	var passed, left bool
	select {
	case passed = <-result:
	case <-silent.C:
		member, ok := proxy.(interface{ SetAlive(url string, alive bool) })
		if left = ok && gb.anotherAlive(proxy, test.url); left {
			log.Warnln("%s goes on without %s, which does not answer", gb.Name(), name)
			member.SetAlive(test.url, false)
			test.changed()
			d.giveUp(name)
		}
		if passed = <-result; passed && left {
			member.SetAlive(test.url, true) // the test may have ended just before it was left
			test.changed()
		}
	}
	if !passed {
		d.mu.Lock()
		delete(d.until, name)
		d.mu.Unlock()
		test.changed()
		if gb.anotherAlive(proxy, test.url) {
			d.giveUp(name)
		}
	}
}

func (gb *GroupBase) anotherAlive(proxy C.Proxy, url string) bool {
	for _, other := range gb.GetProxies(false) {
		if other != proxy && other.AliveForTestUrl(url) {
			return true
		}
	}
	return false
}

// doubtingConn calls overdue when nothing has come back for a while after the
// first bytes went out. Once something has, it only stands in the way, and says
// so to those who copy.
type doubtingConn struct {
	C.Conn
	wait    time.Duration
	overdue func()
	late    func() // the answer has come after all
	closed  func()

	mu       sync.Mutex
	timer    *time.Timer
	asked    atomic.Bool
	answered atomic.Bool // or failed, or closed
}

func (c *doubtingConn) ask() {
	if c.asked.Load() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.asked.Swap(true) {
		c.timer = time.AfterFunc(c.wait, c.overdue)
	}
}

func (c *doubtingConn) answer() {
	if c.answered.Load() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.answered.Store(true)
	c.asked.Store(true)
	if c.timer != nil && !c.timer.Stop() {
		c.late()
	}
}

func (c *doubtingConn) Read(b []byte) (n int, err error) {
	n, err = c.Conn.Read(b)
	c.answer()
	return
}

func (c *doubtingConn) ReadBuffer(buffer *buf.Buffer) (err error) {
	err = c.Conn.ReadBuffer(buffer)
	c.answer()
	return
}

func (c *doubtingConn) Write(b []byte) (n int, err error) {
	c.ask()
	return c.Conn.Write(b)
}

func (c *doubtingConn) WriteBuffer(buffer *buf.Buffer) (err error) {
	c.ask()
	return c.Conn.WriteBuffer(buffer)
}

func (c *doubtingConn) Close() error {
	c.answer()
	defer c.closed()
	return c.Conn.Close()
}

func (c *doubtingConn) Upstream() any {
	return c.Conn
}

func (c *doubtingConn) ReaderReplaceable() bool {
	return c.answered.Load()
}

func (c *doubtingConn) ReaderPossiblyReplaceable() bool {
	return !c.answered.Load()
}

func (c *doubtingConn) WriterReplaceable() bool {
	return c.asked.Load()
}

func (c *doubtingConn) WriterPossiblyReplaceable() bool {
	return !c.asked.Load()
}

var _ N.ExtendedConn = (*doubtingConn)(nil)
