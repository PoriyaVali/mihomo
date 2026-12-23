package outboundgroup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/adapter/provider"
	N "github.com/metacubex/mihomo/common/net"
	C "github.com/metacubex/mihomo/constant"
	P "github.com/metacubex/mihomo/constant/provider"

	"github.com/stretchr/testify/require"
)

// node is a member of a group whose way to the internet can go silent: either
// its dials hang, or they succeed and nothing comes back.
type node struct {
	*outbound.Base
	dead   atomic.Bool // refuses at once
	mu     sync.Mutex
	silent chan struct{} // closed when it speaks again; nil while it does
	dials  bool          // whether dials succeed while it is silent
	tests  atomic.Int32
	pages  atomic.Int32
}

func (n *node) state() (chan struct{}, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.silent, n.dials
}

func (n *node) goSilent(dials bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.silent, n.dials = make(chan struct{}), dials
}

func (n *node) speak() {
	n.mu.Lock()
	defer n.mu.Unlock()
	close(n.silent)
	n.silent = nil
}

func (n *node) DialContext(ctx context.Context, metadata *C.Metadata) (C.Conn, error) {
	if metadata.Host == "page.example" {
		n.pages.Add(1)
	} else {
		n.tests.Add(1)
	}
	if n.dead.Load() {
		return nil, errors.New("connection reset by peer")
	}
	if silent, dials := n.state(); silent != nil && !dials {
		select {
		case <-silent:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(metadata.DstPort)))
	if err != nil {
		return nil, err
	}
	return outbound.NewConn(&nodeConn{Conn: c, node: n, closed: make(chan struct{})}, n), nil
}

type nodeConn struct {
	net.Conn
	node   *node
	closed chan struct{}
	once   sync.Once
}

func (c *nodeConn) Read(b []byte) (int, error) {
	if silent, _ := c.node.state(); silent != nil {
		select {
		case <-silent:
		case <-c.closed:
			return 0, net.ErrClosed
		}
	}
	return c.Conn.Read(b)
}

func (c *nodeConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

type lab struct {
	nodes []*node
	group interface {
		C.ProxyAdapter
		Now() string
	}
	base *GroupBase
	url  string
	port uint16

	slowTest, slowPage atomic.Int64 // how long the server takes to answer
}

// newLab builds a group whose first member is the one in use.
func newLab(t *testing.T, kind string, count int, fallback C.Proxy) *lab {
	l := &lab{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "page.example" {
			time.Sleep(time.Duration(l.slowPage.Load()))
		} else {
			time.Sleep(time.Duration(l.slowTest.Load()))
		}
		w.WriteHeader(204)
	}))
	t.Cleanup(server.Close)
	l.url, l.port = server.URL+"/generate_204", uint16(server.Listener.Addr().(*net.TCPAddr).Port)
	var proxies []C.Proxy
	for i := 0; i < count; i++ {
		n := &node{Base: outbound.NewBase(outbound.BaseOption{Name: fmt.Sprintf("n%d", i), Type: C.Trojan})}
		l.nodes, proxies = append(l.nodes, n), append(proxies, adapter.NewProxy(n))
	}
	pd, err := provider.NewCompatibleProvider("lab", proxies, provider.NewHealthCheck(proxies, l.url, 3000, 3600, true, nil))
	require.NoError(t, err)
	option := GroupCommonOption{Name: "AUTO", URL: l.url, TestTimeout: 3000, ExpectedStatus: "204"}
	switch kind {
	case "url-test":
		group, err := NewURLTest(option, URLTestOption{Tolerance: 5000}, fallback, []P.ProxyProvider{pd})
		require.NoError(t, err)
		require.NoError(t, group.Set("n0")) // delays are too close to each other here
		l.group, l.base = group, group.GroupBase
	case "fallback":
		group, err := NewFallback(option, FallbackOption{}, fallback, []P.ProxyProvider{pd})
		require.NoError(t, err)
		l.group, l.base = group, group.GroupBase
	}
	d := l.base.doubts
	d.dial, d.answer, d.test, d.rest = 100*time.Millisecond, 200*time.Millisecond, 100*time.Millisecond, time.Minute
	for _, p := range proxies { // the round at the start
		_, err := p.URLTest(context.Background(), l.url, nil)
		require.NoError(t, err)
	}
	require.Equal(t, "n0", l.group.Now())
	for _, n := range l.nodes {
		n.tests.Store(0)
	}
	return l
}

func (l *lab) dial(timeout time.Duration) (C.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return l.group.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "page.example", DstPort: l.port})
}

func (l *lab) page(timeout time.Duration) error {
	conn, err := l.dial(timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err = io.WriteString(conn, "HEAD / HTTP/1.1\r\nHost: page.example\r\nConnection: close\r\n\r\n"); err != nil {
		return err
	}
	_, err = conn.Read(make([]byte, 100))
	return err
}

func (l *lab) failures() int {
	l.base.failedTestMux.Lock()
	defer l.base.failedTestMux.Unlock()
	return l.base.failedTimes
}

func reject() C.Proxy { return adapter.NewProxy(outbound.NewReject()) }

func TestGroupLeavesASilentMember(t *testing.T) {
	for _, kind := range []string{"url-test", "fallback"} {
		for _, dials := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, dials %t", kind, dials), func(t *testing.T) {
				l := newLab(t, kind, 3, reject())
				require.NoError(t, l.page(time.Second))
				l.nodes[0].goSilent(dials)
				errs := make(chan error, 8)
				for i := 0; i < cap(errs); i++ {
					go func() { errs <- l.page(5 * time.Second) }()
				}
				// 100 or 200 ms until it is doubted, 100 for the test.
				require.Eventually(t, func() bool { return l.group.Now() != "n0" }, 2*time.Second, 5*time.Millisecond)
				require.NoError(t, l.page(time.Second))

				// Nobody waits for it any longer.
				for i := 0; i < cap(errs); i++ {
					select {
					case err := <-errs:
						require.Error(t, err)
						require.Equal(t, !dials, errors.Is(err, errMemberLeft), "%v", err)
					case <-time.After(time.Second):
						t.Fatal("a page still waits")
					}
				}
				require.Zero(t, l.failures(), "it is not the member that has failed")

				// It is only slow: the test passes in the end.
				time.Sleep(300 * time.Millisecond)
				l.nodes[0].speak()
				proxy := l.base.GetProxies(false)[0]
				require.Eventually(t, func() bool { return proxy.AliveForTestUrl(l.url) }, time.Second, 5*time.Millisecond)
				require.NoError(t, l.page(time.Second))
				require.EqualValues(t, 1, l.nodes[0].tests.Load(), "one test is enough for all connections")
				require.Empty(t, l.base.doubts.waiting)
			})
		}
	}
}

func TestGroupLeavesADeadMember(t *testing.T) {
	l := newLab(t, "url-test", 3, reject())
	time.Sleep(250 * time.Millisecond) // until the scheduler starts another test at once
	l.nodes[0].dead.Store(true)
	start := time.Now()
	require.Error(t, l.page(time.Second))
	require.Eventually(t, func() bool { return l.group.Now() == "n1" }, time.Second, time.Millisecond)
	require.Less(t, time.Since(start), 90*time.Millisecond, "it was not tested at once")
	require.NoError(t, l.page(time.Second))
	require.EqualValues(t, 1, l.nodes[0].tests.Load())
}

// A member that fails its test stays out until another test says otherwise.
func TestDoubtedMemberThatFailsStaysOut(t *testing.T) {
	l := newLab(t, "url-test", 2, reject())
	l.base.testTimeout = 400
	l.nodes[0].goSilent(false)
	require.ErrorIs(t, l.page(3*time.Second), errMemberLeft)
	time.Sleep(400 * time.Millisecond)
	require.False(t, l.base.GetProxies(false)[0].AliveForTestUrl(l.url))
	require.Equal(t, "n1", l.group.Now())
	for i := 0; i < 3; i++ {
		require.NoError(t, l.page(time.Second))
	}
	require.EqualValues(t, 1, l.nodes[0].tests.Load())
}

// What waits for a member is given up as soon as a test of it has failed, not
// only when the test takes long.
func TestFailedTestGivesUp(t *testing.T) {
	l := newLab(t, "url-test", 2, reject())
	time.Sleep(250 * time.Millisecond) // until the scheduler starts another test at once
	l.base.doubts.test = time.Minute
	l.nodes[0].goSilent(false)
	done := make(chan error, 1)
	go func() { done <- l.page(5 * time.Second) }()
	time.Sleep(30 * time.Millisecond)
	l.nodes[0].dead.Store(true)
	select {
	case err := <-done:
		require.ErrorIs(t, err, errMemberLeft)
	case <-time.After(time.Second):
		t.Fatal("it still waits")
	}
	require.Equal(t, "n1", l.group.Now())
}

// passing is a member whose test passes at the moment at which the group leaves
// it.
type passing struct {
	*adapter.Proxy
	node *node
}

func (p passing) SetAlive(url string, alive bool) {
	if !alive {
		tests := len(p.ExtraDelayHistories()[url].History)
		p.node.speak()
		for len(p.ExtraDelayHistories()[url].History) == tests {
			time.Sleep(time.Millisecond)
		}
	}
	p.Proxy.SetAlive(url, alive)
}

func TestMemberThatPassesInTheLastMomentStays(t *testing.T) {
	l := newLab(t, "url-test", 2, reject())
	l.nodes[0].goSilent(false)
	member := l.base.GetProxies(false)[0].(*adapter.Proxy)
	l.base.doubt(passing{member, l.nodes[0]}, memberTest{l.url, "204", func() {}}, nil)
	require.EqualValues(t, 1, l.nodes[0].tests.Load())
	require.True(t, member.AliveForTestUrl(l.url))
}

// The group has left the member, for whatever reason, and something still waits
// for an answer from it.
func TestLateDoubtGivesUp(t *testing.T) {
	for _, dials := range []bool{false, true} {
		t.Run(fmt.Sprintf("dials %t", dials), func(t *testing.T) {
			l := newLab(t, "url-test", 2, reject())
			l.nodes[0].goSilent(dials)
			done := make(chan error, 1)
			go func() { done <- l.page(5 * time.Second) }()
			time.Sleep(30 * time.Millisecond)
			l.base.GetProxies(false)[0].(*adapter.Proxy).SetAlive(l.url, false)
			select {
			case err := <-done:
				require.Error(t, err)
			case <-time.After(500 * time.Millisecond):
				t.Fatal("it still waits")
			}
			require.Zero(t, l.nodes[0].tests.Load())
		})
	}
}

// Leaving a member does not cut what it has answered.
func TestGroupLeavesNoConnectionInUse(t *testing.T) {
	l := newLab(t, "url-test", 2, reject())
	conn, err := l.dial(time.Second)
	require.NoError(t, err)
	defer conn.Close()
	ask := func() {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, err := io.WriteString(conn, "HEAD / HTTP/1.1\r\nHost: page.example\r\n\r\n")
		require.NoError(t, err)
		_, err = conn.Read(make([]byte, 1000))
		require.NoError(t, err)
	}
	ask()
	l.nodes[0].goSilent(false)
	require.ErrorIs(t, l.page(3*time.Second), errMemberLeft)
	l.nodes[0].speak()
	ask()
}

// Nor what it answers late, while it is being tested.
func TestGroupLeavesNoLateAnswer(t *testing.T) {
	l := newLab(t, "url-test", 2, reject())
	time.Sleep(250 * time.Millisecond) // until the scheduler starts another test at once
	conn, err := l.dial(time.Second)
	require.NoError(t, err)
	defer conn.Close()
	ask := func() {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		_, err := io.WriteString(conn, "HEAD / HTTP/1.1\r\nHost: page.example\r\n\r\n")
		require.NoError(t, err)
		_, err = conn.Read(make([]byte, 1000))
		require.NoError(t, err)
	}
	l.slowPage.Store(int64(250 * time.Millisecond)) // it is doubted after 200, and left after 300
	l.slowTest.Store(int64(700 * time.Millisecond))
	ask()
	require.Equal(t, "n0", l.group.Now())
	require.Eventually(t, func() bool { return l.group.Now() == "n1" }, time.Second, time.Millisecond)
	l.slowPage.Store(0)
	ask()
}

// Five failures start a round of tests, but not when it is known that no member
// works: the provider looks for one then. Nor do they count during a round.
func TestFailuresThatSayNothingNew(t *testing.T) {
	l := newLab(t, "url-test", 3, reject())
	fail := func() {
		for i := 0; i < 8; i++ {
			l.base.onDialFailed(C.Trojan, errors.New("no answer"), l.base.healthCheck)
		}
		time.Sleep(400 * time.Millisecond) // the scheduler starts a test every 250
	}
	tests := func() (sum int32) {
		for _, n := range l.nodes {
			sum += n.tests.Load()
		}
		return
	}
	for _, p := range l.base.GetProxies(false) {
		p.(*adapter.Proxy).SetAlive(l.url, false)
	}
	fail()
	require.Zero(t, tests())

	l.base.GetProxies(false)[2].(*adapter.Proxy).SetAlive(l.url, true)
	require.NotZero(t, l.failures()) // of the fourth to eighth
	l.base.onDialSuccess()
	l.base.failedTesting.Store(true)
	fail()
	require.Zero(t, l.failures())
	l.base.failedTesting.Store(false)
	fail()
	require.Eventually(t, func() bool { return tests() == 3 }, 2*time.Second, 5*time.Millisecond)
}

// The site is what does not answer: the member keeps its place, and is not
// tested again for every such connection.
func TestSilentSiteIsNotTheMembersFault(t *testing.T) {
	l := newLab(t, "url-test", 2, reject())
	silent, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer silent.Close()
	l.port = uint16(silent.Addr().(*net.TCPAddr).Port)
	for i := 0; i < 3; i++ {
		require.Error(t, l.page(600*time.Millisecond))
		require.Equal(t, "n0", l.group.Now())
	}
	require.EqualValues(t, 1, l.nodes[0].tests.Load())
	_ = silent.Close() // now it refuses, which starts a round of tests
	for i := 0; i < 3; i++ {
		require.Error(t, l.page(600*time.Millisecond))
		time.Sleep(50 * time.Millisecond)
		require.Equal(t, "n0", l.group.Now())
	}
	require.Zero(t, l.nodes[1].pages.Load())
}

func TestNoDoubt(t *testing.T) {
	t.Run("answered", func(t *testing.T) {
		l := newLab(t, "url-test", 2, reject())
		for i := 0; i < 5; i++ {
			require.NoError(t, l.page(time.Second))
		}
		time.Sleep(300 * time.Millisecond)
		require.Zero(t, l.nodes[0].tests.Load())
	})
	t.Run("nothing asked", func(t *testing.T) { // a server that speaks first, a connection held in reserve
		l := newLab(t, "url-test", 2, reject())
		conn, err := l.dial(time.Second)
		require.NoError(t, err)
		defer conn.Close()
		time.Sleep(400 * time.Millisecond)
		require.Zero(t, l.nodes[0].tests.Load())
	})
	t.Run("closed", func(t *testing.T) {
		l := newLab(t, "url-test", 2, reject())
		l.nodes[0].goSilent(true)
		conn, err := l.dial(time.Second)
		require.NoError(t, err)
		_, err = conn.Write([]byte("x"))
		require.NoError(t, err)
		require.NoError(t, conn.Close())
		time.Sleep(400 * time.Millisecond)
		require.Zero(t, l.nodes[0].tests.Load())
	})
	t.Run("nothing better", func(t *testing.T) {
		l := newLab(t, "url-test", 2, reject())
		l.base.GetProxies(false)[1].(*adapter.Proxy).SetAlive(l.url, false)
		l.nodes[0].goSilent(false)
		require.Error(t, l.page(600*time.Millisecond))
		require.Zero(t, l.nodes[0].tests.Load())
		require.True(t, l.base.GetProxies(false)[0].AliveForTestUrl(l.url))
	})
}

// Copying must not go through the doubting connection for longer than needed.
func TestDoubtingConnStepsAside(t *testing.T) {
	l := newLab(t, "url-test", 2, reject())
	conn, err := l.dial(time.Second)
	require.NoError(t, err)
	defer conn.Close()
	doubting, ok := conn.(*doubtingConn)
	require.True(t, ok)
	require.False(t, doubting.WriterReplaceable())
	require.False(t, doubting.ReaderReplaceable())
	_, err = io.WriteString(conn, "HEAD / HTTP/1.1\r\nHost: page.example\r\n\r\n")
	require.NoError(t, err)
	require.True(t, doubting.WriterReplaceable())
	require.False(t, doubting.ReaderReplaceable())
	_, err = conn.Read(make([]byte, 100))
	require.NoError(t, err)
	require.True(t, doubting.ReaderReplaceable())
}

// The relay copies both ways through a group's connection.
func TestRelayThroughAGroup(t *testing.T) {
	l := newLab(t, "url-test", 2, reject())
	conn, err := l.dial(time.Second)
	require.NoError(t, err)
	client, inbound := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		N.Relay(inbound, conn)
	}()
	_ = client.SetDeadline(time.Now().Add(5 * time.Second))
	for i := 0; i < 3; i++ {
		_, err = io.WriteString(client, "HEAD / HTTP/1.1\r\nHost: page.example\r\n\r\n")
		require.NoError(t, err)
		n, err := client.Read(make([]byte, 1000))
		require.NoError(t, err)
		require.NotZero(t, n)
	}
	_ = client.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the relay does not end")
	}
}

func TestDialWaitsForTheFirstMemberThatWorks(t *testing.T) {
	refused := reject()
	l := newLab(t, "url-test", 2, refused)
	proxies := l.base.GetProxies(false)
	url := l.url
	alive := func(alive bool) {
		for _, p := range proxies {
			p.(*adapter.Proxy).SetAlive(url, alive)
		}
	}
	choose := func() C.Proxy { // as groups choose that refuse connections while nothing works
		for _, p := range proxies {
			if p.AliveForTestUrl(url) {
				return p
			}
		}
		return refused
	}
	alive(false)
	start := time.Now()
	time.AfterFunc(300*time.Millisecond, func() { alive(true) })
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := l.base.pick(context.Background(), url, choose); got != proxies[0] {
				t.Errorf("got %s", got.Name())
			}
		}()
	}
	wg.Wait()
	require.InDelta(t, 0.35, time.Since(start).Seconds(), 0.1)

	// Not for longer than the dial may take.
	alive(false)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start = time.Now()
	require.Equal(t, refused, l.base.pick(ctx, url, choose))
	require.Less(t, time.Since(start), time.Second)

	// Not at all if the fallback is a way out, or the group has nothing else.
	direct := adapter.NewProxy(outbound.NewDirect())
	other := newLab(t, "url-test", 2, direct)
	start = time.Now()
	require.Equal(t, C.Proxy(direct), other.base.pick(context.Background(), other.url, func() C.Proxy { return direct }))
	pd, err := provider.NewCompatibleProvider("empty", []C.Proxy{refused}, provider.NewHealthCheck([]C.Proxy{refused}, "", 0, 0, true, nil))
	require.NoError(t, err)
	empty := NewGroupBase(GroupBaseOption{Name: "empty", Type: C.URLTest, EmptyFallback: refused, Providers: []P.ProxyProvider{pd}})
	require.Equal(t, refused, empty.pick(context.Background(), url, func() C.Proxy { return refused }))
	require.Less(t, time.Since(start), 2*time.Second) // newLab tests two members, 250 ms apart
}
