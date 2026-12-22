package mirage

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// dialTest makes TLS connections to one server through a censor that does with
// the n-th of them what verdicts[n] says, and with all later ones the last.
type dialTest struct {
	censor *censor
	book   *Book
	closed sync.WaitGroup // released by every connection made, when it is closed

	mu       sync.Mutex
	verdicts []censorVerdict
	seen     int
	contexts []context.Context
}

const testSilence = 200 * time.Millisecond

func newDialTest(t *testing.T, verdicts ...censorVerdict) *dialTest {
	t.Helper()
	d := &dialTest{book: testBook(testSilence), verdicts: verdicts}
	d.censor = newCensor(t, tlsBackend(t), func([]byte, int) censorVerdict {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.seen++
		if d.seen > len(d.verdicts) {
			return d.verdicts[len(d.verdicts)-1]
		}
		return d.verdicts[d.seen-1]
	})
	return d
}

type closeWatchedConn struct {
	net.Conn
	once   sync.Once
	closed *sync.WaitGroup
}

func (c *closeWatchedConn) Close() error {
	c.once.Do(c.closed.Done)
	return c.Conn.Close()
}

func (d *dialTest) dial(ctx context.Context) (net.Conn, error) {
	return Dial(ctx, func(ctx context.Context) (net.Conn, error) {
		d.mu.Lock()
		d.contexts = append(d.contexts, ctx)
		d.mu.Unlock()
		raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", d.censor.listener.Addr().String())
		if err != nil {
			return nil, err
		}
		d.closed.Add(1)
		raw = &closeWatchedConn{Conn: raw, closed: &d.closed}
		conn := watch(ctx, NewAdaptiveConn(raw, d.book, "www.example.com"))
		client := tls.Client(conn, &tls.Config{ServerName: "www.example.com", InsecureSkipVerify: true})
		if err = client.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return client, nil
	})
}

func (d *dialTest) connections() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.seen
}

func (d *dialTest) context(n int) context.Context {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.contexts[n]
}

func (d *dialTest) shape() AutoShape {
	return d.book.Current("www.example.com|" + d.censor.listener.Addr().String())
}

func (d *dialTest) requireAllClosed(t *testing.T) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		d.closed.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a connection was left open")
	}
}

func TestDialMakesASecondConnectionBesideASilentOne(t *testing.T) {
	t.Parallel()
	d := newDialTest(t, censorSilence, censorPass)
	started := time.Now()
	conn, err := d.dial(context.Background())
	require.NoError(t, err)
	require.Less(t, time.Since(started), testSilence+time.Second)
	require.Equal(t, 2, d.connections())
	require.Equal(t, d.book.candidates[1], d.shape())
	require.NoError(t, d.context(1).Err(), "the connection may be tied to its context")
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	d.requireAllClosed(t)
}

func TestDialTakesALateAnswer(t *testing.T) {
	t.Parallel()
	d := newDialTest(t, censorLate, censorSilence, censorPass)
	conn, err := d.dial(context.Background())
	require.NoError(t, err)
	require.Equal(t, 2, d.connections())
	require.Equal(t, defaultShape(), d.shape(), "it was slow, not dropped")
	require.Error(t, d.context(1).Err())
	require.NoError(t, conn.Close())
	d.requireAllClosed(t)
}

// The second failed by itself; the first is all that is left, and its answer
// still counts.
func TestDialOutlivesItsSecondConnection(t *testing.T) {
	t.Parallel()
	d := newDialTest(t, censorLate, censorReset)
	conn, err := d.dial(context.Background())
	require.NoError(t, err)
	require.Equal(t, 2, d.connections())
	require.NoError(t, conn.Close())
	d.requireAllClosed(t)
}

func TestDialMakesOneMoreConnectionAndNoOther(t *testing.T) {
	t.Parallel()
	d := newDialTest(t, censorSilence)
	ctx, cancel := context.WithTimeout(context.Background(), 5*testSilence)
	defer cancel()
	started := time.Now()
	_, err := d.dial(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.True(t, IsDropped(err))
	require.Less(t, time.Since(started), 5*testSilence+time.Second)
	require.Equal(t, 2, d.connections())
	d.requireAllClosed(t)
}

// Callers repeat a dial that failed at once; the tunnel does so ten times. A
// second connection for each would double that.
func TestDialLeavesAFastFailureToItsCaller(t *testing.T) {
	t.Parallel()
	for _, verdict := range []censorVerdict{censorReset, censorAlert} {
		d := newDialTest(t, verdict)
		_, err := d.dial(context.Background())
		require.Error(t, err)
		require.True(t, IsDropped(err))
		require.Equal(t, 1, d.connections())
		d.requireAllClosed(t)
	}
}

func TestDialMakesNoConnectionForACallerThatLeft(t *testing.T) {
	t.Parallel()
	d := newDialTest(t, censorSilence)
	ctx, cancel := context.WithTimeout(context.Background(), testSilence/2)
	defer cancel()
	_, err := d.dial(ctx)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.False(t, IsDropped(err), "it proves nothing")
	time.Sleep(2 * testSilence)
	require.Equal(t, 1, d.connections())
	d.requireAllClosed(t)
}

// A dial that sends no hello of its own through adaptive Mirage is run as it is.
func TestDialRunsOnceWithoutAHello(t *testing.T) {
	t.Parallel()
	runs := 0
	_, err := Dial(context.Background(), func(context.Context) (net.Conn, error) {
		runs++
		time.Sleep(2 * testSilence)
		return nil, net.ErrClosed
	})
	require.ErrorIs(t, err, net.ErrClosed)
	require.False(t, IsDropped(err))
	require.Equal(t, 1, runs)
}
