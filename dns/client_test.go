package dns

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/resolver"

	D "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// lossyDNSServer answers every query with 192.0.2.1 after losing the first ones.
func lossyDNSServer(t *testing.T, lose int32) (address string, received *atomic.Int32) {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	received = new(atomic.Int32)
	server := &D.Server{PacketConn: conn, Handler: D.HandlerFunc(func(w D.ResponseWriter, q *D.Msg) {
		if received.Add(1) <= lose {
			return
		}
		reply := new(D.Msg)
		reply.SetReply(q)
		reply.Answer = []D.RR{&D.A{
			Hdr: D.RR_Header{Name: q.Question[0].Name, Rrtype: D.TypeA, Class: D.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, 1),
		}}
		_ = w.WriteMsg(reply)
	})}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
	return conn.LocalAddr().String(), received
}

func askOverUDP(address string) (*D.Msg, time.Duration, error) {
	client := newClient(address, nil, "", nil, nil, "")
	query := new(D.Msg)
	query.SetQuestion("node.example.", D.TypeA)
	ctx, cancel := context.WithTimeout(context.Background(), resolver.DefaultDNSTimeout)
	defer cancel()
	start := time.Now()
	reply, err := client.ExchangeContext(ctx, query)
	return reply, time.Since(start), err
}

// One lost packet took the whole five seconds of a lookup, and every connection
// that waited for the same name with it.
func TestUDPQueryIsRepeatedWhenItsPacketIsLost(t *testing.T) {
	for _, test := range []struct {
		name  string
		lose  int32
		after time.Duration
	}{
		{"nothing lost", 0, 0},
		{"one lost", 1, time.Second},
		{"two lost", 2, 3 * time.Second},
	} {
		test := test
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			address, received := lossyDNSServer(t, test.lose)
			reply, took, err := askOverUDP(address)
			require.NoError(t, err)
			require.Len(t, reply.Answer, 1)
			require.GreaterOrEqual(t, took, test.after)
			require.Less(t, took, test.after+700*time.Millisecond)
			require.EqualValues(t, test.lose+1, received.Load(), "queries that reached the server")
		})
	}
}

// A server that is gone is asked three times in the five seconds, not more, and
// the lookup ends when it did before.
func TestUDPQueryToASilentServerEndsInTime(t *testing.T) {
	t.Parallel()
	address, received := lossyDNSServer(t, 100)
	_, took, err := askOverUDP(address)
	require.Error(t, err)
	require.InDelta(t, 5, took.Seconds(), 0.5)
	require.EqualValues(t, 3, received.Load())
}
