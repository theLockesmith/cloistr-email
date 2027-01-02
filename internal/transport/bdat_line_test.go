package transport

import (
	"bufio"
	"net"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
)

// Between two parts of a letter sent with BDAT, an endless command line is cut
// off like any other.
func TestLineLimitBetweenBDATChunks(t *testing.T) {
	s := NewSMTPServer(nil, &recordingHandler{}, validatorFunc(func(string) error { return nil }), zap.NewNop())
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.server.Serve(l) }()
	t.Cleanup(func() { _ = s.server.Close() })
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	in := bufio.NewReader(conn)
	answer := func() (string, error) {
		for {
			line, err := in.ReadString('\n')
			if err != nil || line[3] == ' ' {
				return line, err
			}
		}
	}
	if _, err := answer(); err != nil {
		t.Fatal(err)
	}
	for _, say := range []string{"EHLO a.example\r\n", "MAIL FROM:<a@a.example>\r\n", "RCPT TO:<b@cloistr.xyz>\r\n", "BDAT 1\r\nx"} {
		if _, err := conn.Write([]byte(say)); err != nil {
			t.Fatal(err)
		}
		if got, err := answer(); err != nil || !strings.HasPrefix(got, "250") {
			t.Fatalf("%.9q: %q, %v", say, got, err)
		}
	}
	if _, err := conn.Write([]byte(strings.Repeat("x", 2<<20))); err != nil {
		return // cut off already
	}
	if got, err := answer(); err != nil && strings.Contains(err.Error(), "timeout") || strings.HasPrefix(got, "2") {
		t.Errorf("2 MiB of one command line are taken in: %q, %v", got, err)
	}
}
