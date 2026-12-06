package dnsroute

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func TestDialConnectPreservesImmediateTunnelBytes(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	requests := make(chan *http.Request, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		request, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil {
			return
		}
		requests <- request
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\nREADY")
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	headers := http.Header{"X-Xroute-Core": {"test"}}
	conn, err := DialConnect(ctx, listener.Addr().(*net.TCPAddr).Port, "example.test:443", headers)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	payload := make([]byte, 5)
	if _, err := io.ReadFull(conn, payload); err != nil || string(payload) != "READY" {
		t.Fatal("CONNECT read ahead lost the original bytes", err)
	}
	request := <-requests
	if request.Method != http.MethodConnect || request.Host != "example.test:443" || request.Header.Get("X-XRoute-Core") != "test" {
		t.Fatal("wrong CONNECT destination or pinned scope")
	}
}
