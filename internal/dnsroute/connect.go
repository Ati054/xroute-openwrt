package dnsroute

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

var ErrPinnedConnect = errors.New("Xray refused the pinned path")

// DialConnect opens a TCP tunnel through a local Xray HTTP inlet. Pin
// headers are sent only to that inlet. Bytes buffered after the response
// header must be delivered to the tunneled protocol.
func DialConnect(ctx context.Context, port int, address string, headers http.Header) (net.Conn, error) {
	if _, _, err := net.SplitHostPort(address); err != nil || strings.ContainsAny(address, "\r\n") {
		return nil, errors.New("invalid CONNECT destination")
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	ready := false
	defer func() {
		if !ready {
			_ = conn.Close()
		}
	}()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", address, address); err != nil {
		return nil, err
	}
	if err := headers.Write(conn); err != nil {
		return nil, err
	}
	if _, err := io.WriteString(conn, "\r\n"); err != nil {
		return nil, err
	}
	reader := bufio.NewReader(conn)
	response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, err
	}
	if response.StatusCode != http.StatusOK {
		if len(headers) != 0 {
			return nil, ErrPinnedConnect
		}
		return nil, fmt.Errorf("Xray CONNECT returned %d", response.StatusCode)
	}
	if !stop() {
		return nil, ctx.Err()
	}
	_ = conn.SetDeadline(time.Time{})
	ready = true
	if reader.Buffered() != 0 {
		return &bufferedConnect{Conn: conn, reader: reader}, nil
	}
	return conn, nil
}

type bufferedConnect struct {
	net.Conn
	reader *bufio.Reader
}

func (conn *bufferedConnect) Read(p []byte) (int, error) { return conn.reader.Read(p) }
