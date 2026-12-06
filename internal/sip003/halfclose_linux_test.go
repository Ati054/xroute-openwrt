//go:build linux

package sip003

import (
	"io"
	"net"
	"testing"
	"time"
)

func TestPluginTCPUploadHalfCloseKeepsActiveDownload(t *testing.T) {
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	if hasConnections(port) {
		t.Fatal("an idle helper listener was treated as an active stream")
	}
	client, err := net.DialTCP("tcp4", nil, listener.Addr().(*net.TCPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.AcceptTCP()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := client.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	if err := server.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if err := client.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("helper did not observe upload EOF: %v", err)
	}
	if !hasConnections(port) {
		t.Fatal("helper can be stopped while its download remains open")
	}
	if _, err := io.WriteString(server, "tail"); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 4)
	if _, err := io.ReadFull(client, data); err != nil || string(data) != "tail" {
		t.Fatalf("remaining download: %q, %v", data, err)
	}
}
