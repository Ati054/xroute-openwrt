package xdrive

import (
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestS3TransportCarriesTrafficOverLoopbackObjectStore(t *testing.T) {
	resetSharedStorage()
	t.Cleanup(resetSharedStorage)
	var mu sync.Mutex
	objects := map[string][]byte{}
	var requests atomic.Int32
	objectStore := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !strings.HasPrefix(req.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=fixture-access/") ||
			!strings.HasPrefix(req.URL.Path, "/fixture-bucket/") {
			http.Error(w, "invalid fixture request", http.StatusForbidden)
			return
		}
		requests.Add(1)
		key := strings.TrimPrefix(req.URL.Path, "/fixture-bucket/")
		mu.Lock()
		defer mu.Unlock()
		switch req.Method {
		case http.MethodPut:
			body, err := io.ReadAll(io.LimitReader(req.Body, 1<<20))
			if err != nil {
				http.Error(w, "fixture body", http.StatusBadRequest)
				return
			}
			objects[key] = body
		case http.MethodGet:
			if req.URL.Query().Get("list-type") == "2" {
				list := s3ListPage{}
				prefix := req.URL.Query().Get("prefix")
				for name := range objects {
					if strings.HasPrefix(name, prefix) {
						list.Contents = append(list.Contents, struct{ Key string }{name})
					}
				}
				if err := xml.NewEncoder(w).Encode(list); err != nil {
					t.Error(err)
				}
				return
			}
			if body, exists := objects[key]; exists {
				w.Write(body)
			} else {
				w.WriteHeader(http.StatusNotFound)
				io.WriteString(w, "<Error><Code>NoSuchKey</Code></Error>")
			}
		case http.MethodDelete:
			delete(objects, key)
			w.WriteHeader(http.StatusNoContent)
		default:
			http.Error(w, "unsupported fixture operation", http.StatusMethodNotAllowed)
		}
	}))
	defer objectStore.Close()
	stream := settings("test-prefix")
	config := stream.ProtocolSettings.(*Config)
	config.Service = "s3"
	config.S3 = &S3Config{Endpoint: objectStore.URL, Bucket: "fixture-bucket", PathStyle: true}
	config.Secrets = []string{"fixture-access", "fixture-secret"}
	client, server, stop := pairWith(t, stream)
	defer stop()
	if _, err := client.Write([]byte("to server")); err != nil {
		t.Fatal(err)
	}
	expectRead(t, server, "to server")
	if _, err := server.Write([]byte("to client")); err != nil {
		t.Fatal(err)
	}
	expectRead(t, client, "to client")
	if requests.Load() == 0 {
		t.Fatal("data did not traverse the configured object store")
	}
}
