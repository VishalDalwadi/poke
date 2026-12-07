package workload

import (
	"context"
	"net"
	"net/http"
	"path/filepath"
	"testing"
)

func TestDockerName(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/containers/3f2a9c1b7e4d/json" {
			http.NotFound(w, r)
			return
		}
		w.Write([]byte(`{"Id":"3f2a9c1b7e4d5a6b","Name":"/web"}`))
	})}
	go srv.Serve(ln)
	defer srv.Close()
	d := &Docker{Socket: sock}
	if got := Describe(context.Background(), d, "container 3f2a9c1b7e4d"); got != `container 3f2a9c1b7e4d "web"` {
		t.Errorf("got %q", got)
	}
	if got := Describe(context.Background(), d, "container 000000000000"); got != "container 000000000000" {
		t.Errorf("unknown: got %q", got)
	}
	if got := Describe(context.Background(), d, "unit nginx.service"); got != "unit nginx.service" {
		t.Errorf("unit: got %q", got)
	}
}
