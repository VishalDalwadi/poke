// Package workload names what runs behind a process: the container or
// systemd unit, from its cgroup, and the container's name when a
// container engine's API can tell. Engines are optional: without one
// poke still reports the container ID.
package workload

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Namer looks up a container's name by ID (full or a 12-character
// prefix).
type Namer interface {
	ContainerName(ctx context.Context, id string) (string, bool)
}

// Docker is a Namer using the Docker Engine API over its unix socket.
// Podman's Docker-compatible socket works too.
type Docker struct {
	Socket string
	client *http.Client
	once   sync.Once
}

// DefaultSockets are tried in order by Default.
var DefaultSockets = []string{"/var/run/docker.sock", "/run/podman/podman.sock"}

// Default returns a Namer for the first container engine socket found, or
// nil.
func Default() Namer {
	for _, s := range DefaultSockets {
		if st, err := os.Stat(s); err == nil && st.Mode()&os.ModeSocket != 0 {
			return &Docker{Socket: s}
		}
	}
	return nil
}

// ContainerName implements Namer.
func (d *Docker) ContainerName(ctx context.Context, id string) (string, bool) {
	d.once.Do(func() {
		d.client = &http.Client{Timeout: time.Second, Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dl net.Dialer
				return dl.DialContext(ctx, "unix", d.Socket)
			},
		}}
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://engine/containers/"+id+"/json", nil)
	if err != nil {
		return "", false
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", false
	}
	var body struct{ Name string }
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || body.Name == "" {
		return "", false
	}
	return strings.TrimPrefix(body.Name, "/"), true
}

// Describe adds the container name to a workload description such as
// "container 3f2a9c1b7e4d", when namer knows it.
func Describe(ctx context.Context, namer Namer, w string) string {
	if namer == nil {
		return w
	}
	for _, prefix := range []string{"container ", "kubernetes container "} {
		if id, ok := strings.CutPrefix(w, prefix); ok {
			if name, ok := namer.ContainerName(ctx, id); ok {
				return w + ` "` + name + `"`
			}
		}
	}
	return w
}
