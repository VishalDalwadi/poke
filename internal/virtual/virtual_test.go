package virtual

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/VishalDalwadi/poke/internal/localpath"
	"github.com/VishalDalwadi/poke/internal/platform"
	"github.com/VishalDalwadi/poke/internal/report"
)

type fake struct {
	platform.Net
	ports []platform.BridgePort
	peer  platform.Peer
	kids  []platform.Peer
	mac   string
}

func (f *fake) Neighbor(int, netip.Addr) (platform.Neighbor, error) {
	return platform.Neighbor{HardwareAddr: f.mac}, nil
}
func (f *fake) BridgePorts(int) ([]platform.BridgePort, error) { return f.ports, nil }
func (f *fake) BridgePortFor(int, string) (platform.BridgePort, bool, error) {
	return f.ports[0], f.mac != "", nil
}
func (f *fake) VethPeer(int) (platform.Peer, error)       { return f.peer, nil }
func (f *fake) LinkChildren(int) ([]platform.Peer, error) { return f.kids, nil }
func (f *fake) BridgeNetfilter() platform.BridgeNF        { return platform.BridgeNF{} }

var (
	dest   = netip.MustParseAddr("172.17.0.2")
	up     = platform.Link{Index: 7, Name: "veth1a", Kind: "veth", AdminUp: true, Carrier: true}
	bridge = localpath.Result{Link: platform.Link{Index: 3, Name: "docker0", Kind: "bridge", AdminUp: true, Carrier: true}}
)

func TestBridgePortBlocking(t *testing.T) {
	other := platform.Link{Index: 8, Name: "veth2a", Kind: "veth", AdminUp: true, Carrier: true}
	f := &fake{mac: "02:42:ac:11:00:02", ports: []platform.BridgePort{{Link: up, State: "blocking"}, {Link: other, State: "forwarding"}}}
	r := Check(context.Background(), f, bridge, dest, nil)
	if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "port veth1a, where 172.17.0.2 is, is in STP state blocking") {
		t.Errorf("%+v", r)
	}
}

func TestBridgeWithoutForwardingPorts(t *testing.T) {
	f := &fake{ports: []platform.BridgePort{{Link: platform.Link{Name: "veth1a"}, State: "disabled"}}}
	r := Check(context.Background(), f, bridge, dest, nil)
	if r.Verdict != report.VerdictBlocked || !strings.Contains(r.Cause, "bridge docker0 has no port that is up and forwarding") {
		t.Errorf("%+v", r)
	}
}

func TestContainerNamed(t *testing.T) {
	f := &fake{mac: "02:42:ac:11:00:02", ports: []platform.BridgePort{{Link: up, State: "forwarding"}},
		peer: platform.Peer{Link: platform.Link{Name: "eth0", AdminUp: true, Carrier: true}, Namespace: "netns of pid 42",
			Procs: []platform.Process{{PID: 42, Comm: "nginx", Workload: "container 3f2a9c1b7e4d"}}}}
	r := Check(context.Background(), f, bridge, dest, namer{})
	if r.Verdict != "" || len(r.Findings) != 2 || !strings.Contains(r.Findings[1].Summary, `veth veth1a leads to eth0 in netns of pid 42 (nginx, container 3f2a9c1b7e4d "web")`) {
		t.Errorf("%+v", r.Findings)
	}
}

type namer struct{}

func (namer) ContainerName(_ context.Context, id string) (string, bool) {
	return "web", id == "3f2a9c1b7e4d"
}
