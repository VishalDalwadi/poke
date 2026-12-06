package platform

import "testing"

func TestWorkloadFromCgroup(t *testing.T) {
	for in, want := range map[string]string{
		"0::/system.slice/nginx.service\n": "unit nginx.service",
		"0::/system.slice/docker-3f2a9c1b7e4d5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b.scope\n":  "container 3f2a9c1b7e4d",
		"0::/kubepods.slice/kubepods-burstable.slice/cri-containerd-0123456789abcdef0123456789abcdef.scope": "kubernetes container 0123456789ab",
		"0::/user.slice/user-1000.slice/session-2.scope":                                                    "",
		"": "",
	} {
		if got := WorkloadFromCgroup(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
