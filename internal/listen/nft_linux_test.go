//go:build linux

package listen

import (
	"os/exec"
	"strings"
)

func execNft(ruleset string) *exec.Cmd {
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(ruleset)
	return cmd
}
