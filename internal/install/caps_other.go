//go:build !linux

package install

import "errors"

func setCaps(string) error { return errors.New("file capabilities exist only on Linux") }
