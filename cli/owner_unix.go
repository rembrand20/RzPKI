//go:build !windows

package main

import (
	"os"
	"syscall"
)

// fileOwner: uid/gid van een bestand (-1 als onbekend).
func fileOwner(fi os.FileInfo) (int, int) {
	if s, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int(s.Uid), int(s.Gid)
	}
	return -1, -1
}
