//go:build windows

package main

import "os"

func fileOwner(fi os.FileInfo) (int, int) { return -1, -1 }
