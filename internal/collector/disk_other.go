//go:build !linux

package collector

import "errors"

var errNoStatfs = errors.New("collector: filesystem statistics need linux")

// diskUsage mirrors the Linux struct so the sampler compiles off Linux, where
// filesystem statistics are not collected.
type diskUsage struct {
	totalBytes, usedBytes, freeBytes, availBytes uint64
	inodesTotal, inodesUsed, inodesFree          uint64
	hasInodes                                    bool
}

func readDiskUsage(string) (diskUsage, error) { return diskUsage{}, errNoStatfs }
