//go:build linux

package collector

import (
	"errors"
	"syscall"
)

// diskUsage is the df view of one mount: total, reserved-inclusive used,
// superuser-reserved-aware available, plus inode counts.
type diskUsage struct {
	totalBytes, usedBytes, freeBytes, availBytes uint64
	inodesTotal, inodesUsed, inodesFree          uint64
	hasInodes                                    bool
}

func readDiskUsage(path string) (diskUsage, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return diskUsage{}, err
	}
	blockSize := uint64(st.Bsize)
	if st.Blocks == 0 || blockSize == 0 {
		return diskUsage{}, errors.New("collector: mount reports zero capacity")
	}
	// df semantics: used = blocks - bfree, available = bavail. Blocks reserved
	// for root are inside total but outside both used and avail.
	usage := diskUsage{
		totalBytes: st.Blocks * blockSize,
		usedBytes:  (st.Blocks - st.Bfree) * blockSize,
		freeBytes:  st.Bfree * blockSize,
		availBytes: st.Bavail * blockSize,
	}
	if st.Files > 0 {
		usage.hasInodes = true
		usage.inodesTotal = st.Files
		usage.inodesFree = st.Ffree
		usage.inodesUsed = st.Files - st.Ffree
	}
	return usage, nil
}
