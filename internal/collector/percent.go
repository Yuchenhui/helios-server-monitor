package collector

import (
	"math"

	"github.com/Yuchenhui/helios-server-monitor/internal/protocol"
)

// usedPercent matches df's Use% for a filesystem: used/(used+available),
// rounded up, so a filesystem with any non-zero usage never displays as 0%.
// The denominator excludes blocks reserved for root, which is why it differs
// from "used / size".
func usedPercent(usage diskUsage) float64 {
	denominator := usage.usedBytes + usage.availBytes
	if denominator == 0 {
		return 0
	}
	return math.Ceil(float64(usage.usedBytes) / float64(denominator) * 100)
}

// inodePercent follows the same rule using df's inode columns.
func inodePercent(usage diskUsage) float64 {
	if usage.inodesTotal == 0 {
		return 0
	}
	return math.Ceil(float64(usage.inodesUsed) / float64(usage.inodesTotal) * 100)
}

// diskMetrics renders the df-shaped series for one mount. It lives here, next
// to the percentage rules it documents, so it is identical on every platform.
func diskMetrics(mount string, usage diskUsage) []protocol.Metric {
	bytesDims := func(measure string) map[string]string {
		return map[string]string{"mount": mount, "measure": measure}
	}
	out := []protocol.Metric{
		metric("disk.bytes", "bytes", bytesDims("total"), float64(usage.totalBytes), true),
		metric("disk.bytes", "bytes", bytesDims("used"), float64(usage.usedBytes), true),
		metric("disk.bytes", "bytes", bytesDims("free"), float64(usage.freeBytes), true),
		metric("disk.bytes", "bytes", bytesDims("avail"), float64(usage.availBytes), true),
		metric("disk.used.pct", "pct", map[string]string{"mount": mount}, usedPercent(usage), true),
	}
	if usage.hasInodes {
		usedDims := func(measure string) map[string]string {
			return map[string]string{"mount": mount, "measure": measure}
		}
		out = append(out,
			metric("disk.inodes", "count", usedDims("total"), float64(usage.inodesTotal), true),
			metric("disk.inodes", "count", usedDims("used"), float64(usage.inodesUsed), true),
			metric("disk.inodes", "count", usedDims("free"), float64(usage.inodesFree), true),
			metric("disk.inodes.pct", "pct", map[string]string{"mount": mount}, inodePercent(usage), true),
		)
	}
	return out
}

// unavailableDisk keeps a configured mount visible when its statistics cannot
// be read, so the gap is visible instead of the mount quietly disappearing.
func unavailableDisk(mount string) []protocol.Metric {
	out := make([]protocol.Metric, 0, 5)
	for _, measure := range []string{"total", "used", "free", "avail"} {
		out = append(out, metric("disk.bytes", "bytes", map[string]string{"mount": mount, "measure": measure}, 0, false))
	}
	out = append(out, metric("disk.used.pct", "pct", map[string]string{"mount": mount}, 0, false))
	return out
}
