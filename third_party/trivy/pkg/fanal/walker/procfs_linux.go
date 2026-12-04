//go:build linux

package walker

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"
)

func getProcfsMountpoints() ([]string, error) {
	mounts, err := mountinfo.GetMounts(mountinfo.FSTypeFilter("proc"))
	if err != nil {
		return nil, fmt.Errorf("getting procfs mountpoints: %w", err)
	}
	return procfsMountpointsFrom(mounts)
}

func procfsMountpointsFrom(mounts []*mountinfo.Info) ([]string, error) {
	mountpoints := make([]string, 0, len(mounts))
	for _, mount := range mounts {
		if mount.FSType != "proc" {
			continue
		}
		mountpoint, err := filepath.Abs(mount.Mountpoint)
		if err != nil {
			return nil, fmt.Errorf("making procfs mountpoint absolute: %w", err)
		}
		mountpoints = append(mountpoints, filepath.Clean(mountpoint))
	}
	return mountpoints, nil
}

func isProcfsPath(path string, mountpoints []string) bool {
	absolutePath, err := filepath.Abs(path)
	if err != nil {
		return false
	}

	for _, mountpoint := range mountpoints {
		absoluteMountpoint, err := filepath.Abs(mountpoint)
		if err == nil && pathWithin(absoluteMountpoint, absolutePath) {
			return true
		}
	}

	for ancestor := absolutePath; ; ancestor = filepath.Dir(ancestor) {
		var stat unix.Statfs_t
		err := unix.Statfs(ancestor, &stat)
		if err == nil {
			return stat.Type == unix.PROC_SUPER_MAGIC
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return false
		}

		parent := filepath.Dir(ancestor)
		if parent == ancestor {
			return false
		}
	}
}

func pathWithin(base, path string) bool {
	relativePath, err := filepath.Rel(base, path)
	return err == nil && filepath.IsLocal(relativePath)
}
