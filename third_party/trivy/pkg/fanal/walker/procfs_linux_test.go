//go:build linux

package walker

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/aquasecurity/trivy/pkg/fanal/analyzer"
	"github.com/moby/sys/mountinfo"
	"golang.org/x/sys/unix"
)

type testDirEntry struct {
	infoErr error
}

func (testDirEntry) Name() string                 { return "entry" }
func (testDirEntry) IsDir() bool                  { return false }
func (testDirEntry) Type() fs.FileMode            { return 0 }
func (d testDirEntry) Info() (fs.FileInfo, error) { return nil, d.infoErr }

func TestFS_TransientProcfsENOENT(t *testing.T) {
	root := t.TempDir()
	nestedMount := filepath.Join(root, "run", "runtime", "task", "rootfs", "pseudo")

	mountpoints, err := procfsMountpointsFrom([]*mountinfo.Info{
		{Mountpoint: nestedMount, FSType: "proc"},
		{Mountpoint: filepath.Join(root, "proc"), FSType: "overlay"},
	})
	if err != nil {
		t.Fatalf("procfsMountpointsFrom() error = %v", err)
	}
	if len(mountpoints) != 1 || mountpoints[0] != nestedMount {
		t.Fatalf("procfsMountpointsFrom() = %v, want [%q]", mountpoints, nestedMount)
	}

	handler := func(root string, procfsMountpoints []string) fs.WalkDirFunc {
		return NewFS().onError(
			func(_ string, _ fs.DirEntry, err error) error { return err },
			root,
			procfsMountpoints,
		)
	}

	t.Run("traversal ENOENT under nested procfs is ignored", func(t *testing.T) {
		path := filepath.Join(nestedMount, "18", "fdinfo", "10")
		err := handler(root, mountpoints)(path, nil, fmt.Errorf("walk entry: %w", fs.ErrNotExist))
		if err != nil {
			t.Fatalf("onError() error = %v, want nil", err)
		}
	})

	t.Run("metadata ENOENT under nested procfs is ignored", func(t *testing.T) {
		path := filepath.Join(nestedMount, "18", "fdinfo", "10")
		walk := NewFS().WalkDirFunc(root, nil, Option{})
		err := NewFS().onError(walk, root, mountpoints)(
			path,
			testDirEntry{infoErr: fmt.Errorf("lstat entry: %w", fs.ErrNotExist)},
			nil,
		)
		if err != nil {
			t.Fatalf("onError() error = %v, want nil", err)
		}
	})

	t.Run("scanner callback ENOENT under nested procfs remains fatal", func(t *testing.T) {
		path := filepath.Join(nestedMount, "18", "fdinfo", "10")
		walk := NewFS().WalkDirFunc(root, func(string, fs.FileInfo, analyzer.Opener) error {
			return fmt.Errorf("scanner callback: %w", fs.ErrNotExist)
		}, Option{})
		err := NewFS().onError(walk, root, mountpoints)(path, testDirEntry{}, nil)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("onError() error = %v, want fs.ErrNotExist", err)
		}
	})

	t.Run("ordinary filesystem ENOENT remains fatal", func(t *testing.T) {
		path := filepath.Join(root, "ordinary", "missing")
		err := handler(root, mountpoints)(path, nil, fs.ErrNotExist)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("onError() error = %v, want fs.ErrNotExist", err)
		}
	})

	t.Run("missing scan root remains fatal", func(t *testing.T) {
		missingRoot := filepath.Join(root, "missing-root")
		err := NewFS().Walk(missingRoot, Option{}, nil)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("Walk() error = %v, want fs.ErrNotExist", err)
		}
	})

	t.Run("procfs root ENOENT remains fatal", func(t *testing.T) {
		err := handler(nestedMount, mountpoints)(nestedMount, nil, fs.ErrNotExist)
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("onError() error = %v, want fs.ErrNotExist", err)
		}
	})

	t.Run("permission behavior is unchanged", func(t *testing.T) {
		err := handler(root, mountpoints)(filepath.Join(root, "restricted"), nil, os.ErrPermission)
		if err != nil {
			t.Fatalf("onError() error = %v, want nil for permission error", err)
		}
	})

	t.Run("other procfs errors remain fatal", func(t *testing.T) {
		path := filepath.Join(nestedMount, "18", "fdinfo", "10")
		err := handler(root, mountpoints)(path, nil, errors.New("I/O error"))
		if err == nil {
			t.Fatal("onError() ignored a non-ENOENT error")
		}
	})

	t.Run("filesystem type and containment are verified", func(t *testing.T) {
		path := filepath.Join(nestedMount, "18", "fdinfo", "10")
		if !isProcfsPath(path, mountpoints) {
			t.Fatal("isProcfsPath() = false under nested procfs mount")
		}
		if isProcfsPath(nestedMount+"-neighbor/file", mountpoints) {
			t.Fatal("isProcfsPath() = true for a path sharing only a mountpoint prefix")
		}
		if isProcfsPath(filepath.Join(root, "proc", "18", "fdinfo", "10"), nil) {
			t.Fatal("isProcfsPath() = true for a directory named proc on an ordinary filesystem")
		}
	})

	t.Run("statfs detects procfs through an existing ancestor", func(t *testing.T) {
		var stat unix.Statfs_t
		if err := unix.Statfs("/proc/self/fdinfo", &stat); err != nil {
			t.Skipf("procfs is unavailable: %v", err)
		}
		if stat.Type != unix.PROC_SUPER_MAGIC {
			t.Skip("the test process /proc is not procfs")
		}
		if !isProcfsPath("/proc/self/fdinfo/nonexistent-entry", nil) {
			t.Fatal("isProcfsPath() did not recognize procfs through an existing ancestor")
		}
	})
}
