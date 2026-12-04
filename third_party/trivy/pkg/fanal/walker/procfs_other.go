//go:build !linux

package walker

func getProcfsMountpoints() ([]string, error) {
	return nil, nil
}

func isProcfsPath(string, []string) bool {
	return false
}
