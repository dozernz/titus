//go:build !windows

package enum

func isInvalidDockerPath(error) bool { return false }
