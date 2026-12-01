package enum

import (
	"errors"

	"golang.org/x/sys/windows"
)

// Windows can reject image tags and registry ports as invalid path syntax.
func isInvalidDockerPath(err error) bool {
	return errors.Is(err, windows.ERROR_INVALID_NAME)
}
