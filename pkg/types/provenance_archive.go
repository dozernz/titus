package types

import (
	"fmt"
	"strings"
)

// ArchiveProvenance tracks content extracted from binary archives.
type ArchiveProvenance struct {
	ArchivePath string // path to the archive/binary file
	MemberPath  string // path within the archive (e.g., "xl/sharedStrings.xml")
	// MemberChain is set when the member is inside nested archives: the
	// member's path at each archive level, outermost first, joined by
	// JoinMemberChain. MemberPath joins the same levels with ":", which is
	// ambiguous when a member name contains ":". It is not persisted.
	MemberChain string `json:"-"`
}

// memberChainSep separates the levels of MemberChain. Archive member names
// never contain NUL.
const memberChainSep = "\x00"

// JoinMemberChain encodes the member path at each archive level for
// ArchiveProvenance.MemberChain.
func JoinMemberChain(levels []string) string {
	return strings.Join(levels, memberChainSep)
}

// Members returns the member's path at each archive level, outermost first:
// ["inner/a.tar.gz", "etc/app.env"] for app.env inside a.tar.gz inside the
// archive. A member of the outermost archive has a single level.
func (a ArchiveProvenance) Members() []string {
	if a.MemberChain != "" {
		return strings.Split(a.MemberChain, memberChainSep)
	}
	return []string{a.MemberPath}
}

// Kind returns "archive".
func (a ArchiveProvenance) Kind() string {
	return "archive"
}

// Path returns the archive path with member path.
func (a ArchiveProvenance) Path() string {
	return fmt.Sprintf("%s:%s", a.ArchivePath, a.MemberPath)
}
