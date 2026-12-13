package update

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/unix"
)

// ReadPublicKeyFile reads and validates the pinned release public key file.
//
// The root helper trusts this file to authenticate every release, so it must not
// be replaceable by the unprivileged daemon. The file must be a regular file and
// must not be group- or world-writable. When the caller runs as root, the file
// must also be owned by root. The ownership check is skipped for non-root
// callers so the helper's argument and refusal behavior can be tested without
// root; the production helper always runs as root.
func ReadPublicKeyFile(path string) (ed25519.PublicKey, error) {
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		return nil, fmt.Errorf("read release public key: %w", err)
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, errors.New("release public key is not a regular file")
	}
	if stat.Mode&0o022 != 0 {
		return nil, errors.New("release public key must not be group- or world-writable")
	}
	if os.Geteuid() == 0 && stat.Uid != 0 {
		return nil, errors.New("release public key must be owned by root")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read release public key: %w", err)
	}
	return ParsePublicKey(string(contents))
}
