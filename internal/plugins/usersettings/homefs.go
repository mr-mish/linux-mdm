package usersettings

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
)

// Home folder files are reached through directory file descriptors opened
// one level at a time with O_NOFOLLOW, so a symbolic link a user plants
// anywhere on the path can't send the agent outside their home.

const nofollow = syscall.O_NOFOLLOW | syscall.O_CLOEXEC

// fchown gives a file or folder to the user. Tests that don't run as
// root replace it.
var fchown = syscall.Fchown

// openDir opens rel's parent folder under home. With create, missing
// folders are made and given to the user.
func openDir(home, rel string, create bool, uid, gid int) (int, string, error) {
	fd, err := syscall.Open(home, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, "", err
	}
	parts := strings.Split(rel, "/")
	for _, d := range parts[:len(parts)-1] {
		next, err := syscall.Openat(fd, d, syscall.O_RDONLY|syscall.O_DIRECTORY|nofollow, 0)
		if errors.Is(err, syscall.ENOENT) && create {
			if err = syscall.Mkdirat(fd, d, 0o755); err == nil || errors.Is(err, syscall.EEXIST) {
				next, err = syscall.Openat(fd, d, syscall.O_RDONLY|syscall.O_DIRECTORY|nofollow, 0)
				if err == nil {
					_ = fchown(next, uid, gid)
				}
			}
		}
		syscall.Close(fd)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return -1, "", fmt.Errorf("%s is a link or not a folder; not following it", d)
			}
			return -1, "", err
		}
		fd = next
	}
	return fd, parts[len(parts)-1], nil
}

// readHome reads a file in a home folder, with its permissions. A file
// with more than one hard link is refused: it could be a link to a file
// the user may not read, which the agent would then copy back to them.
func readHome(home, rel string) (string, os.FileMode, bool, error) {
	dfd, name, err := openDir(home, rel, false, 0, 0)
	if errors.Is(err, syscall.ENOENT) {
		return "", 0, false, nil
	}
	if err != nil {
		return "", 0, false, err
	}
	defer syscall.Close(dfd)
	fd, err := syscall.Openat(dfd, name, syscall.O_RDONLY|syscall.O_NONBLOCK|nofollow, 0) // a FIFO must not block
	if errors.Is(err, syscall.ENOENT) {
		return "", 0, false, nil
	}
	if errors.Is(err, syscall.ELOOP) {
		return "", 0, true, errors.New("it is a link; not following it")
	}
	if err != nil {
		return "", 0, false, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", 0, true, errors.New("not a regular file")
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok && sys.Nlink > 1 {
		return "", 0, true, errors.New("it has other hard links; not touching it")
	}
	b, err := io.ReadAll(io.LimitReader(f, 1<<20))
	return string(b), st.Mode().Perm(), true, err
}

// writeHome replaces a file in a home folder, owned by the user.
func writeHome(home, rel string, data []byte, mode os.FileMode, uid, gid int) error {
	dfd, name, err := openDir(home, rel, true, uid, gid)
	if err != nil {
		return err
	}
	defer syscall.Close(dfd)
	tmp := "." + name + ".linux-mdm-tmp"
	_ = syscall.Unlinkat(dfd, tmp)
	fd, err := syscall.Openat(dfd, tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|nofollow, uint32(mode.Perm()))
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	_, err = f.Write(data)
	if err == nil {
		err = fchown(int(f.Fd()), uid, gid)
	}
	if err == nil {
		err = f.Chmod(mode.Perm())
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syscall.Renameat(dfd, tmp, dfd, name)
	}
	if err != nil {
		_ = syscall.Unlinkat(dfd, tmp)
	}
	return err
}

// removeHome deletes a file in a home folder.
func removeHome(home, rel string) error {
	dfd, name, err := openDir(home, rel, false, 0, 0)
	if err != nil {
		return err
	}
	defer syscall.Close(dfd)
	return syscall.Unlinkat(dfd, name)
}
