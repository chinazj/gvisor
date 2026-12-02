// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package fs

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/seccomp"
)

const noOpenat2Env = "GOFER_TEST_NO_OPENAT2"

func TestMain(m *testing.M) {
	if os.Getenv(noOpenat2Env) == "1" {
		program := seccomp.Program{
			RuleSets: []seccomp.RuleSet{{
				Rules: seccomp.MakeSyscallRules(map[uintptr]seccomp.SyscallRule{
					unix.SYS_OPENAT2: seccomp.MatchAll{},
				}),
				Action: seccomp.ReturnError.Code(uint16(unix.ENOSYS)),
			}},
			Options: seccomp.ProgramOptions{
				DefaultAction: seccomp.Allow,
				BadArchAction: seccomp.KillProcess,
			},
		}
		instrs, _, err := program.Build()
		if err == nil {
			err = seccomp.SetFilter(instrs)
		}
		if err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "cannot disable openat2: %v\n", err)
			os.Exit(1)
		}
	}
	os.Exit(m.Run())
}

func TestOpenDirectoryWithoutOpenat2(t *testing.T) {
	if os.Getenv(noOpenat2Env) == "1" {
		fd, err := unix.Openat2(-1, "/", &unix.OpenHow{Flags: unix.O_PATH})
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		if err != unix.ENOSYS {
			t.Fatalf("openat2 = %v, want ENOSYS", err)
		}
		return
	}
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestOpenDirectory", "-test.v")
	cmd.Env = append(os.Environ(), noOpenat2Env+"=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("tests without openat2 failed: %v\n%s", err, out)
	}
}

func TestOpenDirectoryNoSymlinks(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "child")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(child, link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		path string
		err  error
	}{
		{name: "root", path: "/"},
		{name: "directory", path: child},
		{name: "missing", path: filepath.Join(dir, "missing"), err: unix.ENOENT},
		{name: "regular file", path: file, err: unix.ENOTDIR},
		{name: "final symlink", path: link, err: unix.ENOTDIR},
		{name: "ancestor symlink", path: filepath.Join(link, "missing"), err: unix.ENOTDIR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fd, err := openDirectoryNoSymlinks(tc.path)
			if tc.err != nil {
				if fd >= 0 {
					_ = unix.Close(fd)
					t.Error("failed open returned an open FD")
				}
				if !errors.Is(err, tc.err) && !(tc.err == unix.ENOTDIR && errors.Is(err, unix.ELOOP)) {
					t.Errorf("openDirectoryNoSymlinks(%q) = %v, want %v", tc.path, err, tc.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			defer unix.Close(fd)
			var got, want unix.Stat_t
			if err := unix.Fstat(fd, &got); err != nil {
				t.Fatal(err)
			}
			if err := unix.Stat(tc.path, &want); err != nil {
				t.Fatal(err)
			}
			if got.Dev != want.Dev || got.Ino != want.Ino {
				t.Error("opened the wrong directory")
			}
			if flags, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err != nil || flags&unix.FD_CLOEXEC == 0 {
				t.Errorf("F_GETFD = (%d, %v), want FD_CLOEXEC", flags, err)
			}
		})
	}

	fd, err := openDirectoryNoSymlinks(child)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	moved := filepath.Join(dir, "moved")
	if err := os.Rename(child, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/", child); err != nil {
		t.Fatal(err)
	}
	if replacement, err := openDirectoryNoSymlinks(child); err == nil {
		_ = unix.Close(replacement)
		t.Error("followed a replacement symlink")
	}
	var got, want unix.Stat_t
	if err := unix.Fstat(fd, &got); err != nil {
		t.Fatal(err)
	}
	if err := unix.Stat(moved, &want); err != nil {
		t.Fatal(err)
	}
	if got.Dev != want.Dev || got.Ino != want.Ino {
		t.Error("replacement changed the open directory")
	}
}

func TestOpenDirectoryConcurrentReplacement(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ancestor := filepath.Join(dir, "ancestor")
	leaf := filepath.Join(ancestor, "leaf")
	outside := filepath.Join(dir, "outside")
	if err := os.MkdirAll(leaf, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(outside, "leaf"), 0700); err != nil {
		t.Fatal(err)
	}
	swap := filepath.Join(dir, "swap")
	if err := os.Symlink(outside, swap); err != nil {
		t.Fatal(err)
	}
	var want unix.Stat_t
	if err := unix.Stat(leaf, &want); err != nil {
		t.Fatal(err)
	}
	if err := unix.Renameat2(unix.AT_FDCWD, ancestor, unix.AT_FDCWD, swap, unix.RENAME_EXCHANGE); err != nil {
		if errors.Is(err, unix.ENOSYS) || errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EINVAL) {
			t.Skipf("RENAME_EXCHANGE is unavailable: %v", err)
		}
		t.Fatal(err)
	}
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		for {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			if err := unix.Renameat2(unix.AT_FDCWD, ancestor, unix.AT_FDCWD, swap, unix.RENAME_EXCHANGE); err != nil {
				done <- err
				return
			}
		}
	}()
	t.Cleanup(func() {
		close(stop)
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	for i := 0; i < 200; i++ {
		fd, err := openDirectoryNoSymlinks(leaf)
		if err != nil {
			if errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			t.Fatal(err)
		}
		var got unix.Stat_t
		err = unix.Fstat(fd, &got)
		_ = unix.Close(fd)
		if err != nil {
			t.Fatal(err)
		}
		if got.Dev != want.Dev || got.Ino != want.Ino {
			t.Fatal("followed a concurrently installed ancestor symlink")
		}
	}
}
