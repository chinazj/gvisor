// Copyright 2021 The gVisor Authors.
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

package lisafs_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/abi/linux"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/lisafs"
	"gvisor.dev/gvisor/pkg/lisafs/testsuite"
	"gvisor.dev/gvisor/pkg/log"
	"gvisor.dev/gvisor/pkg/seccomp"
	"gvisor.dev/gvisor/runsc/config"
	"gvisor.dev/gvisor/runsc/gofer/fs"
)

// Note that these are not supposed to be extensive or robust tests. These unit
// tests provide a sanity check that all RPCs at least work in obvious ways.

func init() {
	log.SetLevel(log.Debug)
	if err := fs.OpenProcSelfFD("/proc/self/fd"); err != nil {
		panic(err)
	}
}

func TestMain(m *testing.M) {
	if os.Getenv("GOFER_TEST_NO_OPENAT2") == "1" {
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

// tester implements testsuite.Tester.
type tester struct {
	inodeNumbers config.InodeNumbers
}

// NewConnImpl implements testsuite.Tester.NewServer.
func (tr tester) NewConnImpl(t *testing.T) lisafs.ConnectionImpl {
	return fs.NewConnectionImpl(&fs.Config{InodeNumbers: tr.inodeNumbers})
}

// LinkSupported implements testsuite.Tester.LinkSupported.
func (tester) LinkSupported() bool {
	return true
}

// SetUserGroupIDSupported implements testsuite.Tester.SetUserGroupIDSupported.
func (tester) SetUserGroupIDSupported() bool {
	return true
}

// BindSupported implements testsuite.Tester.BindSupported.
func (tester) BindSupported() bool {
	// In some test environments, the mount path is really large and bind(2)
	// fails with EINVAL if the path length >= 108.
	return false
}

func TestFSGofer(t *testing.T) {
	for _, mode := range []config.InodeNumbers{config.InodeNumbersPassthrough, config.InodeNumbersVirtual} {
		t.Run(mode.String(), func(t *testing.T) {
			testsuite.RunAllLocalFSTests(t, tester{inodeNumbers: mode})
		})
	}
}

func TestFSGoferWithoutOpenat2(t *testing.T) {
	cmd := exec.Command("/proc/self/exe", "-test.run=^TestFSGoferNestedParentRename$", "-test.v")
	cmd.Env = append(os.Environ(), "GOFER_TEST_NO_OPENAT2=1")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gofer RPCs without openat2 failed: %v\n%s", err, out)
	}
}

func TestFSGoferNestedParentRename(t *testing.T) {
	mountPath, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	testsuite.RunTest(t, tester{}, "nested parent rename", func(ctx context.Context, t *testing.T, _ testsuite.Tester, root lisafs.ClientFD) {
		uid, gid := lisafs.UID(unix.Getuid()), lisafs.GID(unix.Getgid())
		entry, err := root.MkdirAt(ctx, "before", 0700, uid, gid)
		if err != nil {
			t.Fatal(err)
		}
		dir := root.Client().NewFD(entry.ControlFD)
		defer dir.Close(ctx, true)
		sourceInode, openFD, hostFD, err := dir.OpenCreateAt(ctx, "source", unix.O_RDWR, 0600, uid, gid)
		if err != nil {
			t.Fatal(err)
		}
		source := root.Client().NewFD(sourceInode.ControlFD)
		defer source.Close(ctx, true)
		file := root.Client().NewFD(openFD)
		defer file.Close(ctx, true)
		defer unix.Close(hostFD)
		symlinkInode, err := dir.SymlinkAt(ctx, "symlink", "source", uid, gid)
		if err != nil {
			t.Fatal(err)
		}
		symlink := root.Client().NewFD(symlinkInode.ControlFD)
		defer symlink.Close(ctx, true)
		if err := root.RenameAt(ctx, "before", root.ID(), "after", 0); err != nil {
			t.Fatal(err)
		}
		linkInode, err := root.LinkAt(ctx, source.ID(), "hardlink")
		if err != nil {
			t.Fatal(err)
		}
		link := root.Client().NewFD(linkInode.ControlFD)
		defer link.Close(ctx, true)
		if linkInode.Stat.Ino != sourceInode.Stat.Ino {
			t.Error("hard link has a different inode")
		}
		want := linux.Statx{Mask: unix.STATX_MTIME, Mtime: linux.StatxTimestamp{Sec: 123}}
		if mask, failure, err := symlink.SetStat(ctx, &want); err != nil || failure != nil || mask != 0 {
			t.Fatalf("SetStat = (%#x, %v, %v), want success", mask, failure, err)
		}
		var got lisafs.Statx
		if err := symlink.StatTo(ctx, &got); err != nil {
			t.Fatal(err)
		}
		if got.Mtime.Sec != want.Mtime.Sec || got.Mtime.Nsec != want.Mtime.Nsec {
			t.Errorf("symlink mtime = %+v, want %+v", got.Mtime, want.Mtime)
		}
	}, mountPath)
}
