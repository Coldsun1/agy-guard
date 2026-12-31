//go:build windows

package procgroup

import (
	"os"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	jobOnce sync.Once
	jobH    windows.Handle
)

// AssignChild places a spawned child process into a process-owned Windows Job Object
// configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE. When agy-guard exits or is
// terminated (for example by a hook timeout), Windows automatically kills every
// attached child process (powershell.exe, codex.exe) so zero orphans leak.
func AssignChild(p *os.Process) {
	if p == nil || p.Pid <= 0 {
		return
	}
	jobOnce.Do(func() {
		h, err := windows.CreateJobObject(nil, nil)
		if err != nil {
			return
		}
		var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
		info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
		_, err = windows.SetInformationJobObject(
			h,
			windows.JobObjectExtendedLimitInformation,
			uintptr(unsafe.Pointer(&info)),
			uint32(unsafe.Sizeof(info)),
		)
		if err != nil {
			_ = windows.CloseHandle(h)
			return
		}
		jobH = h
	})
	if jobH == 0 {
		return
	}
	procH, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(p.Pid))
	if err != nil {
		return
	}
	defer windows.CloseHandle(procH)
	_ = windows.AssignProcessToJobObject(jobH, procH)
}
