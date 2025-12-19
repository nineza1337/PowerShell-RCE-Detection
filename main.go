package main

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32 = windows.NewLazySystemDLL("kernel32.dll")
	psapi    = windows.NewLazySystemDLL("psapi.dll")

	procEnumProcesses        = psapi.NewProc("EnumProcesses")
	procGetModuleFileNameExW = psapi.NewProc("GetModuleFileNameExW")
	procOpenProcess          = kernel32.NewProc("OpenProcess")
	procTerminateProcess     = kernel32.NewProc("TerminateProcess")
	procCloseHandle          = kernel32.NewProc("CloseHandle")
)

const (
	PROCESS_QUERY_INFORMATION = 0x0400
	PROCESS_VM_READ           = 0x0010
	PROCESS_TERMINATE         = 0x0001
	MAX_PATH                  = 260
)

type PowerShellDetector struct {
	detectedCount int
	killedCount   int
	running       bool
}

var maliciousPatterns = []string{
	"powershell.exe",
	"Invoke-WebRequest",
	"-WindowStyle Hidden",
	"Start-Process",
	"$env:TEMP",
	"powershell.exe -WindowStyle Hidden",
	"cmd.exe /c",
	"-OutFile",
	"-Uri",
	"Invoke-Expression",
	"IEX",
	"DownloadString",
	"DownloadFile",
	"WebClient",
	"Net.WebClient",
	"System.Net.WebClient",
	"-ExecutionPolicy Bypass",
	"-NoProfile",
	"-NonInteractive",
	"taskkill",
	"Start-Sleep",
	"mstsc.exe",
	"loader.exe",
	".exe",
	"$outputPath",
	"$url",
	"New-LocalUser",
	"Add-LocalGroupMember",
	"net user",
	"adduser",
	"Set-LocalUser",
	"Administrator",
	"-Password",
	"ConvertTo-SecureString",
	"AsPlainText",
	"Force",
}

func NewPowerShellDetector() *PowerShellDetector {
	return &PowerShellDetector{
		running: true,
	}
}

func (psd *PowerShellDetector) enumProcesses() ([]uint32, error) {
	var processes [1024]uint32
	var bytesReturned uint32

	ret, _, err := procEnumProcesses.Call(
		uintptr(unsafe.Pointer(&processes[0])),
		uintptr(len(processes)*4),
		uintptr(unsafe.Pointer(&bytesReturned)),
	)

	if ret == 0 {
		return nil, err
	}

	processCount := int(bytesReturned) / 4
	return processes[:processCount], nil
}

func (psd *PowerShellDetector) getProcessName(pid uint32) (string, error) {
	handle, _, err := procOpenProcess.Call(
		uintptr(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ),
		uintptr(0),
		uintptr(pid),
	)

	if handle == 0 {
		return "", err
	}
	defer procCloseHandle.Call(handle)

	var filename [MAX_PATH]uint16
	ret, _, _ := procGetModuleFileNameExW.Call(
		handle,
		uintptr(0),
		uintptr(unsafe.Pointer(&filename[0])),
		uintptr(MAX_PATH),
	)

	if ret == 0 {
		return "", fmt.Errorf("failed to get process name")
	}

	return windows.UTF16ToString(filename[:]), nil
}

func (psd *PowerShellDetector) getProcessCommandLine(pid uint32) string {
	cmd := exec.Command("wmic", "process", "where", fmt.Sprintf("processid=%d", pid), "get", "commandline", "/format:value")
	output, err := cmd.Output()
	if err != nil {
		return ""
	}

	lines := strings.Split(string(output), "\n")
	for _, line := range lines {
		if strings.HasPrefix(line, "CommandLine=") {
			return strings.TrimPrefix(line, "CommandLine=")
		}
	}
	return ""
}

func (psd *PowerShellDetector) killProcess(pid uint32, processName string) error {
	handle, _, err := procOpenProcess.Call(
		uintptr(PROCESS_TERMINATE),
		uintptr(0),
		uintptr(pid),
	)

	if handle == 0 {
		return err
	}
	defer procCloseHandle.Call(handle)

	ret, _, err := procTerminateProcess.Call(handle, uintptr(1))
	if ret == 0 {
		return err
	}

	fmt.Printf("[KILLED] Process %s (PID: %d) terminated successfully\n", processName, pid)
	psd.killedCount++
	return nil
}
func (psd *PowerShellDetector) isMaliciousCommand(cmdLine string) bool {
	if cmdLine == "" {
		return false
	}

	cmdLower := strings.ToLower(cmdLine)
	matchCount := 0
	for _, pattern := range maliciousPatterns {
		if strings.Contains(cmdLower, strings.ToLower(pattern)) {
			matchCount++
		}
	}
	return matchCount >= 2
}

func (psd *PowerShellDetector) scanProcesses() {
	processes, err := psd.enumProcesses()
	if err != nil {
		return
	}

	for _, pid := range processes {
		if pid == 0 {
			continue
		}

		processName, err := psd.getProcessName(pid)
		if err != nil {
			continue
		}
		if strings.Contains(strings.ToLower(processName), "powershell") {
			cmdLine := psd.getProcessCommandLine(pid)

			if psd.isMaliciousCommand(cmdLine) {
				psd.detectedCount++

				fmt.Printf("[THREAT DETECTED] Malicious PowerShell process found!\n")
				fmt.Printf("  PID: %d\n", pid)
				fmt.Printf("  Process: %s\n", processName)
				fmt.Printf("  Command: %s\n", cmdLine)
				fmt.Printf("  Time: %s\n", time.Now().Format("2006-01-02 15:04:05"))
				fmt.Println(strings.Repeat("-", 80))
				if err := psd.killProcess(pid, processName); err != nil {
					fmt.Printf("[ERROR] Failed to kill process %d: %v\n", pid, err)
				}
			}
		}
	}
}

func (psd *PowerShellDetector) start() {
	fmt.Println("Starting PowerShell RCE Detection System...")
	fmt.Println("Monitoring for malicious PowerShell processes...")
	fmt.Printf("Target patterns: %d\n", len(maliciousPatterns))
	for i, pattern := range maliciousPatterns {
		fmt.Printf("  %d. %s\n", i+1, pattern)
	}
	fmt.Println("Press Ctrl+C to stop")
	fmt.Println(strings.Repeat("=", 80))

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for psd.running {
		select {
		case <-ticker.C:
			psd.scanProcesses()
		}
	}
}

func (psd *PowerShellDetector) stop() {
	psd.running = false
	fmt.Printf("\n[SUMMARY] PowerShell Detection System stopped\n")
	fmt.Printf("  Threats detected: %d\n", psd.detectedCount)
	fmt.Printf("  Processes killed: %d\n", psd.killedCount)
}

func main() {
	if !isAdmin() {
		fmt.Println("[ERROR] This program requires administrator privileges to terminate processes.")
		fmt.Println("Please run as administrator.")
		os.Exit(1)
	}

	fmt.Println("[INFO] PowerShell Detector started with enhanced sensitivity")
	detector := NewPowerShellDetector()

	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-c
		detector.stop()
		os.Exit(0)
	}()

	detector.start()
}

func isAdmin() bool {
	_, err := os.Open("\\\\.\\PHYSICALDRIVE0")
	return err == nil
}
