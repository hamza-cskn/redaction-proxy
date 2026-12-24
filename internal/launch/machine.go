package launch

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

// Machine is what the launcher has to know of the computer it runs on: what
// to type differs from one to the next.
type Machine struct {
	OS string // runtime.GOOS
	// WSL is the name of the Linux that runs inside Windows; "": this is
	// none.
	WSL string
	// Desktop: Docker is Docker Desktop, in a virtual machine of its own.
	Desktop bool
}

// ThisMachine looks at the computer the launcher runs on.
func ThisMachine() Machine {
	m := Machine{OS: runtime.GOOS, Desktop: runtime.GOOS == "darwin"}
	if m.OS != "linux" {
		return m
	}
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil && strings.Contains(strings.ToLower(string(b)), "microsoft") {
		if m.WSL = os.Getenv("WSL_DISTRO_NAME"); m.WSL == "" {
			m.WSL = "WSL"
		}
	}
	return m
}

func (d Deps) machine() Machine {
	if d.Machine.OS == "" {
		return ThisMachine()
	}
	return d.Machine
}

const notAllowedFix = `sudo usermod -aG docker "$USER", then log out and in again (mind that whoever is in this group can do on this computer all that root can)`

// startDocker is what starts Docker here.
func (m Machine) startDocker() string {
	switch {
	case m.OS == "darwin":
		return "open -a Docker, and wait until the whale in the menu bar stands still"
	case m.WSL != "":
		return "start Docker Desktop from the Windows start menu, or, if Docker is installed in this Linux: sudo service docker start"
	}
	return "sudo systemctl start docker (or start Docker Desktop, if that is what you have)"
}

// restartDocker is what helps when Docker runs and doesn't answer.
func (m Machine) restartDocker() string {
	switch {
	case m.OS == "darwin":
		return "restart Docker Desktop: click the whale in the menu bar, then Restart. If that does nothing, restart the computer"
	case m.WSL != "":
		return "restart Docker Desktop: right-click the whale in Windows' taskbar, then Restart. If that does nothing, or Docker is installed in this Linux, type in PowerShell: wsl --shutdown"
	}
	return "sudo systemctl restart docker (or restart Docker Desktop, if that is what you have)"
}

// integration is what lets a Linux in Windows use Docker Desktop.
func (m Machine) integration() string {
	return "in Docker Desktop on Windows: Settings > Resources > WSL integration, switch on " + m.WSL + ", Apply"
}

// plugin is what brings one of Docker's parts.
func (m Machine) plugin(name string) string {
	if m.OS == "darwin" || m.WSL != "" {
		return "update Docker Desktop, which brings it"
	}
	ubuntu := map[string]string{"compose": "docker-compose-v2", "buildx": "docker-buildx"}[name]
	return fmt.Sprintf("sudo apt-get install %s (Docker from docker.com: docker-%s-plugin)", ubuntu, name)
}

// shareFolder is what lets Docker see a folder it doesn't.
func (m Machine) shareFolder() string {
	return "in Docker Desktop: Settings > Resources > File sharing, add the folder, Apply; or move the project below your home folder"
}

// getDocker is where Docker comes from.
func (m Machine) getDocker() string {
	switch {
	case m.OS == "darwin":
		return "install Docker Desktop and open it once: https://docs.docker.com/desktop/setup/install/mac-install/"
	case m.WSL != "":
		return "install Docker Desktop on Windows (https://docs.docker.com/desktop/setup/install/windows-install/), then there: Settings > Resources > WSL integration, switch on " + m.WSL
	}
	return "install Docker Engine: https://docs.docker.com/engine/install/"
}
