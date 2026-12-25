package launch

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"slices"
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
	// Distro and Name are what a Linux calls itself in /etc/os-release:
	// "ubuntu", "Ubuntu 24.04.3 LTS".
	Distro, Name string
	// App: Docker Desktop lies among a Mac's applications.
	App bool
	// NoSocket: Docker's socket isn't in this Linux. In WSL that is so when
	// Docker Desktop has another engine than WSL 2.
	NoSocket bool
}

// ThisMachine looks at the computer the launcher runs on.
func ThisMachine() Machine {
	m := Machine{OS: runtime.GOOS, Desktop: runtime.GOOS == "darwin"}
	if m.OS == "darwin" {
		_, err := os.Stat("/Applications/Docker.app")
		m.App = err == nil
	}
	if m.OS != "linux" {
		return m
	}
	b, _ := os.ReadFile("/etc/os-release")
	m.Distro, m.Name = osRelease(string(b))
	_, err := os.Stat("/var/run/docker.sock")
	m.NoSocket = errors.Is(err, os.ErrNotExist)
	if b, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil && strings.Contains(strings.ToLower(string(b)), "microsoft") {
		if m.WSL = os.Getenv("WSL_DISTRO_NAME"); m.WSL == "" {
			m.WSL = "WSL"
		}
	}
	return m
}

// osRelease is a Linux's short name for itself and the one for people.
func osRelease(text string) (id, name string) {
	for _, line := range strings.Split(text, "\n") {
		k, v, _ := strings.Cut(line, "=")
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		switch k {
		case "ID":
			id = v
		case "PRETTY_NAME":
			name = clean(v)
		}
	}
	return id, name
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
	return "start Docker Desktop on Windows, if it isn't running. If it is, there: Settings > Resources > WSL integration, switch on " + m.WSL + ", Apply"
}

// plugin is what brings one of Docker's parts.
func (m Machine) plugin(name string) string {
	if m.OS == "darwin" || m.WSL != "" {
		return "update Docker Desktop, which brings it"
	}
	own := "docker-" + name + "-plugin" // the package's name at docker.com
	switch m.Distro {
	case "ubuntu":
		ubuntu := map[string]string{"compose": "docker-compose-v2", "buildx": "docker-buildx"}[name]
		return fmt.Sprintf("sudo apt-get install %s (Docker from docker.com: %s)", ubuntu, own)
	case "debian":
		return "sudo apt-get install " + own + ", which is in docker.com's packages: " + m.dockerPage()
	case "fedora", "centos":
		return "sudo dnf install " + own + ", which is in docker.com's packages: " + m.dockerPage()
	}
	return "install " + own + ", as docker.com calls it: " + m.dockerPage()
}

// shareFolder is what lets Docker see a folder it doesn't.
func (m Machine) shareFolder() string {
	return "in Docker Desktop: Settings > Resources > File sharing, add the folder, Apply; or move the project below your home folder"
}

// scripted are the Linuxes for which Docker has a page of its own that also
// gives its script for development computers.
var scripted = []string{"ubuntu", "debian", "fedora", "centos"}

// dockerPage is Docker's page on installing it on this Linux, or the list of
// them where it isn't certain which one that is.
func (m Machine) dockerPage() string {
	const pages = "https://docs.docker.com/engine/install/"
	if slices.Contains(scripted, m.Distro) {
		return pages + m.Distro + "/"
	}
	return pages
}

// getDocker is where Docker comes from.
func (m Machine) getDocker() string {
	switch {
	case m.OS == "darwin":
		return "install Docker Desktop and open it once: https://docs.docker.com/desktop/setup/install/mac-install/"
	case m.WSL != "":
		return "install Docker Desktop on Windows, if it isn't there (https://docs.docker.com/desktop/setup/install/windows-install/), and start it; then there: Settings > Resources > WSL integration, switch on " + m.WSL + ", Apply"
	case m.Name != "" && !slices.Contains(scripted, m.Distro):
		return "install Docker Engine; its pages for each system (this one is " + m.Name + "): " + m.dockerPage()
	}
	return "install Docker Engine: " + m.dockerPage()
}

// noDocker is what is wrong, and what to do, where there is no docker command.
func (m Machine) noDocker() (problem, fix string) {
	switch {
	case m.App:
		return "Docker Desktop is there, but this terminal finds no docker command", "open -a Docker, answer what it asks, then open a new terminal window"
	case m.WSL != "":
		return "Docker is not installed in this Linux (" + m.WSL + ")", m.getDocker()
	case slices.Contains(scripted, m.Distro):
		return "Docker is not installed", m.getDocker() + `
or with Docker's own script, which is for development computers, not for servers:
  curl -fsSL https://get.docker.com -o get-docker.sh
  sudo sh get-docker.sh
Then let your user use it, and log out and in again (whoever may use Docker can do on this computer all that root can):
  sudo usermod -aG docker "$USER"`
	}
	return "Docker is not installed", m.getDocker()
}
