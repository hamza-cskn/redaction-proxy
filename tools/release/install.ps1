# Installs redactproxy @VERSION@ on Windows. It runs inside WSL 2, the Linux
# that Windows brings along. This looks whether WSL is there, installs into
# it, and says in a sentence what is missing. In PowerShell:
#
#   irm https://github.com/hamza-cskn/redaction-proxy/releases/latest/download/install.ps1 | iex
#
# It needs no administrator, and changes nothing in Windows itself. In WSL it
# runs this release's install.sh, whose checksum is below.
#
# $env:REDACTPROXY_FROM = "https://..."  takes the files from another address;
#                                        the checksums must match all the same
#
# A release writes its version and the checksum into this file. The one in
# the repository has none, and installs nothing.
& {
	$version = '@VERSION@'
	$installer = '@SHA256 install.sh@'
	$repo = 'https://github.com/hamza-cskn/redaction-proxy'

	$ErrorActionPreference = 'Stop'
	$ProgressPreference = 'SilentlyContinue' # Windows PowerShell's bar makes a download many times slower
	$env:WSL_UTF8 = '1'

	# Runs wsl.exe. An older one writes UTF-16 whatever WSL_UTF8 says, which
	# arrives here with a zero after each letter.
	function Wsl {
		$ErrorActionPreference = 'Continue' # what goes to standard error is no exception
		$text = & wsl.exe @args 2>&1 | Out-String
		[pscustomobject]@{ Ok = $LASTEXITCODE -eq 0; Text = ($text -replace "`0", '').Trim() }
	}

	# What is missing, and what to do about it, one line each.
	function Stop-Here { throw ($args -join "`n") }

	# The default distribution's name, once WSL is one that can run Docker.
	function Find-Linux {
		if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
			if ($IsLinux -or $IsMacOS) {
				Stop-Here 'this is the installer for Windows. On macOS and Linux run:' '' "  curl -fsSL $repo/releases/download/$version/install.sh | sh"
			}
			Stop-Here 'Windows has no Linux in it yet (WSL). Open PowerShell as administrator, run this, and restart the computer:' '' '  wsl --install'
		}
		$about = Wsl --version
		if (-not $about.Ok -and -not (Wsl --status).Ok) {
			Stop-Here 'Windows has no Linux in it yet (WSL). Open PowerShell as administrator, run this, and restart the computer:' '' '  wsl --install'
		}
		if (-not $about.Ok -or $about.Text -notmatch '(\d+\.\d+\.\d+)' -or [version]$Matches[1] -lt [version]'2.1.5') {
			Stop-Here 'your WSL is too old for Docker Desktop. Run this, then try again:' '' '  wsl --update'
		}
		# "* Ubuntu    Running    2": the star is the default, the number is
		# WSL's own version for it. The words between are in Windows's language.
		$list = (Wsl --list --verbose).Text
		if ($list -notmatch '(?m)^\s*\*\s+(\S.*?)\s{2,}.*?(\d)\s*$' -or $Matches[1] -like 'docker-desktop*') {
			Stop-Here 'WSL has no Linux of yours in it yet. Run this, choose a name and a password when it asks, then try again:' '' '  wsl --install -d Ubuntu' '  wsl --set-default Ubuntu'
		}
		$name = $Matches[1]
		if ($Matches[2] -ne '2') {
			Stop-Here "$name still runs in WSL 1, where Docker can't work. Run this, then try again:" '' "  wsl --set-version `"$name`" 2"
		}
		$name
	}

	# What Docker still needs, or nothing. It doesn't keep redactproxy from
	# being installed.
	function Find-Docker($linux) {
		if ((Wsl --exec docker version).Ok) {
			# Without WSL 2 as its engine, Docker Desktop answers in there,
			# but can't see the files.
			if ((Wsl --exec test -S /var/run/docker.sock).Ok) { return }
			return "Docker Desktop can't see the files in $linux. In Docker Desktop open Settings > General, choose WSL 2 as the engine, and press Apply."
		}
		$there = Get-Command docker.exe -ErrorAction SilentlyContinue
		foreach ($d in "$env:ProgramFiles\Docker\Docker", "$env:LOCALAPPDATA\Programs\DockerDesktop") {
			$there = $there -or (Test-Path "$d\Docker Desktop.exe")
		}
		if (-not $there) {
			return 'Docker Desktop is missing. Get it from https://www.docker.com/products/docker-desktop/ and start it once.'
		}
		if (Get-Command docker.exe -ErrorAction SilentlyContinue) {
			$ErrorActionPreference = 'Continue'
			& docker.exe version *> $null
			if ($LASTEXITCODE -eq 0) {
				return "Docker Desktop isn't switched on for $linux. In Docker Desktop open Settings > Resources > WSL integration, switch on $linux, and press Apply."
			}
		}
		"Docker Desktop isn't running. Start it from the Start menu and wait until it says that the engine runs."
	}

	function Install($linux) {
		$arch = 'amd64'
		if ((Wsl --exec uname -m).Text -match 'aarch64|arm64') { $arch = 'arm64' }
		$from = "$repo/releases/download/$version"
		if ($env:REDACTPROXY_FROM) { $from = $env:REDACTPROXY_FROM }
		$dir = Join-Path ([IO.Path]::GetTempPath()) "redactproxy-$([guid]::NewGuid())"
		New-Item -ItemType Directory $dir | Out-Null
		try {
			Write-Host "Downloading redactproxy $version for $linux ..."
			[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
			foreach ($f in 'install.sh', "redactproxy-linux-$arch.tar.gz") {
				try { Invoke-WebRequest -UseBasicParsing "$from/$f" -OutFile (Join-Path $dir $f) }
				catch { Stop-Here 'the download failed. Is this computer on the internet? Then try again.' "  $from/$f" "  $($_.Exception.Message)" }
			}
			$got = (Get-FileHash -Algorithm SHA256 (Join-Path $dir 'install.sh')).Hash.ToLower()
			if ($got -ne $installer) {
				Stop-Here 'what came is not the file this release was made with, so it was thrown away.' "  expected $installer" "  got      $got" "Try again. If it says so again, don't use the file, and report it: $repo/issues"
			}
			# The folder is there before the login shell starts: Ubuntu's looks
			# into it only then. install.sh checks the archive.
			Wsl --exec sh -c 'mkdir -p ~/.local/bin' | Out-Null
			$done = Wsl --cd $dir --exec sh -lc 'REDACTPROXY_FROM=. sh ./install.sh'
			if (-not $done.Ok) { Stop-Here "$linux says:" $done.Text }
		} finally {
			Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
		}
	}

	try {
		if ($version -notlike 'v*') {
			Stop-Here 'this copy of install.ps1 names no release. Take the one of a release:' '' "  irm $repo/releases/latest/download/install.ps1 | iex"
		}
		$linux = Find-Linux
		Install $linux
		Write-Host "redactproxy $version is installed in $linux."
		Write-Host ''
		$missing = Find-Docker $linux
		if ($missing) {
			Write-Host 'One thing is left before you can use it:'
			Write-Host "  $missing"
			Write-Host ''
		}
		Write-Host "Then open $linux from the Start menu, go to your project, and start it:"
		Write-Host ''
		Write-Host '  cd /mnt/c/Users/you/your-project'
		if (-not (Wsl --exec sh -lc 'command -v redactproxy').Ok) {
			Write-Host '  export PATH=~/.local/bin:$PATH'
		}
		Write-Host '  redactproxy launch'
		Write-Host ''
		Write-Host "What you change in a project on C: reaches the sandbox after up to ten seconds."
		Write-Host "In one that lies in $linux itself (cd ~; git clone ...) it is there at once."
	} catch {
		Write-Host ''
		Write-Host "Not installed: $($_.Exception.Message)"
		# Run from a file it fails as a program does. Pasted, "exit" would
		# close the user's window.
		if ($PSCommandPath) { exit 1 }
	}
}
