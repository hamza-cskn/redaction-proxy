# Installs redactproxy @VERSION@ on Windows. It runs inside WSL 2, the Linux
# that Windows brings along. This looks whether WSL is there, installs into
# it, and says all that is missing. In PowerShell:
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

	# What Windows itself lacks for a Linux that can run Docker. Docker Desktop
	# is named with it, if it isn't there: that is the next step.
	function Stop-Missing($linux) {
		$there = Get-Command docker.exe -ErrorAction SilentlyContinue
		foreach ($d in "$env:ProgramFiles\Docker\Docker", "$env:LOCALAPPDATA\Programs\DockerDesktop") {
			$there = $there -or (Test-Path "$d\Docker Desktop.exe")
		}
		$again = 'Then run this installer again.'
		if ($there) { Stop-Here @linux '' $again }
		$linux[0] = "1. $($linux[0])"
		Stop-Here 'two things are missing. Do them in this order:' '' @linux '' '2. Docker Desktop is missing. Install it and start it once:' '' '  https://docs.docker.com/desktop/setup/install/windows-install/' '' $again
	}

	# The default distribution's name, once WSL is one that can run Docker.
	function Find-Linux {
		$none = 'Windows has no Linux in it yet (WSL). Open PowerShell as administrator, run this, and restart the computer:', '', '  wsl --install', '', 'Ubuntu opens after that, and asks for a name and a password of your choice.'
		if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
			if ($IsLinux -or $IsMacOS) {
				Stop-Here 'this is the installer for Windows. On macOS and Linux run:' '' "  curl -fsSL $repo/releases/download/$version/install.sh | sh"
			}
			Stop-Missing $none
		}
		$about = Wsl --version
		if (-not $about.Ok -and -not (Wsl --status).Ok) {
			Stop-Missing $none
		}
		if (-not $about.Ok -or $about.Text -notmatch '(\d+\.\d+\.\d+)' -or [version]$Matches[1] -lt [version]'2.1.5') {
			Stop-Missing 'your WSL is too old for Docker Desktop. Run this:', '', '  wsl --update'
		}
		# "* Ubuntu    Running    2": the star is the default, the number is
		# WSL's own version for it. The words between are in Windows's language.
		$list = (Wsl --list --verbose).Text
		if ($list -notmatch '(?m)^\s*\*\s+(\S.*?)\s{2,}.*?(\d)\s*$' -or $Matches[1] -like 'docker-desktop*') {
			Stop-Missing 'WSL has no Linux of yours in it yet. Run this, and choose a name and a password when it asks:', '', '  wsl --install -d Ubuntu', '  wsl --set-default Ubuntu'
		}
		$name = $Matches[1]
		if ($Matches[2] -ne '2') {
			Stop-Missing "$name still runs in WSL 1, where Docker can't work. Run this:", '', "  wsl --set-version `"$name`" 2"
		}
		$name
	}

	# Installs, and returns what install.sh said: what is still missing, and how
	# to start.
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
			$done = Wsl --cd $dir --exec sh -lc 'REDACTPROXY_FROM=. sh ./install.sh 2>&1'
			if (-not $done.Ok) { Stop-Here "$linux says:" $done.Text }
			$done.Text
		} finally {
			Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
		}
	}

	try {
		if ($version -notlike 'v*') {
			Stop-Here 'this copy of install.ps1 names no release. Take the one of a release:' '' "  irm $repo/releases/latest/download/install.ps1 | iex"
		}
		$linux = Find-Linux
		$said = Install $linux
		Write-Host "redactproxy $version is installed in $linux. It says there:"
		Write-Host ''
		Write-Host $said
		Write-Host ''
		Write-Host "To type any of this, open $linux from the Start menu: it works there, not in PowerShell."
	} catch {
		Write-Host ''
		Write-Host "Not installed: $($_.Exception.Message)"
		# Run from a file it fails as a program does. Pasted, "exit" would
		# close the user's window.
		if ($PSCommandPath) { exit 1 }
	}
}
