package launch

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"redactproxy/internal/database"
	"redactproxy/internal/gateway"
	"redactproxy/internal/statedir"
)

// Saved is what a project's launches remember, in launch.json of the state
// directory: the settings a command line gave once, and the user's answers
// about the credential files found in the home directory. It holds paths,
// names and hosts, never a value.
type Saved struct {
	PolicyFile        string            `json:"policy_file,omitempty"`
	ProxyImage        string            `json:"proxy_image,omitempty"`
	SandboxBase       string            `json:"sandbox_base,omitempty"`
	SandboxDockerfile string            `json:"sandbox_dockerfile,omitempty"`
	SandboxMemory     string            `json:"sandbox_memory,omitempty"`
	EnvFile           string            `json:"env_file,omitempty"`
	Env               []string          `json:"env,omitempty"` // names
	Mounts            map[string]string `json:"mounts,omitempty"`
	HostPort          int               `json:"port,omitempty"`
	SSHKeys           []string          `json:"ssh_keys,omitempty"`
	SSHKnownHosts     string            `json:"ssh_known_hosts,omitempty"`
	UpstreamCA        string            `json:"upstream_ca_file,omitempty"`
	DeclaredFile      string            `json:"declared_file,omitempty"`
	DeclaredDomains   string            `json:"declared_domains,omitempty"`
	AllowedURL        string            `json:"allowed_url,omitempty"`
	Agent             string            `json:"agent,omitempty"`
	// AnyFolder: the user wants this folder for a workspace, though it is
	// hardly a project (Folder).
	AnyFolder bool `json:"any_folder,omitempty"`
	// NoWindow: the user opens OpenCode's window on their own.
	NoWindow bool `json:"no_window,omitempty"`
	// NoTools: the project's languages and tools are the user's to bring.
	NoTools bool `json:"no_tools,omitempty"`
	// Tools are the images that hold them (Config.tools), the last one the
	// one that the sandbox's stands on. Lost are the ways to bring one that
	// went wrong, by the image that would have come of it.
	Tools []string        `json:"tools,omitempty"`
	Lost  map[string]Lost `json:"lost_tools,omitempty"`
	// Files: host path of a credential file → what the user answered when
	// the launcher offered it.
	Files map[string]Answer `json:"files,omitempty"`
	// Allow are the allow entries the user typed on the console ("allow"):
	// each launch adds them to the policy it starts the proxy with.
	Allow []string `json:"allow,omitempty"`
	// Databases are the databases they opened there.
	Databases []string `json:"databases,omitempty"`
	// Unasked are the databases on this computer that the files named before the first
	// sandbox ran, until the user has answered whether it may use them (askDatabases).
	Unasked []database.Named `json:"databases_unasked,omitempty"`
	// Downloads are the hosts that the user opened for downloads at a start's question
	// (setup.go), and IgnoredFiles the settings files that git ignores and they let the
	// sandbox have, by path. Closed is what they left closed there, by kind and name: no
	// start asks about it again.
	Downloads    []string `json:"downloads,omitempty"`
	IgnoredFiles []string `json:"ignored_files,omitempty"`
	Closed       []string `json:"closed,omitempty"`
	// ShownPaths are the paths of the project's redactproxy.json whose files the user
	// lets the agent read as they are. One counts while that file still has it.
	ShownPaths []string `json:"show_real_values_in,omitempty"`
	// Stopped is when the last sandbox was gone; zero while one runs, or when
	// nobody was there to see it end (store.SandboxGone).
	Stopped time.Time `json:"stopped,omitzero"`
}

// Answer is the user's answer about one credential file. Hosts are the
// allow entries the question named: a file that names another host later
// is asked about again.
type Answer struct {
	Accepted bool     `json:"accepted"`
	Hosts    []string `json:"hosts"`
}

const savedFile = "launch.json"

// remember fills the settings the command line left out (cfg.Given names
// the flags it set) from the project's saved launch, and returns that with
// the ones it set, for the caller to save once they are checked.
func remember(cfg *Config) (Saved, error) {
	if cfg.Forget {
		if err := os.Remove(filepath.Join(cfg.StateDir, savedFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return Saved{}, err
		}
	}
	s, err := readSaved(cfg.StateDir)
	if err != nil {
		return s, err
	}
	// Another agent has another base image: the one named for the agent
	// before says nothing about it.
	if cfg.Given["agent"] && cfg.Agent != s.Agent {
		s.SandboxBase = ""
	}
	for flag, v := range map[string][2]*string{
		"agent":       {&cfg.Agent, &s.Agent},
		"policy-file": {&cfg.PolicyFile, &s.PolicyFile}, "proxy-image": {&cfg.ProxyImage, &s.ProxyImage},
		"sandbox-base": {&cfg.SandboxBase, &s.SandboxBase}, "sandbox-dockerfile": {&cfg.SandboxDockerfile, &s.SandboxDockerfile},
		"sandbox-memory": {&cfg.SandboxMemory, &s.SandboxMemory},
		"env-file":       {&cfg.EnvFile, &s.EnvFile}, "ssh-known-hosts": {&cfg.SSHKnownHosts, &s.SSHKnownHosts},
		"upstream-ca-file": {&cfg.UpstreamCA, &s.UpstreamCA}, "declared-file": {&cfg.DeclaredFile, &s.DeclaredFile},
		"declared-domains": {&cfg.DeclaredDomains, &s.DeclaredDomains}, "allowed-url": {&cfg.AllowedURL, &s.AllowedURL},
	} {
		if cfg.Given[flag] {
			*v[1] = *v[0]
		} else if *v[1] != "" {
			*v[0] = *v[1]
		}
	}
	for flag, v := range map[string][2]*[]string{"env": {&cfg.Env, &s.Env}, "ssh-key": {&cfg.SSHKeys, &s.SSHKeys}} {
		if cfg.Given[flag] {
			*v[1] = *v[0]
		} else if len(*v[1]) > 0 {
			*v[0] = slices.Clone(*v[1])
		}
	}
	if cfg.Given["mount"] {
		s.Mounts = cfg.Mounts
	} else if len(s.Mounts) > 0 {
		cfg.Mounts = maps.Clone(s.Mounts)
	}
	if cfg.Given["any-folder"] {
		s.AnyFolder = cfg.AnyFolder
	}
	if cfg.Given["no-window"] {
		s.NoWindow = cfg.NoWindow
	} else {
		cfg.NoWindow = s.NoWindow
	}
	if cfg.Given["no-tools"] {
		s.NoTools, s.Lost = cfg.NoTools, nil // looked for once more
	} else {
		cfg.NoTools = s.NoTools
	}
	if cfg.Given["port"] {
		s.HostPort = cfg.HostPort
	} else if s.HostPort != 0 {
		cfg.HostPort = s.HostPort
	}
	return s, nil
}

// readSaved reads the project's saved launch; none is an empty one.
func readSaved(stateDir string) (Saved, error) {
	var s Saved
	b, err := os.ReadFile(filepath.Join(stateDir, savedFile))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	} else if err != nil {
		return s, err
	}
	if json.Unmarshal(b, &s) != nil {
		return Saved{}, &Trouble{Cause: "the settings that were saved for this project can't be read any more",
			Fix: "redactproxy launch -forget starts it without them; if you once gave options, such as -policy-file, give them again with it"}
	}
	return s, nil
}

// lately are the ways to bring a tool that went wrong a short while ago. A day
// later there can be an image, or a server is back.
func (s Saved) lately(now time.Time) map[string]Lost {
	lost := map[string]Lost{}
	for tag, l := range s.Lost {
		if ago := now.Sub(l.At); ago >= 0 && ago < lostFor {
			lost[tag] = l
		}
	}
	return lost
}

// mend makes room for new files where those of the state directory can't be
// read and nothing is lost with them: what a full disk left of a first start.
// The settings stay in the way if a sandbox ever started with them. They may
// have named a policy file, and to go on without it would allow more than the
// user did.
func mend(stateDir string, log io.Writer) {
	broken := func(name string, whole func([]byte) bool) bool {
		file := filepath.Join(stateDir, name)
		b, err := os.ReadFile(file)
		return err == nil && !whole(b) && os.Remove(file) == nil
	}
	anew := false
	for _, name := range []string{statedir.IDFile, caStore} {
		anew = broken(name, func(b []byte) bool { return statedir.Mark(name, b) }) || anew
	}
	if _, err := os.Stat(filepath.Join(stateDir, composeFile)); errors.Is(err, os.ErrNotExist) {
		anew = broken(savedFile, func(b []byte) bool { return json.Unmarshal(b, &Saved{}) == nil }) || anew
	}
	if anew {
		fmt.Fprintln(log, "Some of redactproxy's own files for this project were broken, and it makes new ones. Nothing of yours is lost.")
	}
}

// rememberAllow saves an allow entry the running proxy took from the
// console, for the project's next launches.
func rememberAllow(stateDir, entry string) error {
	if _, err := os.Stat(stateDir); err != nil {
		return err
	}
	s, err := readSaved(stateDir)
	if err != nil || slices.Contains(s.Allow, entry) {
		return err
	}
	s.Allow = append(s.Allow, entry)
	return s.save(stateDir)
}

var errNotRemembered = errors.New("no launch remembers it")

// rememberDatabase saves for the project's next launches that a database is open, or takes
// it out again.
func rememberDatabase(stateDir, addr string, open bool) error {
	if _, err := os.Stat(stateDir); err != nil {
		return err
	}
	s, err := readSaved(stateDir)
	had := slices.Contains(s.Databases, addr)
	// The user has spoken of it: no launch asks.
	s.Unasked = slices.DeleteFunc(s.Unasked, func(n database.Named) bool { return n.String() == addr })
	switch {
	case err != nil || open && had:
		return err
	case open:
		s.Databases = append(s.Databases, addr)
	case !had:
		return errNotRemembered
	default:
		s.Databases = slices.DeleteFunc(s.Databases, func(a string) bool { return a == addr })
	}
	return s.save(stateDir)
}

func (s Saved) save(stateDir string) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return statedir.Write(filepath.Join(stateDir, savedFile), append(b, '\n'), 0o600)
}

// credentialFiles adds the credential files of the user's home (Detect) to
// cfg, and returns the hosts they name for the policy's allow list: only
// the files the user let it have. Nothing is asked: -home-credentials is a yes
// to all of them, and is saved for each. Without it, a file is used that has a
// yes saved for every host it names; any other is left out, said once in one
// line, and saved as a no. A -mount on a file's place stands in front of it.
func (cfg *Config) credentialFiles(d Deps, pc gateway.PolicyConfig, s *Saved) ([]string, error) {
	if d.Home == "" {
		return nil, nil
	}
	policy, err := gateway.ParsePolicy(pc)
	if err != nil {
		return nil, err
	}
	var use, news []Offer
	for _, o := range Detect(d.Home, d.Log) {
		if _, set := cfg.Mounts[o.Target]; set || o.Target == knownHostsFile && cfg.SSHKnownHosts != "" {
			continue
		}
		o.Allow = slices.DeleteFunc(o.Allow, func(e string) bool { return allowed(policy, e) })
		a, answered := s.Files[o.Host]
		covered := answered && !slices.ContainsFunc(o.Allow, func(e string) bool { return !slices.Contains(a.Hosts, e) })
		switch {
		case covered && a.Accepted:
			use = append(use, o)
		case !covered || cfg.HomeCredentials: // new, or let in now
			news = append(news, o)
		} // else a no that was said before: left out quietly
	}
	if len(news) > 0 {
		if s.Files == nil {
			s.Files = map[string]Answer{}
		}
		for _, o := range news {
			s.Files[o.Host] = Answer{Accepted: cfg.HomeCredentials, Hosts: o.Allow}
		}
		if err := s.save(cfg.StateDir); err != nil {
			return nil, err
		}
	}
	if len(news) > 0 && cfg.HomeCredentials {
		use = append(use, news...)
		msg := "The sandbox gets scrubbed copies of these files of your home, and this project's policy allows the hosts they name:\n"
		for _, o := range news {
			msg += "  " + o.describe(d.Home) + "\n"
		}
		fmt.Fprint(d.Log, msg)
	} else if len(news) > 0 {
		more := ""
		if len(news) > 1 {
			more = fmt.Sprintf(" and %d more", len(news)-1)
		}
		fmt.Fprintf(d.Log, "Found ~%s%s in your home; not given to the sandbox. To let the agent use them: redactproxy launch -home-credentials\n",
			strings.TrimPrefix(news[0].Host, d.Home), more)
	}
	var allow []string
	for _, o := range use {
		if o.Target == knownHostsFile {
			cfg.SSHKnownHosts = o.Host
			continue
		}
		if cfg.Mounts == nil {
			cfg.Mounts = map[string]string{}
		}
		cfg.Mounts[o.Target] = o.Host
		if o.currentContext {
			cfg.currentContext = append(cfg.currentContext, o.Target)
		}
		for _, e := range o.Allow {
			allow = addHost(allow, e)
		}
	}
	return allow, nil
}

// describe is the offer's line in the question.
func (o Offer) describe(home string) string {
	line := "~" + strings.TrimPrefix(o.Host, home)
	if o.Note != "" {
		line += " (" + o.Note + ")"
	}
	if len(o.Allow) > 0 {
		line += "  allow: " + strings.Join(o.Allow, ", ")
	}
	return line
}

// allowed reports whether the policy already allows an allow entry.
func allowed(p *gateway.Policy, entry string) bool {
	host, port := entry, ""
	if i := strings.LastIndexByte(entry, ':'); i >= 0 {
		host, port = entry[:i], entry[i+1:]
	}
	if port == "" {
		return p.Allowed(host, 443) && p.Allowed(host, 80)
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && p.Allowed(host, uint16(n))
}
