package launch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"redactproxy/internal/app"
	"redactproxy/internal/ca"
	"redactproxy/internal/detect"
	"redactproxy/internal/discover"
	"redactproxy/internal/egress"
	"redactproxy/internal/fsproj"
	"redactproxy/internal/marker"
	"redactproxy/internal/scrub"
	"redactproxy/internal/standin"
	"redactproxy/internal/store"
	"redactproxy/internal/vendor"
)

type scrubbed struct {
	files         map[string]string // sandbox path → scrubbed copy of a credential file
	note          string            // what the agent is told (agentNote), a file beside the copies
	env           []string
	vendorKeys    map[string]string // vendor ID → real key, for the proxy
	vendorMarkers map[string]string // vendor ID → its key's marker, for the sandbox
	upstreamCAs   []string          // PEM: the CAs of the clusters in mounted kubeconfigs
	kubeHosts     []string          // the servers of mounted kubeconfigs: Kubernetes API hosts
	// wrote reports whether a sandbox may have made the last change to a file.
	wrote func(store.Changed) bool
}

// scrubAll scrubs what the sandbox gets besides the projection:
// credential files become fresh copies, and its environment is scrubbed.
// A client certificate and its key in a credential file become a stand-in
// pair authority signs (scrub.Standins); the workspace gets none. The
// workspace itself is the proxy's to project.
func scrubAll(cfg Config, key []byte, id string, authority *ca.CA, getenv func(string) string, log io.Writer) (scrubbed, error) {
	sc := scrubbed{vendorKeys: map[string]string{}, vendorMarkers: map[string]string{}, files: map[string]string{}}
	st, err := store.Open(filepath.Join(cfg.StateDir, storeFile), key, id)
	if err != nil {
		return sc, err
	}
	if err := standin.Check(st); err != nil {
		return sc, err
	}
	cfg.stopped = st.SandboxGone(cfg.stopped)
	sc.wrote = st.BySandbox
	// What an earlier launch mounted says nothing about this one: a signing
	// key is a mounted file's only by the files below.
	st.ResetMounted()
	if err := app.HideKey(st, key); err != nil {
		return sc, err
	}
	// The vendors' keys: the proxy gets them, the sandbox their markers.
	for _, v := range vendor.Vendors {
		k := strings.TrimSpace(getenv(v.Env))
		if k == "" {
			continue
		}
		mk, err := vendor.BindKey(st, v.ID, k)
		if err != nil {
			return sc, err
		}
		sc.vendorKeys[v.ID], sc.vendorMarkers[v.ID] = k, mk
	}
	if err := cfg.registerFound(st); err != nil {
		return sc, err
	}
	eng := detect.New(st, detect.Config{DeclaredDomains: SplitList(cfg.DeclaredDomains), ProjectNames: cfg.names, Paranoid: cfg.Paranoid, Also: cfg.also})
	tellKeys(log, eng, st, cfg.discovered)
	copies, err := cfg.scrubFiles(&sc, st, eng, authority, log)
	if err != nil {
		return sc, err
	}
	if sc.env, err = cfg.environment(getenv, log); err != nil {
		return sc, err
	}
	if sc.env, err = scrub.Env(sc.env, eng); err != nil {
		return sc, err
	}
	if copies > 0 || len(sc.env) > 0 {
		fmt.Fprintf(log, "The sandbox gets %s and %s, with stand-ins for their secrets.\n", count(copies, "credential file"), count(len(sc.env), "variable"))
	}
	return sc, st.Flush()
}

// registerFound puts the values that the user declared, and those that discover
// found, into the store.
func (cfg Config) registerFound(st *store.Store) error {
	// Declared values are secrets in the sandbox's copies too, as the
	// proxy registers them when it starts (app.ParseDeclared, checked).
	var declared []string
	if cfg.DeclaredFile != "" {
		b, err := os.ReadFile(cfg.DeclaredFile)
		if err != nil {
			return err
		}
		if declared, _, err = app.ParseDeclared(b); err != nil {
			return fmt.Errorf("launch: the declared-secrets file: %w", err)
		}
		for _, v := range declared {
			if _, err := st.Register(v, marker.Declared, store.Origin{Source: store.SourceFile, Ref: "declared"}); err != nil {
				return err
			}
		}
	}
	// So are the values discover found where their place says what they are.
	// A declared value is matched wherever its bytes are, which a value of
	// four or five characters must not be: that one is registered as a
	// password, and so matched as a whole token (detect's rule on short
	// values). Its origin is its file, and not "declared", so the user may say
	// on the console that it is no secret ("fp"), for later launches too. An
	// address (SMTP_AUTH_USER) is a token, which has an address for a stand-in.
	for _, f := range cfg.discovered {
		if slices.Contains(declared, f.Value) || st.Exempted(f.Value) {
			continue
		}
		t := marker.Declared
		if detect.TokenOnly(f.Value) {
			t = marker.Password
		} else if detect.IsAddress(f.Key, f.Value) {
			t = marker.Token
		}
		if _, err := st.Register(f.Value, t, store.Origin{Source: store.SourceFile, Ref: f.Source, Rule: "discover", Key: f.Key, Changed: cfg.changed(f.Source)}); err != nil {
			return err
		}
	}
	return nil
}

// scrubFiles writes the sandbox's copies of the credential files, says in sc
// where they are and what the proxy has to know of them, and returns how many
// there are.
func (cfg Config) scrubFiles(sc *scrubbed, st *store.Store, eng *detect.Engine, authority *ca.CA, log io.Writer) (int, error) {
	mounts := filepath.Join(cfg.StateDir, "mounts")
	if err := os.RemoveAll(mounts); err != nil { // copies from an earlier launch
		return 0, err
	}
	standins := &scrub.Standins{CA: authority, Store: st}
	targets := slices.Sorted(maps.Keys(cfg.Mounts))
	// A certificate and its key in files of their own pair up too.
	for _, target := range targets {
		if b, err := os.ReadFile(cfg.Mounts[target]); err == nil {
			if b, err = scrub.File(target, b, eng); err == nil {
				standins.Peers = append(standins.Peers, string(b))
			}
		}
	}
	copies := map[string][]byte{}
	standinKeys := map[string]string{} // stand-in key PEM → the mount it went to
	for i, target := range targets {
		b, placed, err := cfg.scrubFile(target, sc, st, eng, standins, log)
		if err != nil {
			return 0, err
		}
		for _, p := range placed {
			standinKeys[strings.TrimSuffix(p.KeyPEM, "\n")] = target
		}
		name := strconv.Itoa(i) + "-" + path.Base(target)
		copies[name], sc.files[target] = b, filepath.Join(mounts, name)
	}
	if cfg.SSHKnownHosts != "" {
		if _, ok := cfg.Mounts[knownHostsFile]; ok {
			return 0, fmt.Errorf("launch: -mount on %s and -ssh-known-hosts", knownHostsFile)
		}
		b, err := os.ReadFile(cfg.SSHKnownHosts)
		if err != nil {
			return 0, err
		}
		if b, err = knownHostsCopy(b, eng); err != nil {
			return 0, err
		}
		copies["ssh_known_hosts"], sc.files[knownHostsFile] = b, filepath.Join(mounts, "ssh_known_hosts")
	}
	credentials := len(copies)
	copies[agentNoteName], sc.note = []byte(agentNote(cfg.Paranoid)), filepath.Join(mounts, agentNoteName)
	if err := scrub.WriteOverlay(mounts, copies); err != nil {
		return 0, err
	}
	// A stand-in key is useless outside, but a key the sandbox holds: what
	// the agent shows of it is redacted as any key. Registered once the
	// copies are written, so they keep it.
	for k, target := range standinKeys {
		if _, err := st.Register(k, marker.PrivateKey, store.Origin{Source: store.SourceFile, Ref: target, Rule: "standin", InSandbox: true}); err != nil {
			return 0, err
		}
	}
	return credentials, nil
}

// scrubFile is the sandbox's copy of the credential file mounted at target,
// and the stand-in pairs that were placed in it.
func (cfg Config) scrubFile(target string, sc *scrubbed, st *store.Store, eng *detect.Engine, standins *scrub.Standins, log io.Writer) ([]byte, []store.Standin, error) {
	file := cfg.Mounts[target]
	real, err := os.ReadFile(file)
	if err != nil {
		return nil, nil, err
	}
	if slices.Contains(cfg.currentContext, target) {
		var ok bool
		if real, _, _, ok = kubeCurrentContext(real); !ok {
			return nil, nil, fmt.Errorf("launch: %s: the current context can't be told from the others", file)
		}
	}
	b, err := scrub.File(target, real, eng)
	if err != nil {
		return nil, nil, fmt.Errorf("launch: %s can't be searched for secrets, and the sandbox may not have it as it is: %w", file, err)
	}
	text, placed, err := standins.Apply(string(b))
	if err != nil {
		return nil, nil, err
	}
	// A credential that names its destination is bound to it.
	fsproj.BindCredentials(st, eng, target, string(real))
	// A stand-in goes unasked only where this file binds the real key.
	for _, sd := range placed {
		sd.Hosts = nil
		for _, bd := range st.Bindings(sd.Key) {
			if bd.Ref == target && bd.Position == "auth" && !slices.Contains(sd.Hosts, bd.Host) {
				sd.Hosts = append(sd.Hosts, bd.Host)
			}
		}
		st.AddStandin(sd)
	}
	// A key that signs assertions (a service account's, a GitHub App's)
	// goes as a stand-in the sandbox signs with; the proxy signs again
	// with the real key. A file that names its host (a service
	// account's) binds its values to it: there the key signs unasked,
	// and the file's other values go back in what it signs. Any other
	// key signs by the user's approval.
	if hosts, ok := egress.SigningKey(real); ok && len(placed) == 0 {
		for _, m := range standin.FindAll(st, text) {
			for _, h := range hosts {
				st.Bind(m.ID, store.Binding{Host: h, Position: egress.PosSign.String(), Ref: target})
			}
		}
		if text, err = standins.Data(text); err != nil {
			return nil, nil, err
		}
	}
	if !isKubeconfig(real) {
		return []byte(text), placed, nil
	}
	b, cas, dropped := kubeSandboxCopy([]byte(text), real, placed)
	sc.upstreamCAs = append(sc.upstreamCAs, cas...)
	for _, h := range fsproj.KubeServers(string(real)) {
		sc.kubeHosts = addHost(sc.kubeHosts, h)
	}
	fmt.Fprintf(log, "%s: the sandbox's copy goes without %d CA and client-certificate fields (stand-ins stay); the proxy checks the clusters' CAs\n", target, dropped)
	return b, placed, nil
}

// environment is what the user gives the sandbox of variables, unscrubbed: the
// lines of -env-file, and the launcher's own that -env names.
func (cfg Config) environment(getenv func(string) string, log io.Writer) (env []string, err error) {
	if cfg.EnvFile != "" {
		b, err := os.ReadFile(cfg.EnvFile)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				env = append(env, line)
			}
		}
	}
	for _, name := range cfg.Env {
		if v := getenv(name); v != "" {
			env = append(env, name+"="+v)
		} else {
			fmt.Fprintf(log, "warning: -env %s: not set in the launcher's environment\n", name)
		}
	}
	return env, nil
}

// tellKeys says which of the values found have a stand-in that looks like a key too: who
// sees it in the sandbox must not take it for a leak.
func tellKeys(log io.Writer, eng *detect.Engine, st *store.Store, found []discover.Finding) {
	var names []string
	for _, f := range found {
		e, ok := st.Find(f.Value)
		if !ok {
			continue
		}
		if _, ok = eng.KeyStandin(e.ID); ok && !slices.Contains(names, clean(f.Key)) {
			names = append(names, clean(f.Key))
		}
	}
	if len(names) == 0 {
		return
	}
	const most = 10
	more := ""
	if len(names) > most {
		more, names = fmt.Sprintf(" and %d more", len(names)-most), names[:most]
	}
	fmt.Fprintf(log, "These are keys, and programs check a key's form: %s%s. In the sandbox a key that begins with %q is a stand-in, not yours.\n",
		strings.Join(names, ", "), more, standin.KeyHead)
}

// usable returns each value of found once, without those too short to look for
// everywhere, and how many these are.
func usable(found []discover.Finding) (values []discover.Finding, short int) {
	seen := map[string]bool{}
	for _, f := range found {
		if _, _, err := detect.ValidateDeclared([]string{f.Value}); err != nil {
			continue
		} else if utf8.RuneCountInString(f.Value) < 4 {
			short++
		} else if !seen[f.Value] {
			seen[f.Value], values = true, append(values, f)
		}
	}
	return values, short
}

func sayShort(w io.Writer, short int) {
	if short > 0 {
		fmt.Fprintf(w, "Values shorter than four characters stay as they are, they would match everywhere: %d.\n", short)
	}
}

// discover finds the workspace's secrets where their place says what they
// are (internal/discover), and a kubectl context's if the user named one.
// They are declared values: matched exactly wherever they show up. Only
// their count is printed, and the store is the only place they are kept.
// A value under five characters would match widely and is left to the
// detectors.
func (cfg Config) discover(ctx context.Context, d Deps) ([]discover.Finding, error) {
	found, err := d.search(cfg.Workspace, "", cfg.Paranoid)
	if err != nil {
		return nil, err
	}
	if !cfg.Paranoid {
		found = slices.DeleteFunc(found, func(f discover.Finding) bool { return testSettings(f.Source) })
	}
	if cfg.KubeContext != "" {
		if d.Kubectl == nil {
			return nil, errors.New("launch: -kube-context needs kubectl")
		}
		k, err := discover.Kube(ctx, d.Kubectl, cfg.KubeContext)
		if err != nil {
			return nil, err
		}
		found = append(found, k...)
	}
	more, moreNames, err := cfg.discoverDirs(d)
	if err != nil {
		return nil, err
	}
	found = append(found, more...)
	values, short := usable(found)
	if len(values) == 0 {
		fmt.Fprintln(d.Log, "No secrets found in the project's settings files.")
	} else {
		fmt.Fprintf(d.Log, "Found %s in the project's settings files: the agent gets stand-ins.\n", count(len(values), "secret"))
	}
	sayShort(d.Log, short)
	if dirs := installed(cfg.Workspace); len(dirs) > 0 {
		fmt.Fprintf(d.Log, "Not shared: %s. The agent installs its own in the sandbox, the first time; they stay there.\n", strings.Join(dirs, " and "))
	}
	if n := repositories(cfg.Workspace); n > 0 {
		fmt.Fprintf(d.Log, "git doesn't work inside the repositories in this folder (%d). To work on one: %s.\n", n, inOne)
	}
	names, err := discover.Names(cfg.Workspace)
	if err != nil {
		return nil, err
	}
	for _, n := range append(names, moreNames...) {
		fmt.Fprintf(d.Log, "warning: the agent sees this file name as it is, and the model can't name it back once redacted: %s\n", n)
	}
	return values, nil
}

// testSettings reports whether the settings file source is one of the project's tests
// and no file that tools log in with: appsettings.json in a folder of tests. What it holds
// is the tests' data, which the agent reads as it is (detect.Unredacted). Declared here, it
// would be hidden there after all. A .env is read wherever it is.
func testSettings(source string) bool {
	return !scrub.SecretFile(source) && detect.TestFile(source)
}
