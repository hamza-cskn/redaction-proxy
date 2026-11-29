// server: a throwaway git host for the live test. HTTPS (smart HTTP through
// git http-backend, behind a token) and SSH (one authorized key) over the
// bare repositories under -root.
package main

import (
	"bytes"
	"flag"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

func main() {
	root := flag.String("root", "/srv", "")
	token := flag.String("token", "", "")
	cert := flag.String("cert", "", "")
	key := flag.String("key", "", "")
	hostKey := flag.String("host-key", "", "")
	authKey := flag.String("authorized-key", "", "")
	flag.Parse()
	log.SetFlags(0)
	go sshd(*root, *hostKey, *authKey)
	backend := &cgi.Handler{Path: "/usr/lib/git-core/git-http-backend",
		Env: []string{"GIT_PROJECT_ROOT=" + *root, "GIT_HTTP_EXPORT_ALL=1", "HOME=/tmp", "PATH=" + os.Getenv("PATH")}}
	log.Fatal(http.ListenAndServeTLS(":443", *cert, *key, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pass, ok := r.BasicAuth()
		if pass != *token {
			log.Printf("HTTP 401 %s %s auth=%v", r.Method, r.URL.Path, ok)
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			http.Error(w, "authentication required", http.StatusUnauthorized)
			return
		}
		log.Printf("HTTP OK %s %s", r.Method, r.URL.Path)
		backend.ServeHTTP(w, r)
	})))
}

func sshd(root, hostKey, authKey string) {
	kb, err := os.ReadFile(hostKey)
	if err != nil {
		log.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(kb)
	if err != nil {
		log.Fatal(err)
	}
	ab, err := os.ReadFile(authKey)
	if err != nil {
		log.Fatal(err)
	}
	allowed, _, _, _, err := ssh.ParseAuthorizedKey(ab)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), allowed.Marshal()) {
			return nil, nil
		}
		return nil, io.EOF
	}}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", ":22")
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			defer c.Close()
			sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
			if err != nil {
				log.Printf("SSH HANDSHAKE-FAILED %v", err)
				return
			}
			go ssh.DiscardRequests(reqs)
			for nc := range chans {
				ch, rq, err := nc.Accept()
				if err != nil {
					return
				}
				go session(root, sc.User(), ch, rq)
			}
		}()
	}
}

func session(root, user string, ch ssh.Channel, rq <-chan *ssh.Request) {
	defer ch.Close()
	for r := range rq {
		if r.Type != "exec" {
			r.Reply(r.Type == "env", nil)
			continue
		}
		var e struct{ Cmd string }
		ssh.Unmarshal(r.Payload, &e)
		service, path, _ := strings.Cut(e.Cmd, " ")
		code := 1
		if service == "git-upload-pack" || service == "git-receive-pack" {
			log.Printf("SSH EXEC user=%s %s", user, e.Cmd)
			cmd := exec.Command("git", strings.TrimPrefix(service, "git-"), filepath.Join(root, filepath.Clean("/"+strings.Trim(path, "'"))))
			cmd.Env = append(os.Environ(), "HOME=/tmp")
			in, _ := cmd.StdinPipe()
			cmd.Stdout, cmd.Stderr = ch, ch.Stderr()
			r.Reply(true, nil)
			go io.Copy(in, ch)
			if cmd.Run() == nil {
				code = 0
			}
		} else {
			r.Reply(false, nil)
		}
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{uint32(code)}))
		return
	}
}
