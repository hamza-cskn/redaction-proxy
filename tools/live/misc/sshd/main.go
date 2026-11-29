// sshd: a throwaway SSH server for the live test (bastion and internal
// host). Public-key auth against one authorized key, "exec" answers a fixed
// line, direct-tcpip (ProxyJump) dials the asked target and logs its name.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
)

func main() {
	name := flag.String("name", "sshd", "")
	hostKey := flag.String("host-key", "", "")
	authKey := flag.String("authorized-key", "", "")
	flag.Parse()
	kb, err := os.ReadFile(*hostKey)
	if err != nil {
		log.Fatal(err)
	}
	signer, err := ssh.ParsePrivateKey(kb)
	if err != nil {
		log.Fatal(err)
	}
	ab, err := os.ReadFile(*authKey)
	if err != nil {
		log.Fatal(err)
	}
	allowed, _, _, _, err := ssh.ParseAuthorizedKey(ab)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(c ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		if bytes.Equal(k.Marshal(), allowed.Marshal()) {
			return nil, nil
		}
		return nil, fmt.Errorf("unknown key")
	}}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", ":22")
	if err != nil {
		log.Fatal(err)
	}
	log.SetFlags(0)
	log.Printf("%s listening", *name)
	for {
		c, err := l.Accept()
		if err != nil {
			log.Fatal(err)
		}
		go serve(*name, c, cfg)
	}
}

func serve(name string, c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		log.Printf("%s HANDSHAKE-FAILED %v", name, err)
		return
	}
	log.Printf("%s LOGIN user=%s", name, sc.User())
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		switch nc.ChannelType() {
		case "direct-tcpip":
			var d struct {
				Host  string
				Port  uint32
				OHost string
				OPort uint32
			}
			ssh.Unmarshal(nc.ExtraData(), &d)
			log.Printf("%s JUMP target=%s:%d", name, d.Host, d.Port)
			up, err := net.Dial("tcp", net.JoinHostPort(d.Host, fmt.Sprint(d.Port)))
			if err != nil {
				log.Printf("%s JUMP-FAILED %v", name, err)
				nc.Reject(ssh.ConnectionFailed, "cannot reach target")
				continue
			}
			ch, rq, err := nc.Accept()
			if err != nil {
				up.Close()
				continue
			}
			go ssh.DiscardRequests(rq)
			go func() { io.Copy(up, ch); up.Close() }()
			go func() { io.Copy(ch, up); ch.Close() }()
		case "session":
			ch, rq, err := nc.Accept()
			if err != nil {
				continue
			}
			go func() {
				for r := range rq {
					switch r.Type {
					case "exec":
						var e struct{ Cmd string }
						ssh.Unmarshal(r.Payload, &e)
						log.Printf("%s EXEC %q", name, e.Cmd)
						r.Reply(true, nil)
						fmt.Fprintf(ch, "hello from %s, ran: %s\n", name, e.Cmd)
						ch.SendRequest("exit-status", false, ssh.Marshal(struct{ S uint32 }{0}))
						ch.Close()
					default:
						r.Reply(r.Type == "env", nil)
					}
				}
			}()
		default:
			nc.Reject(ssh.UnknownChannelType, "no")
		}
	}
}
