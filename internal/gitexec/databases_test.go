package gitexec

import "testing"

// The sandbox clones a repository of somebody else's from a host that the user allowed. The
// addresses in it open no database, and the user isn't told that their project names one.
func TestCloneNamesNoDatabase(t *testing.T) {
	o := newOriginAhead(t, httpsRemote, nil, func(o *origin, _ *Config) {
		work := o.real + "-other"
		o.host("clone", "-q", o.bare, work)
		o.write(work, ".env", "A=postgres://a:b@db.other.example:5432/x\nB=redis://:x@localhost:6379\nC=mysql://a:b@localhost:9001/x\n")
		o.host("-C", work, "add", "-A")
		o.host("-C", work, "commit", "-qm", "x")
		o.host("-C", work, "push", "-q", "origin", "HEAD:main")
	})
	if res := o.run("clone", "-q", httpsRemote, "vendor/lib"); res.Code != 0 {
		t.Fatalf("clone: %+v", res)
	}
	if got := o.read(o.real, "vendor/lib/.env"); got == "" {
		t.Fatal("the clone has no .env")
	}
	if all := o.databases.List(); len(all) != 0 {
		t.Errorf("after the clone: %+v", all)
	}
}
