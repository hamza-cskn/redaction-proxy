package egress

import (
	"net/http"
	"strings"

	"redactproxy/internal/gateway"
)

// A file that is no text can't be redacted: a font, a picture, a library, a
// browser for the tests. What a host on the public internet gives to anybody who
// asks doesn't have to be, though. A secret in it is no secret, and everybody has
// what is in it of the user's.
//
// The answer doesn't say whether it is such a file. The request does: it says
// which file is wanted and nothing else, it went to a server that proved its
// name, and that has no address of this network's. With a login in any form (a
// header, a cookie, an address that is signed, a client certificate, a value of
// the user's) the file can be one that only the user gets, and stays out.
//
// What comes in is searched for known values as a package of a registry's is, and
// an archive is opened for it.

// publicFile returns why resp may be no file that its host gives to everybody; ""
// if it is one.
func (h *handler) publicFile(resp *http.Response) string {
	p, r, host := h.e.cfg.Policy, resp.Request, strings.ToLower(h.d.Host)
	switch {
	case p.Mode == gateway.ModeParanoid:
		return "in paranoid mode a file that can't be read comes only from a registry"
	case h.e.cfg.Public == nil || h.scheme != "https" || h.d.Port != 443 || h.d.Marker || !publicName.MatchString(host):
		return "this host isn't asked over HTTPS by a name of the public internet"
	case p.DataHost(host) || h.kubeAPI():
		return "this host holds the user's data"
	case h.standin != nil || h.valued || len(h.resolved) > 0 || !onlyThese(r):
		return "this request has a login, or a header that no download needs"
	case r.Method != http.MethodGet || r.ContentLength != 0 || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.User != nil || !cleanPath(r.URL):
		return "this request says more than which file it wants"
	case h.saysMore(r, nil) != nil:
		return "this request holds a value of the user's"
	case resp.StatusCode != http.StatusOK:
		return "this is an error, or a part of a file, which nobody can open"
	case !h.e.cfg.Public(r.Context(), h.d):
		return "this host has an address that isn't of the public internet"
	}
	return ""
}
