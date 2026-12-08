package egress

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"

	"redactproxy/internal/detect"
	"redactproxy/internal/unpack"
)

// errRefused: the response was refused with a status, nothing to cut.
var errRefused = errors.New("egress: response refused")

// isArchive reports a compressed archive, by type or by magic bytes.
func isArchive(contentType string, head []byte) bool {
	mt, _, _ := mime.ParseMediaType(contentType)
	switch mt {
	case "application/gzip", "application/x-gzip", "application/zip", "application/x-zip-compressed", "application/x-compressed-tar":
		return true
	}
	return bytes.HasPrefix(head, []byte{0x1f, 0x8b}) || bytes.HasPrefix(head, []byte("PK\x03\x04"))
}

// relayArchive decompresses and scans an archive before passing it on
// (§11). One too big to scan is refused from a host that holds the user's
// data and streamed with the raw byte scan from any other.
func (h *handler) relayArchive(w http.ResponseWriter, resp *http.Response, r io.Reader) error {
	e := h.e
	buf, err := io.ReadAll(io.LimitReader(r, e.cfg.ArchiveLimit+1))
	if err != nil {
		return err
	}
	if int64(len(buf)) > e.cfg.ArchiveLimit {
		if e.cfg.Policy.DataHost(h.d.Host) {
			h.refuse(w, http.StatusBadGateway, "archive from a data host is too large to scan")
			return errRefused
		}
		setLength(w, resp)
		w.WriteHeader(resp.StatusCode)
		return h.relayBinary(w, io.MultiReader(bytes.NewReader(buf), r))
	}
	if err := h.scanArchive(resp.Request.Context(), buf); err != nil {
		reason := "archive could not be scanned"
		if errors.Is(err, errKnownValue) {
			reason = "archive holds a value the sandbox must not receive"
		}
		h.refuse(w, http.StatusBadGateway, reason)
		return errRefused
	}
	w.Header().Set("Content-Length", itoa(int64(len(buf))))
	w.WriteHeader(resp.StatusCode)
	_, err = w.Write(buf)
	return err
}

// scanArchive looks for known values in an archive's decompressed
// contents: a gzip stream (a tarball's files sit in it uncompressed) or
// every file of a zip, each with its own scanner.
func (h *handler) scanArchive(ctx context.Context, buf []byte) error {
	kind := unpack.KindZip
	if bytes.HasPrefix(buf, []byte{0x1f, 0x8b}) {
		kind = unpack.KindGzip
	}
	var s *detect.KnownScanner
	cur := -1
	found := func(hit *detect.KnownHit) error {
		if hit == nil {
			return nil
		}
		h.e.cfg.Log.Warn("known value in response", "type", string(hit.Type), "marker_id", hit.ID,
			"host_sha256", hashed(h.d.Host), "in", "archive")
		return errKnownValue
	}
	err := h.e.unpack(ctx, kind, buf, func(c unpack.Chunk) error {
		if c.Member != cur {
			if s != nil {
				if err := found(s.End()); err != nil {
					return err
				}
			}
			s, cur = h.e.cfg.Engine.NewKnownScanner(), c.Member
		}
		return found(s.Write(c.Data))
	})
	if err == nil && s != nil {
		err = found(s.End())
	}
	return err
}
