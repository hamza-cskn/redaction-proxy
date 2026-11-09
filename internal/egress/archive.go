package egress

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"mime"
	"net/http"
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
	if err := h.scanArchive(buf); err != nil {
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

var errInflate = errors.New("egress: archive decompresses past the limit")

// scanArchive looks for known values in an archive's decompressed
// contents: every member of a gzip stream (a tarball's files sit in it
// uncompressed) or every file of a zip.
func (h *handler) scanArchive(buf []byte) error {
	budget := h.e.cfg.InflateLimit
	scan := func(r io.Reader) error {
		s := h.e.cfg.Engine.NewKnownScanner()
		chunk := make([]byte, 32<<10)
		for {
			n, err := r.Read(chunk)
			if budget -= int64(n); budget < 0 {
				return errInflate
			}
			if hit := s.Write(chunk[:n]); hit != nil {
				h.e.cfg.Log.Warn("known value in response", "type", string(hit.Type), "marker_id", hit.ID,
					"host_sha256", hashed(h.d.Host), "in", "archive")
				return errKnownValue
			}
			if err == io.EOF {
				return nil
			}
			if err != nil {
				return err
			}
		}
	}
	if bytes.HasPrefix(buf, []byte{0x1f, 0x8b}) {
		zr, err := gzip.NewReader(bytes.NewReader(buf))
		if err != nil {
			return err
		}
		return scan(zr)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf), int64(len(buf)))
	if err != nil {
		return err
	}
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			return err
		}
		err = scan(rc)
		rc.Close()
		if err != nil {
			return err
		}
	}
	return nil
}
