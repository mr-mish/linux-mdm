package server

import (
	_ "embed"
	"net/http"
	"os"
	"path/filepath"
	"regexp"

	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/version"
)

//go:embed install.sh
var installScript []byte

var (
	downloadNameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]*$`)
	debNameRE      = regexp.MustCompile(`^mdm-agent_([0-9][0-9A-Za-z.+~]*)_([a-z0-9]+)\.deb$`)
	rpmNameRE      = regexp.MustCompile(`^mdm-agent-([0-9][0-9A-Za-z.+~]*)-([0-9]+)\.([a-z0-9_]+)\.rpm$`)
)

// handleCACert serves the device CA certificate. It is public; installers
// check it against the fingerprint in the enrollment string.
func (s *Server) handleCACert(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Write(pki.EncodeCertPEM(s.cfg.CA.Cert))
}

func (s *Server) handleInstallScript(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/x-shellscript; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Write(installScript)
}

// handleDownload serves agent packages from DownloadsDir. The special name
// "latest" answers with the file name of the newest package for
// ?format=deb|rpm&arch=ARCH.
func (s *Server) handleDownload(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if s.cfg.DownloadsDir == "" {
		writeErr(w, http.StatusNotFound, "no_downloads", "this server has no agent packages (start it with --downloads-dir)")
		return
	}
	if name == "latest" {
		best := s.latestPackage(r.URL.Query().Get("format"), r.URL.Query().Get("arch"))
		if best == "" {
			writeErr(w, http.StatusNotFound, "not_found", "no package for that format and architecture")
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte(best))
		return
	}
	if !downloadNameRE.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	f, err := os.Open(filepath.Join(s.cfg.DownloadsDir, name))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeContent(w, r, name, st.ModTime(), f)
}

func (s *Server) latestPackage(format, arch string) string {
	entries, err := os.ReadDir(s.cfg.DownloadsDir)
	if err != nil {
		return ""
	}
	best, bestVer := "", ""
	for _, e := range entries {
		var ver, a string
		switch format {
		case "deb":
			if m := debNameRE.FindStringSubmatch(e.Name()); m != nil {
				ver, a = m[1], m[2]
			}
		case "rpm":
			if m := rpmNameRE.FindStringSubmatch(e.Name()); m != nil {
				ver, a = m[1]+"-"+m[2], m[3]
			}
		}
		if ver == "" || a != arch {
			continue
		}
		if best == "" || compareVersions(ver, bestVer) > 0 {
			best, bestVer = e.Name(), ver
		}
	}
	return best
}

// compareVersions compares package versions.
func compareVersions(a, b string) int { return version.Compare(a, b) }
