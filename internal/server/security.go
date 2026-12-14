package server

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"

	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/store"
)

// Crypto profiles.
const (
	// CryptoCompatible lets every device connect and reports how far each
	// one is from CNSA 2.0.
	CryptoCompatible = "compatible"
	// CryptoCNSA2 lets only devices that meet CNSA 2.0 connect: an
	// ML-KEM-1024 key exchange, ML-DSA-87 certificates both ways, the
	// ML-DSA-87 root pinned for profiles, and the agent in FIPS 140-3 mode.
	CryptoCNSA2 = "cnsa2"
)

const cryptoSettingKey = "crypto_profile"

// CryptoSettings is the body of GET/PUT /v1/admin/settings/crypto.
type CryptoSettings struct {
	Profile string `json:"profile"`
}

func (s *Server) cryptoProfile(ctx context.Context) string {
	if raw, err := s.cfg.Store.Setting(ctx, cryptoSettingKey); err == nil && raw != "" {
		var c CryptoSettings
		if json.Unmarshal([]byte(raw), &c) == nil && c.Profile == CryptoCNSA2 {
			return CryptoCNSA2
		}
	}
	return CryptoCompatible
}

// ServerSecurity is the server's own crypto state.
type ServerSecurity struct {
	FIPS pki.FIPS `json:"fips"`
	// PQCA and PQCAFingerprint describe the ML-DSA-87 device CA.
	PQCA            bool   `json:"pq_ca"`
	PQCAFingerprint string `json:"pq_ca_sha384,omitempty"`
	// PQSigning says profiles and commands carry ML-DSA-87 signatures.
	PQSigning   bool   `json:"pq_signing"`
	PQRootKeyID string `json:"pq_root_key_id,omitempty"`
	// Missing lists what the server lacks for the cnsa2 profile.
	Missing []string `json:"missing"`
}

// DeviceSecurity is one device's crypto posture against CNSA 2.0.
type DeviceSecurity struct {
	ID           string              `json:"id"`
	Hostname     string              `json:"hostname"`
	AgentVersion string              `json:"agent_version"`
	Online       bool                `json:"online"`
	Crypto       store.CryptoPosture `json:"crypto"`
	// Gaps lists why the device falls short of CNSA 2.0; empty means it
	// meets it.
	Gaps []string `json:"gaps"`
}

// SecurityView is returned by GET /v1/admin/security.
type SecurityView struct {
	Profile   string           `json:"profile"`
	Server    ServerSecurity   `json:"server"`
	Devices   []DeviceSecurity `json:"devices"`
	Compliant int              `json:"compliant"`
	Total     int              `json:"total"`
}

func (s *Server) serverSecurity() ServerSecurity {
	ss := ServerSecurity{FIPS: pki.FIPSState(), PQCA: s.cfg.PQCA != nil, PQSigning: s.cfg.Signer.PQKey != nil, Missing: []string{}}
	if s.cfg.PQCA != nil {
		ss.PQCAFingerprint = pki.Fingerprint384(s.cfg.PQCA.Cert)
	}
	if ss.PQSigning && s.cfg.Signer.Cert.PQ != nil {
		ss.PQRootKeyID = s.cfg.Signer.Cert.PQ.RootKeyID
	}
	if !ss.FIPS.Validated() {
		ss.Missing = append(ss.Missing, "the server does not run a validated FIPS 140-3 module in FIPS mode (build with GOFIPS140=v1.26.0)")
	}
	if !ss.PQCA {
		ss.Missing = append(ss.Missing, "the server has no ML-DSA-87 device CA (upgrade to 0.15.0 or later)")
	}
	if !ss.PQSigning {
		ss.Missing = append(ss.Missing, "the tenant has no ML-DSA-87 root (run `mdmctl keys pq-init`, see docs/UPGRADE.md)")
	}
	return ss
}

// cnsaGaps lists why a device's last connection fell short of CNSA 2.0.
func cnsaGaps(p store.CryptoPosture) []string {
	gaps := []string{}
	if p.SeenAt == nil {
		return append(gaps, "no connection recorded yet")
	}
	if p.TLSGroup != "SecP384r1MLKEM1024" && p.TLSGroup != "MLKEM1024" {
		gaps = append(gaps, "key exchange "+orUnknown(p.TLSGroup)+", not ML-KEM-1024")
	}
	if p.CertAlgorithm != "ML-DSA-87" {
		gaps = append(gaps, "device certificate "+orUnknown(p.CertAlgorithm)+", not ML-DSA-87")
	}
	if p.ServerCertAlgorithm != "ML-DSA-87" {
		if p.ServerCertAlgorithm == "" {
			gaps = append(gaps, "server certificate not reported (agent before 0.15.0)")
		} else {
			gaps = append(gaps, "server certificate "+p.ServerCertAlgorithm+", not ML-DSA-87")
		}
	}
	if p.PQRootKeyID == "" {
		gaps = append(gaps, "profiles verified with Ed25519 only, no ML-DSA-87 root pinned")
	}
	if !p.FIPSMode {
		gaps = append(gaps, "agent not in FIPS 140-3 mode")
	}
	return gaps
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	devs, err := s.cfg.Store.ListDevices(ctx, s.cfg.TenantID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not list devices")
		return
	}
	v := SecurityView{Profile: s.cryptoProfile(ctx), Server: s.serverSecurity(), Devices: []DeviceSecurity{}}
	for _, d := range devs {
		if !d.Managed() {
			continue
		}
		ds := DeviceSecurity{ID: d.ID, Hostname: d.Hostname, AgentVersion: d.AgentVersion, Online: s.hub.online(d.ID), Crypto: d.Crypto, Gaps: cnsaGaps(d.Crypto)}
		v.Total++
		if len(ds.Gaps) == 0 {
			v.Compliant++
		}
		v.Devices = append(v.Devices, ds)
	}
	// Devices that fall short first, then by name.
	sort.SliceStable(v.Devices, func(i, j int) bool {
		a, b := v.Devices[i], v.Devices[j]
		if (len(a.Gaps) == 0) != (len(b.Gaps) == 0) {
			return len(a.Gaps) > 0
		}
		return a.Hostname < b.Hostname
	})
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleGetCrypto(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, CryptoSettings{Profile: s.cryptoProfile(r.Context())})
}

// handlePutCrypto switches the crypto profile. cnsa2 needs a server that
// can meet it; devices that don't are disconnected and refused from then on.
func (s *Server) handlePutCrypto(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	var c CryptoSettings
	if !decodeBody(w, r, &c) {
		return
	}
	switch c.Profile {
	case CryptoCompatible:
	case CryptoCNSA2:
		if ss := s.serverSecurity(); len(ss.Missing) > 0 {
			writeErr(w, http.StatusConflict, "server_not_ready", "the server can't enforce CNSA 2.0 yet: "+strings.Join(ss.Missing, "; "))
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "invalid", `profile must be "compatible" or "cnsa2"`)
		return
	}
	raw, _ := json.Marshal(c)
	if err := s.cfg.Store.PutSetting(ctx, cryptoSettingKey, string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, "internal", "could not save the setting")
		return
	}
	s.audit(ctx, actor(ctx), "settings.crypto", "", c)
	if c.Profile == CryptoCNSA2 {
		// Connected devices that fall short reconnect and are checked
		// (and re-key, where that is all they lack).
		if devs, err := s.cfg.Store.ListDevices(ctx, s.cfg.TenantID); err == nil {
			for _, d := range devs {
				if len(cnsaGaps(d.Crypto)) > 0 && s.hub.online(d.ID) {
					go s.hub.disconnect(d.ID)
				}
			}
		}
	}
	writeJSON(w, http.StatusOK, c)
}

// refuseCNSA2 turns away a device that falls short of the cnsa2 profile.
// A device whose certificate is all it lacks first gets a Welcome, which
// tells an agent from 0.15.0 to re-key; it is not registered, gets no
// profiles or commands, and the connection closes once the agent hangs up
// or after cnsaRekeyGrace.
func (s *Server) refuseCNSA2(ctx context.Context, ws *websocket.Conn, r *http.Request, d *store.Device, gaps []string) {
	s.log.Warn("device refused: CNSA 2.0 required", "device", d.ID, "gaps", strings.Join(gaps, "; "))
	cert, _ := deviceFromTLS(r)
	rekey := s.cfg.PQCA != nil && !s.cfg.PQCA.Issued(cert)
	if rekey {
		welcome, _ := protocol.NewEnvelope(protocol.TypeWelcome, protocol.Welcome{
			DeviceID: d.ID, HeartbeatSeconds: int(s.cfg.Heartbeat / time.Second), ServerTimeUnixSec: time.Now().Unix(), PQCA: true,
		})
		if err := wsjson.Write(ctx, ws, welcome); err != nil {
			return
		}
	}
	s.sendError(ctx, ws, "cnsa2_required", "this server requires CNSA 2.0: "+strings.Join(gaps, "; "))
	if rekey {
		rctx, cancel := context.WithTimeout(ctx, cnsaRekeyGrace)
		for {
			var env protocol.Envelope
			if wsjson.Read(rctx, ws, &env) != nil {
				break
			}
		}
		cancel()
	}
	ws.Close(websocket.StatusPolicyViolation, "CNSA 2.0 required")
}

// cnsaRekeyGrace is how long a refused device that may re-key keeps its
// connection to do so.
const cnsaRekeyGrace = 30 * time.Second
