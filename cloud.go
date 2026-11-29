package main

import (
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"time"
)

type cloudSession struct {
	Server         *net.UDPAddr
	ClientID       uint32
	CamID          uint32
	CamPublicIP    net.IP
	CamPublicPort  uint16
	SelfPublicIP   net.IP
	SelfPublicPort uint16
	RelayID        uint32
}

func parseUint32Auto(s string) (uint32, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(s), 0, 32)
	return uint32(v), err
}

func buildCloudProbe(localIP net.IP, localPort int, camID, clientID uint32) ([]byte, error) {
	ip4 := localIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("IPv4 local invalido: %v", localIP)
	}
	// Captured iWFCam preflight:
	// 1TEG cmd=3, len=32, constant=1, clientID, 0, camID, LAN IP, LAN UDP port.
	b := make([]byte, 40)
	copy(b[0:4], "1TEG")
	binary.LittleEndian.PutUint16(b[4:6], 0x0003)
	binary.LittleEndian.PutUint16(b[6:8], 32)
	binary.LittleEndian.PutUint32(b[8:12], 1)
	binary.LittleEndian.PutUint32(b[12:16], clientID)
	binary.LittleEndian.PutUint32(b[16:20], 0)
	binary.LittleEndian.PutUint32(b[20:24], camID)
	copy(b[24:28], ip4)
	binary.BigEndian.PutUint16(b[28:30], uint16(localPort))
	return b, nil
}

func buildZeroTEGLookup(uid string) []byte {
	b := make([]byte, 108)
	copy(b[0:4], "0TEG")
	binary.LittleEndian.PutUint16(b[4:6], 0)
	binary.LittleEndian.PutUint16(b[6:8], 100)
	binary.LittleEndian.PutUint32(b[8:12], 1)
	copy(b[12:44], []byte(uid))
	// Exact marker seen in the app capture.
	b[76] = 0x42
	b[77] = 0x52
	return b
}

func buildCloudRegister(localIP net.IP, localPort int, camID uint32, uid, hash string) ([]byte, error) {
	ip4 := localIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("IPv4 local invalido: %v", localIP)
	}
	if len(hash) != 12 {
		return nil, fmt.Errorf("password hash precisa ter 12 chars")
	}
	if len(uid) > 32 {
		return nil, fmt.Errorf("UID muito grande")
	}
	b := make([]byte, 148)
	copy(b[0:4], "1TEG")
	binary.LittleEndian.PutUint16(b[4:6], 0x0000)
	binary.LittleEndian.PutUint16(b[6:8], 140)
	binary.LittleEndian.PutUint32(b[8:12], 1)
	binary.LittleEndian.PutUint32(b[20:24], camID)
	copy(b[24:28], ip4)
	binary.BigEndian.PutUint16(b[30:32], uint16(localPort))
	copy(b[32:64], []byte(uid))
	b[64] = 0x09
	copy(b[65:77], []byte(hash))
	b[80] = 0x01
	b[82] = 0xaa
	b[83] = 0xcc
	return b, nil
}

func buildCloudConnect(sess cloudSession, localIP net.IP, localPort int, hash string) []byte {
	b := make([]byte, 48)
	copy(b[0:4], "1TEG")
	binary.LittleEndian.PutUint16(b[4:6], 0x0004)
	binary.LittleEndian.PutUint16(b[6:8], 40)
	binary.LittleEndian.PutUint32(b[8:12], sess.ClientID)
	binary.LittleEndian.PutUint32(b[16:20], sess.CamID)
	copy(b[20:24], sess.SelfPublicIP.To4())
	binary.BigEndian.PutUint16(b[24:26], sess.SelfPublicPort)
	binary.BigEndian.PutUint16(b[26:28], uint16(localPort))
	copy(b[28:32], localIP.To4())
	b[32] = 0x09
	copy(b[33:45], []byte(hash))
	return b
}

func buildCloudPunch(sess cloudSession) []byte {
	b := make([]byte, 32)
	copy(b[0:4], "1TEG")
	binary.LittleEndian.PutUint16(b[4:6], 0x0006)
	binary.LittleEndian.PutUint16(b[6:8], 24)
	copy(b[8:12], sess.CamPublicIP.To4())
	binary.BigEndian.PutUint16(b[12:14], sess.CamPublicPort)
	binary.LittleEndian.PutUint16(b[14:16], 10)
	binary.LittleEndian.PutUint32(b[16:20], 1)
	binary.LittleEndian.PutUint32(b[20:24], sess.ClientID)
	binary.LittleEndian.PutUint32(b[28:32], sess.CamID)
	return b
}

func buildRelay(sess cloudSession, inner []byte) []byte {
	b := make([]byte, 28+len(inner))
	copy(b[0:4], "1TEG")
	binary.LittleEndian.PutUint16(b[4:6], 0x0009)
	binary.LittleEndian.PutUint16(b[6:8], uint16(20+len(inner)))
	binary.LittleEndian.PutUint32(b[8:12], sess.ClientID)
	relayID := sess.RelayID
	if relayID == 0 {
		relayID = 1
	}
	binary.LittleEndian.PutUint32(b[12:16], relayID)
	copy(b[16:20], sess.CamPublicIP.To4())
	binary.BigEndian.PutUint16(b[20:22], sess.CamPublicPort)
	binary.LittleEndian.PutUint32(b[24:28], uint32(len(inner)))
	copy(b[28:], inner)
	return b
}

func parseCloudSessionPacket(p []byte, remote *net.UDPAddr) (cloudSession, bool) {
	if len(p) < 160 || string(p[:4]) != "1TEG" || binary.LittleEndian.Uint16(p[4:6]) != 2 {
		return cloudSession{}, false
	}
	s := cloudSession{
		Server:         &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: remote.Port},
		ClientID:       binary.LittleEndian.Uint32(p[8:12]),
		CamID:          binary.LittleEndian.Uint32(p[16:20]),
		CamPublicIP:    net.IPv4(p[72], p[73], p[74], p[75]),
		CamPublicPort:  binary.BigEndian.Uint16(p[76:78]),
		SelfPublicIP:   net.IPv4(p[84], p[85], p[86], p[87]),
		SelfPublicPort: binary.BigEndian.Uint16(p[88:90]),
	}
	if s.ClientID == 0 || s.CamID == 0 || s.CamPublicPort == 0 || s.SelfPublicPort == 0 {
		return cloudSession{}, false
	}
	return s, true
}

// validateCloudSession rejects session packets that parse correctly but are not
// usable for this camera. Non-authoritative cloud servers can answer with a
// long packet that has bogus fields (observed: camPublic=255.0.0.0:65280 and
// someone else's clientID), and using it only wastes a full handshake cycle.
func validateCloudSession(s cloudSession, camID uint32) error {
	if s.CamID != camID {
		return fmt.Errorf("camID 0x%08x nao e o desta camera (0x%08x)", s.CamID, camID)
	}
	ip := s.CamPublicIP.To4()
	if ip == nil || ip[0] == 0 || ip[0] >= 224 {
		return fmt.Errorf("camPublic invalido %s:%d", s.CamPublicIP, s.CamPublicPort)
	}
	return nil
}

// cloudIdentity remembers which cloud server serves the camera and the client
// ID that server assigned to it. The camera can move to another cloud server
// when it reboots, and each server assigns its own client ID, so this is
// rediscovered on every session and the last known value is kept as fallback.
type cloudIdentity struct {
	clientID uint32
	server   string
}

// discoverCloudHome asks every cloud server, from a throwaway socket, which
// one currently serves the camera and with which client ID.
//
// Observed REG replies (1TEG cmd=2):
//   - the server that serves the camera answers with the short form
//     (100 bytes, no session block) carrying the camera ID and the client ID
//     it assigned to this camera;
//   - the other servers answer with a zeroed reply, or with the long form
//     (168 bytes) carrying their own client ID and a bogus endpoint
//     (camPublic=255.0.0.0:65280).
//
// Seen for camera 1 on 47.251.51.63 (0x00108a82), camera 2 on 47.251.51.63
// (0x0010d850) and camera 1 after a reboot on 8.216.32.7 (0x00114b2f).
func discoverCloudHome(host, uid string, camID uint32, hash string, localIP net.IP) (*net.UDPAddr, uint32, error) {
	cands := cloudCandidates(host)
	if len(cands) == 0 {
		return nil, 0, fmt.Errorf("nenhum servidor cloud resolvido")
	}
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, 0, err
	}
	defer conn.Close()

	req, err := buildCloudRegister(localIP, conn.LocalAddr().(*net.UDPAddr).Port, camID, uid, hash)
	if err != nil {
		return nil, 0, err
	}
	for _, a := range cands {
		_, _ = conn.WriteToUDP(req, a)
	}

	buf := make([]byte, 4096)
	deadline := time.Now().Add(1500 * time.Millisecond)
	replies := 0
	for replies < len(cands) && time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(deadline)
		n, remote, e := conn.ReadFromUDP(buf)
		if e != nil {
			break
		}
		p := buf[:n]
		if n < 20 || string(p[:4]) != "1TEG" || binary.LittleEndian.Uint16(p[4:6]) != 2 {
			continue
		}
		replies++
		cid := binary.LittleEndian.Uint32(p[8:12])
		rcam := binary.LittleEndian.Uint32(p[16:20])
		dbg("CLOUD HOME RX: %s len=%d clientID=0x%08x camID=0x%08x", remote, n, cid, rcam)
		if n < 160 && cid != 0 && rcam == camID {
			return &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: remote.Port}, cid, nil
		}
	}
	return nil, 0, fmt.Errorf("nenhum servidor reconheceu a camera (%d de %d responderam)", replies, len(cands))
}

// isRelayedMedia reports whether p is a cloud relay packet (1TEG cmd=9) that
// carries a camera media packet (inner 2TEG type=3), i.e. audio/video that
// travelled through the vendor cloud instead of the direct path.
func isRelayedMedia(p []byte) bool {
	return len(p) >= 36 &&
		string(p[:4]) == "1TEG" &&
		binary.LittleEndian.Uint16(p[4:6]) == 9 &&
		string(p[28:32]) == "2TEG" &&
		binary.LittleEndian.Uint16(p[32:34]) == 3
}

func relayInner0(stage uint32) []byte {
	b := []byte{
		0x32, 0x54, 0x45, 0x47, 0x01, 0x00, 0x1c, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x01, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00,
	}
	binary.LittleEndian.PutUint32(b[8:12], stage)
	return b
}

func relayControl(stage uint32, cmd uint32, arg uint32) []byte {
	b := make([]byte, 28)
	copy(b[0:4], "2TEG")
	binary.LittleEndian.PutUint16(b[4:6], 1)
	binary.LittleEndian.PutUint16(b[6:8], 20)
	binary.LittleEndian.PutUint32(b[8:12], stage)
	binary.LittleEndian.PutUint32(b[12:16], cmd)
	binary.LittleEndian.PutUint32(b[16:20], arg)
	return b
}

func sendRelayBootstrap(conn *net.UDPConn, sess cloudSession) {
	stage := sess.RelayID
	if stage == 0 {
		stage = 1
	}
	seq := [][]byte{
		relayInner0(stage),
		relayControl(stage, 13, 1),
		relayControl(stage, 14, 2),
		relayControl(stage, 15, 0),
		relayControl(stage, 15, 2),
		relayControl(stage, 21, 0),
	}
	labels := []string{"cmd0", "cmd13", "cmd14", "cmd15a0", "cmd15a2", "cmd21"}
	for i, inner := range seq {
		_, _ = conn.WriteToUDP(buildRelay(sess, inner), sess.Server)
		dbg("CLOUD: relay bootstrap %s enviado (relayID=%d innerStage=%d)", labels[i], sess.RelayID, stage)
		if i != len(seq)-1 {
			time.Sleep(20 * time.Millisecond)
		}
	}
}

func cloudCandidates(host string) []*net.UDPAddr {
	seen := map[string]bool{}
	var out []*net.UDPAddr
	add := func(ip net.IP) {
		if ip == nil || ip.To4() == nil {
			return
		}
		s := ip.String()
		if seen[s] {
			return
		}
		seen[s] = true
		out = append(out, &net.UDPAddr{IP: ip.To4(), Port: 10102})
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		if ips, err := net.LookupIP(h); err == nil {
			for _, ip := range ips {
				add(ip)
			}
		}
	}
	// Addresses observed in the capture.
	for _, s := range []string{"47.251.51.63", "47.105.83.157", "8.216.32.7"} {
		add(net.ParseIP(s))
	}
	return out
}

func cloudSetup(conn *net.UDPConn, localIP net.IP, localPort int, camID, clientID uint32, uid, hash, host string, afterPreflight func()) (cloudSession, error) {
	cands := cloudCandidates(host)
	if len(cands) == 0 {
		return cloudSession{}, fmt.Errorf("nenhum servidor cloud resolvido")
	}
	buf := make([]byte, 4096)

	// V8: the real app does this cmd=3 preflight BEFORE registration.
	// The earlier bridge skipped it, and the cloud ignored the registration.
	// clientID comes from --client-id (default: the ID captured from the app).
	probe, err := buildCloudProbe(localIP, localPort, camID, clientID)
	if err != nil {
		return cloudSession{}, err
	}
	log.Printf("CLOUD: preflight cmd3 clientID=0x%08x em %d servidor(es)", clientID, len(cands))
	for _, a := range cands {
		dbg("CLOUD: PREFLIGHT -> %s", a)
		_, _ = conn.WriteToUDP(probe, a)
	}

	var preferred *net.UDPAddr
	var preflightSess cloudSession
	deadline := time.Now().Add(1800 * time.Millisecond)
	_ = conn.SetReadDeadline(deadline)
	for time.Now().Before(deadline) {
		n, remote, e := conn.ReadFromUDP(buf)
		if e != nil {
			break
		}
		if n < 8 {
			continue
		}
		prefix := string(buf[:4])
		if prefix == "1TEG" {
			cmd := binary.LittleEndian.Uint16(buf[4:6])
			dbg("CLOUD PREFLIGHT RX: %s cmd=%d len=%d hex=%x", remote, cmd, n, buf[:minInt(n, 64)])
			if cmd == 2 && n >= 160 {
				if ps, ok := parseCloudSessionPacket(buf[:n], remote); ok {
					// The preflight carries our clientID, so a session that is
					// really ours echoes it back.
					if ps.ClientID != clientID {
						log.Printf("CLOUD: sessao do preflight de %s rejeitada: clientID 0x%08x nao e o enviado (0x%08x)",
							remote, ps.ClientID, clientID)
						continue
					}
					if err := validateCloudSession(ps, camID); err != nil {
						log.Printf("CLOUD: sessao do preflight de %s rejeitada: %v", remote, err)
						continue
					}
					if preferred == nil {
						preferred = &net.UDPAddr{IP: append(net.IP(nil), remote.IP...), Port: remote.Port}
						preflightSess = ps
						dbg("CLOUD: sessao valida no preflight: server=%s clientID=0x%08x camID=0x%08x camPublic=%s:%d selfPublic=%s:%d",
							ps.Server, ps.ClientID, ps.CamID, ps.CamPublicIP, ps.CamPublicPort, ps.SelfPublicIP, ps.SelfPublicPort)
						// A valid session is in hand: stop waiting out the full window
						// and only drain the other servers' short replies briefly.
						deadline = time.Now().Add(250 * time.Millisecond)
						_ = conn.SetReadDeadline(deadline)
					}
				}
			}
		}
	}
	_ = conn.SetReadDeadline(time.Time{})

	// PCAP order: the app primes the direct camera peer only AFTER the cloud preflight
	// has returned a valid session, and BEFORE the 0TEG directory/REG/CONNECT phase.
	if afterPreflight != nil {
		afterPreflight()
	}

	// The app also asks the 0TEG directory servers before registration.
	lookup := buildZeroTEGLookup(uid)
	dirServers := []string{"47.105.85.47", "47.254.26.168", "47.251.51.63", "8.216.32.7"}
	for _, s := range dirServers {
		a := &net.UDPAddr{IP: net.ParseIP(s), Port: 10101}
		_, _ = conn.WriteToUDP(lookup, a)
		dbg("CLOUD: 0TEG lookup -> %s", a)
	}
	// Drain the directory replies so they don't contaminate the next phase.
	// Stop as soon as every directory server has answered.
	_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	dirReplies := 0
	for dirReplies < len(dirServers) {
		n, remote, e := conn.ReadFromUDP(buf)
		if e != nil {
			break
		}
		if n >= 8 {
			dbg("CLOUD DIR RX: %s prefix=%q len=%d", remote, string(buf[:4]), n)
			if string(buf[:4]) == "0TEG" {
				dirReplies++
			}
		}
	}
	_ = conn.SetReadDeadline(time.Time{})

	req, err := buildCloudRegister(localIP, localPort, camID, uid, hash)
	if err != nil {
		return cloudSession{}, err
	}

	// Once preflight returned a full valid session, that server is authoritative.
	// Do NOT fan REG out to the other cloud servers: one of them can return a
	// syntactically long (168-byte) packet with bogus endpoint fields and poison
	// the active session (observed: camPublic=255.0.0.0:65280).
	var ordered []*net.UDPAddr
	if preferred != nil {
		ordered = append(ordered, &net.UDPAddr{IP: append(net.IP(nil), preferred.IP...), Port: 10102})
		dbg("CLOUD: preflight escolheu servidor autoritativo %s; REG sera enviado somente a ele", ordered[0])
	} else {
		ordered = append(ordered, cands...)
	}

	dbg("CLOUD: registrando UID=%s camID=0x%08x em %d servidor(es)", uid, camID, len(ordered))
	for _, a := range ordered {
		dbg("CLOUD: REG -> %s", a)
		_, _ = conn.WriteToUDP(req, a)
	}

	deadline = time.Now().Add(750 * time.Millisecond)
	_ = conn.SetReadDeadline(deadline)
	var sess cloudSession
	for time.Now().Before(deadline) {
		n, remote, e := conn.ReadFromUDP(buf)
		if e != nil {
			break
		}
		if n < 8 {
			continue
		}
		if string(buf[:4]) != "1TEG" {
			log.Printf("CLOUD REG RX estranho: %s prefix=%q len=%d", remote, string(buf[:4]), n)
			continue
		}
		cmd := binary.LittleEndian.Uint16(buf[4:6])
		dbg("CLOUD REG RX: %s cmd=%d len=%d hex=%x", remote, cmd, n, buf[:minInt(n, 64)])
		if cmd == 2 && preflightSess.Server != nil && remote.IP.Equal(preflightSess.Server.IP) {
			// The full preflight response already gave us the correct clientID,
			// camID and public endpoints and stays authoritative. REG is only an
			// acknowledgement in the captures we are reproducing, so once the
			// authoritative server has answered there is nothing left to wait for.
			dbg("CLOUD: REG confirmado por %s; mantendo sessao autoritativa do PREFLIGHT", remote)
			break
		}
		if cmd != 2 || n < 160 {
			continue
		}
		if rs, ok := parseCloudSessionPacket(buf[:n], remote); ok {
			if preflightSess.Server != nil {
				// Long REG reply from a non-authoritative server: never let it
				// replace the preflight session (observed: camPublic=255.0.0.0:65280).
				dbg("CLOUD: REG longo de %s ignorado: clientID=0x%08x camID=0x%08x camPublic=%s:%d selfPublic=%s:%d",
					remote, rs.ClientID, rs.CamID, rs.CamPublicIP, rs.CamPublicPort, rs.SelfPublicIP, rs.SelfPublicPort)
				continue
			}
			if err := validateCloudSession(rs, camID); err != nil {
				log.Printf("CLOUD: sessao do REG de %s rejeitada: %v (clientID devolvido=0x%08x)", remote, err, rs.ClientID)
				continue
			}
			// The REG request does not carry a clientID, so a different one here
			// is not proof of a bad session; make it visible instead of rejecting.
			if rs.ClientID != clientID {
				log.Printf("CLOUD: REG de %s devolveu clientID 0x%08x, diferente do configurado (0x%08x)", remote, rs.ClientID, clientID)
			}
			sess = rs
			log.Printf("CLOUD: escolhido pelo REG=%s clientID=0x%08x camID=0x%08x camPublic=%s:%d selfPublic=%s:%d",
				remote, sess.ClientID, sess.CamID, sess.CamPublicIP, sess.CamPublicPort, sess.SelfPublicIP, sess.SelfPublicPort)
			break
		}
	}
	if preflightSess.Server != nil {
		sess = preflightSess
		log.Printf("CLOUD: escolhido=%s clientID=0x%08x camID=0x%08x camPublic=%s:%d selfPublic=%s:%d",
			sess.Server, sess.ClientID, sess.CamID, sess.CamPublicIP, sess.CamPublicPort, sess.SelfPublicIP, sess.SelfPublicPort)
	}
	if sess.Server == nil {
		_ = conn.SetReadDeadline(time.Time{})
		return sess, fmt.Errorf("sem sessao cloud valida")
	}

	c4 := buildCloudConnect(sess, localIP, localPort, hash)
	_, _ = conn.WriteToUDP(c4, sess.Server)
	dbg("CLOUD: CONNECT cmd4 -> %s", sess.Server)

	relayedMediaPkts := 0
	relayedMediaBytes := 0
	sentPunch := false
	sentRelayInitial := false
	sentBootstrap := false // V15: intentionally remains false; direct bootstrap is in main.go

	// The working iWFCam capture performs this phase very quickly:
	// first relayed packet -> initial relay reply; cmd5 -> NAT punch;
	// server cmd6 -> relay bootstrap burst; direct 2TEG hello starts ~20ms later.
	deadline = time.Now().Add(1400 * time.Millisecond)
	_ = conn.SetReadDeadline(deadline)
	for time.Now().Before(deadline) {
		n, remote, e := conn.ReadFromUDP(buf)
		if e != nil {
			break
		}
		if n < 8 {
			continue
		}

		// Do not silently eat direct-camera 2TEG traffic here.
		// In the real app, the direct handshake starts only after the relay bootstrap.
		if string(buf[:4]) == "2TEG" {
			log.Printf("CLOUD: direct 2TEG chegou cedo de %s len=%d; encerrando fase cloud", remote, n)
			break
		}
		if string(buf[:4]) != "1TEG" {
			continue
		}

		cmd := binary.LittleEndian.Uint16(buf[4:6])
		dbg("CLOUD RX: %s cmd=%d len=%d hex=%x", remote, cmd, n, buf[:minInt(n, 64)])

		if isRelayedMedia(buf[:n]) {
			relayedMediaPkts++
			relayedMediaBytes += n
		}

		if cmd == 9 && n >= 28 {
			rid := binary.LittleEndian.Uint32(buf[12:16])
			if rid != 0 && sess.RelayID == 0 {
				sess.RelayID = rid
				dbg("CLOUD: relayID dinamico=%d", sess.RelayID)
			}
			if !sentRelayInitial {
				_, _ = conn.WriteToUDP(buildRelay(sess, relayInner0(func() uint32 {
					if sess.RelayID != 0 {
						return sess.RelayID
					}
					return 1
				}())), sess.Server)
				sentRelayInitial = true
				dbg("CLOUD: relay inicial enviado (relayID=%d)", sess.RelayID)
			}
		}

		if cmd == 5 && !sentPunch {
			punch := buildCloudPunch(sess)
			_, _ = conn.WriteToUDP(punch, sess.Server)
			sentPunch = true
			dbg("CLOUD: NAT punch cmd6 enviado")
		}

		if cmd == 6 && !sentBootstrap {
			// V18: restore the exact order seen in the working iWFCam capture:
			// cloud cmd6 -> relay bootstrap burst -> direct 2TEG hello.
			// Some camera states ignore the direct hello if this authorization/bootstrap
			// phase was skipped. V15-V17 intentionally skipped it; V18 restores it.
			sendRelayBootstrap(conn, sess)
			sentBootstrap = true
			log.Printf("CLOUD: cmd6 recebido; relay bootstrap enviado antes do P2P direto (relayID=%d)", sess.RelayID)
			break
		}
	}

	if relayedMediaPkts > 0 {
		log.Printf("CLOUD: a camera enviou midia pelo relay da nuvem durante o setup: %d pkts / %d KB",
			relayedMediaPkts, relayedMediaBytes/1024)
	}

	if !sentPunch {
		_, _ = conn.WriteToUDP(buildCloudPunch(sess), sess.Server)
		log.Printf("CLOUD: NAT punch cmd6 enviado (fallback)")
	}
	if sess.RelayID == 0 {
		sess.RelayID = 1
		log.Printf("CLOUD: relayID nao veio do servidor; usando fallback=1")
	}
	if !sentRelayInitial {
		_, _ = conn.WriteToUDP(buildRelay(sess, relayInner0(func() uint32 {
			if sess.RelayID != 0 {
				return sess.RelayID
			}
			return 1
		}())), sess.Server)
		log.Printf("CLOUD: relay inicial enviado (fallback)")
	}
	if !sentBootstrap {
		// If cmd6 did not arrive in time, do not start direct P2P without the
		// relay bootstrap. The working app capture sends this burst immediately
		// before the direct hello.
		sendRelayBootstrap(conn, sess)
		sentBootstrap = true
		log.Printf("CLOUD: relay bootstrap enviado por timeout/fallback")
	}
	_ = conn.SetReadDeadline(time.Time{})
	return sess, nil
}
