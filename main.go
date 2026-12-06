package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"crypto/ecdsa"
	"crypto/elliptic"
)

type target struct {
	MAC       string `json:"macAddress"`
	Broadcast string `json:"broadcastAddress"`
}

type config struct {
	Listen  string   `json:"listen"`
	Cert    string   `json:"certificate"`
	Key     string   `json:"privateKey"`
	Token   string   `json:"tokenFile"`
	Targets []target `json:"targets"`
}

type wakeRequest struct {
	MAC       string `json:"macAddress"`
	Broadcast string `json:"broadcastAddress"`
}

type service struct {
	tokenHash [32]byte
	targets   map[string]struct{}
	send      func(net.HardwareAddr, net.IP) error
	mu        sync.Mutex
	lastWake  time.Time
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "init" {
		if err := initialize("."); err != nil {
			log.Fatal(err)
		}
		return
	}
	configPath := flag.String("config", "config.json", "path to configuration file")
	flag.Parse()
	if err := serve(*configPath); err != nil {
		log.Fatal(err)
	}
}

func serve(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var c config
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	if c.Listen == "" || c.Cert == "" || c.Key == "" || c.Token == "" {
		return errors.New("listen, certificate, privateKey and tokenFile are required")
	}
	base := filepath.Dir(path)
	resolve := func(p string) string {
		if filepath.IsAbs(p) {
			return p
		}
		return filepath.Join(base, p)
	}
	token, err := os.ReadFile(resolve(c.Token))
	if err != nil {
		return err
	}
	tokenText := strings.TrimSpace(string(token))
	if len(tokenText) < 32 || strings.ContainsAny(tokenText, "\r\n") {
		return errors.New("token must contain at least 32 characters on one line")
	}
	allowed := make(map[string]struct{}, len(c.Targets))
	for _, t := range c.Targets {
		key, _, _, err := targetKey(t.MAC, t.Broadcast)
		if err != nil {
			return fmt.Errorf("invalid configured target: %w", err)
		}
		allowed[key] = struct{}{}
	}
	if len(allowed) == 0 {
		return errors.New("configure at least one allowed target")
	}
	s := &service{tokenHash: sha256.Sum256([]byte(tokenText)), targets: allowed, send: sendMagicPacket}
	server := &http.Server{Addr: c.Listen, Handler: s, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second,
		MaxHeaderBytes: 8 * 1024, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	log.Printf("wake helper listening on %s; %d target(s) allowed", c.Listen, len(allowed))
	return server.ListenAndServeTLS(resolve(c.Cert), resolve(c.Key))
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodPost || r.URL.Path != "/v1/wake" || r.URL.RawQuery != "" {
		http.NotFound(w, r)
		return
	}
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, prefix) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	hash := sha256.Sum256([]byte(strings.TrimPrefix(header, prefix)))
	if subtle.ConstantTimeCompare(hash[:], s.tokenHash[:]) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	defer r.Body.Close()
	r.Body = http.MaxBytesReader(w, r.Body, 2048)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	var request wakeRequest
	if err := decoder.Decode(&request); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(&struct{}{}); err != io.EOF {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if request.Broadcast == "" {
		request.Broadcast = "255.255.255.255"
	}
	key, mac, broadcast, err := targetKey(request.MAC, request.Broadcast)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if _, ok := s.targets[key]; !ok {
		http.Error(w, "target not allowed", http.StatusForbidden)
		return
	}
	s.mu.Lock()
	if time.Since(s.lastWake) < time.Second {
		s.mu.Unlock()
		http.Error(w, "try again later", http.StatusTooManyRequests)
		return
	}
	s.lastWake = time.Now()
	s.mu.Unlock()
	if err := s.send(mac, broadcast); err != nil {
		http.Error(w, "wake transmission failed", http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

func targetKey(address, broadcast string) (string, net.HardwareAddr, net.IP, error) {
	mac, err := net.ParseMAC(address)
	if err != nil || len(mac) != 6 || mac[0]&1 != 0 {
		return "", nil, nil, errors.New("a unicast 6-byte MAC address is required")
	}
	ip := net.ParseIP(broadcast).To4()
	if ip == nil || ip[3] != 255 {
		return "", nil, nil, errors.New("broadcast must be an IPv4 broadcast address ending in 255")
	}
	return strings.ToLower(mac.String()) + "|" + ip.String(), mac, ip, nil
}

func packet(mac net.HardwareAddr) []byte {
	b := make([]byte, 6, 102)
	for i := range b {
		b[i] = 0xff
	}
	for i := 0; i < 16; i++ {
		b = append(b, mac...)
	}
	return b
}

func initialize(dir string) error {
	for _, name := range []string{"config.json", "server.crt", "server.key", "token.txt"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("refusing to overwrite %s", name)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "OpenScreens wake helper"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.AddDate(5, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return err
	}
	conf, err := json.MarshalIndent(config{Listen: "127.0.0.1:5912", Cert: "server.crt", Key: "server.key", Token: "token.txt", Targets: []target{}}, "", "  ")
	if err != nil {
		return err
	}
	files := []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"server.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0600},
		{"token.txt", []byte(hex.EncodeToString(secret) + "\n"), 0600},
		{"server.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644},
		{"config.json", append(conf, '\n'), 0600},
	}
	for _, f := range files {
		file, err := os.OpenFile(filepath.Join(dir, f.name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, f.mode)
		if err != nil {
			return err
		}
		_, writeErr := file.Write(f.data)
		closeErr := file.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return closeErr
		}
	}
	digest := sha256.Sum256(der)
	fmt.Printf("Certificate SHA-256: %x\nEdit config.json to add allowed targets and choose a private listen address.\nToken is in token.txt; keep it secret.\n", digest)
	return nil
}
