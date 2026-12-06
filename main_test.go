package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedTLSWakeRequest(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef"
	key, _, _, err := targetKey("02:11:22:33:44:55", "255.255.255.255")
	if err != nil {
		t.Fatal(err)
	}
	called := false
	server := httptest.NewTLSServer(&service{tokenHash: sha256.Sum256([]byte(token)), targets: map[string]struct{}{key: {}},
		send: func(_ net.HardwareAddr, _ net.IP) error { called = true; return nil }})
	defer server.Close()
	pin := sha256.Sum256(server.Certificate().Raw)
	client := server.Client()
	client.Transport = &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true, // The pinned leaf is the trust anchor, as in the app.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || sha256.Sum256(cs.PeerCertificates[0].Raw) != pin {
				return errors.New("pin mismatch")
			}
			return nil
		}}}
	req, err := http.NewRequest(http.MethodPost, server.URL+"/v1/wake", strings.NewReader(`{"macAddress":"02:11:22:33:44:55","broadcastAddress":"255.255.255.255"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted || !called {
		t.Fatalf("status %d, sent %v", resp.StatusCode, called)
	}
}

func TestWakeAuthorizationAndAllowlist(t *testing.T) {
	token := "0123456789abcdef0123456789abcdef"
	key, _, _, err := targetKey("02:11:22:33:44:55", "255.255.255.255")
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	s := &service{tokenHash: sha256.Sum256([]byte(token)), targets: map[string]struct{}{key: {}},
		send: func(mac net.HardwareAddr, ip net.IP) error { calls++; return nil }}
	request := func(token, body string) int {
		r := httptest.NewRequest(http.MethodPost, "/v1/wake", strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w.Code
	}
	valid := `{"macAddress":"02:11:22:33:44:55","broadcastAddress":"255.255.255.255"}`
	if got := request("wrong", valid); got != http.StatusUnauthorized {
		t.Fatal(got)
	}
	if got := request(token, `{"macAddress":"02:11:22:33:44:56","broadcastAddress":"255.255.255.255"}`); got != http.StatusForbidden {
		t.Fatal(got)
	}
	if got := request(token, `{"macAddress":"02:11:22:33:44:55","broadcastAddress":"127.0.0.1"}`); got != http.StatusBadRequest {
		t.Fatal(got)
	}
	if got := request(token, valid+`{}`); got != http.StatusBadRequest {
		t.Fatal(got)
	}
	if got := request(token, valid); got != http.StatusAccepted {
		t.Fatal(got)
	}
	if got := request(token, valid); got != http.StatusTooManyRequests {
		t.Fatal(got)
	}
	if calls != 1 {
		t.Fatalf("sent %d packets", calls)
	}
}

func TestPacket(t *testing.T) {
	mac, _ := net.ParseMAC("02:11:22:33:44:55")
	p := packet(mac)
	if len(p) != 102 || !bytes.Equal(p[:6], bytes.Repeat([]byte{255}, 6)) {
		t.Fatal("invalid magic packet header")
	}
	for i := 0; i < 16; i++ {
		if !bytes.Equal(p[6+i*6:12+i*6], mac) {
			t.Fatal("invalid repetition")
		}
	}
}

func TestInitializeCreatesIndependentIdentityAndNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	if err := initialize(dir); err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(filepath.Join(dir, "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "server.key"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(cert, key); err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(cert)
	if block == nil {
		t.Fatal("no certificate")
	}
	if _, err := x509.ParseCertificate(block.Bytes); err != nil {
		t.Fatal(err)
	}
	secret, err := os.ReadFile(filepath.Join(dir, "token.txt"))
	if err != nil || len(strings.TrimSpace(string(secret))) != 64 {
		t.Fatal("invalid generated token")
	}
	if err := initialize(dir); err == nil {
		t.Fatal("overwrote identity")
	}
}
