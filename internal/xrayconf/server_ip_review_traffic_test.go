package xrayconf

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Functional TLS interoperability only: own CA/leaf and loopback core peer.
// An explicit mixed-case JSON serverName must remain the verification name;
// a CA-valid certificate for a foreign name must still fail.
func TestLocalServerIPReviewServerNameCase(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN required for native case-insensitive TLS identity proof")
	}
	certs := ip033Certificates(t)
	for _, field := range []string{"ServerName", "SERVERNAME", "servername"} {
		for _, foreign := range []bool{false, true} {
			t.Run(field+"/"+map[bool]string{false: "correct", true: "foreign-certificate"}[foreign], func(t *testing.T) {
				port := freePort(t)
				leaf, key := certs.cert, certs.key
				if foreign {
					leaf, key = certs.foreignCert, certs.foreignKey
				}
				stop := ip033StartServer(t, bin, "vless", port,
					map[string]any{"decryption": "none", "users": []any{map[string]any{"id": ip033UUID}}},
					map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{
						"certificates": []any{map[string]any{"certificateFile": leaf, "keyFile": key}},
					}})
				out := map[string]any{
					"protocol": "vless",
					"settings": map[string]any{"address": "original-dial.example.test", "port": port, "id": ip033UUID, "encryption": "none"},
					"streamSettings": map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{
						field:          ip033Host,
						"certificates": []any{map[string]any{"usage": "verify", "certificateFile": certs.ca}},
					}},
				}
				raw, _ := json.Marshal(out)
				input := ip033TrafficInput(t, raw)
				input.Server.Address = "original-dial.example.test"
				input.ServerIP = "127.0.0.1"
				ip033Exercise(t, bin, input, !foreign, nil, stop)
			})
		}
	}
}

// Sourcery 5050359082 claimed a bracketed IPv6 verification name is a DNS
// name. Keep Xray's actual default and prove it against its pinned binary:
// an IP SAN succeeds, while a different IPv6 identity fails ordinary TLS.
func TestLocalServerIPReviewBracketedIPv6(t *testing.T) {
	bin := os.Getenv("XRAY_BIN")
	if bin == "" {
		t.Skip("XRAY_BIN required for bracketed IPv6 TLS verification proof")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{
		SerialNumber: big.NewInt(1), IPAddresses: []net.IP{net.ParseIP("::1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(t.TempDir(), "ip.pem"), filepath.Join(t.TempDir(), "key.pem")
	for path, block := range map[string]*pem.Block{
		certFile: {Type: "CERTIFICATE", Bytes: der},
		keyFile:  {Type: "EC PRIVATE KEY", Bytes: private},
	} {
		if err := os.WriteFile(path, pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, original := range []string{"::1", "::2"} {
		t.Run(original, func(t *testing.T) {
			port := freePort(t)
			stop := ip033StartServer(t, bin, "vless", port,
				map[string]any{"decryption": "none", "users": []any{map[string]any{"id": ip033UUID}}},
				map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{
					"certificates": []any{map[string]any{"certificateFile": certFile, "keyFile": keyFile}},
				}})
			raw := ip033JSON(t, map[string]any{
				"protocol": "vless",
				"settings": map[string]any{"address": original, "port": port, "id": ip033UUID, "encryption": "none"},
				"streamSettings": map[string]any{"network": "tcp", "security": "tls", "tlsSettings": map[string]any{
					"certificates": []any{map[string]any{"usage": "verify", "certificateFile": certFile}},
				}},
			})
			input := ip033TrafficInput(t, raw)
			input.Server.Address = original
			input.ServerIP = "127.0.0.1"
			stream := mapAt(ip033Selected(ip033Build(t, input)), "streamSettings")
			if mapAt(stream, "tlsSettings")["serverName"] != "["+original+"]" {
				t.Fatal("Xray's bracketed IPv6 default changed")
			}
			ip033Exercise(t, bin, input, original == "::1", nil, stop)
		})
	}
}
