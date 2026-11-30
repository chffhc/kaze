package tunnel

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"time"
)

// GenerateCert 生成自签名证书(ECDSA P-256,有效期 10 年)。names 依次写入证书的 DNS 名称,
// 第一个同时作为 CommonName。隧道两端不走 CA 校验,而是固定校验证书的 SHA-256 指纹(pin)。
func GenerateCert(names ...string) (certPEM, keyPEM, pin string, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return
	}
	return signSelfCert(priv, names...)
}

func signSelfCert(priv *ecdsa.PrivateKey, names ...string) (certPEM, keyPEM, pin string, err error) {
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	var dns []string
	for _, n := range names {
		if n != "" {
			dns = append(dns, n)
		}
	}
	if len(dns) == 0 {
		dns = []string{"localhost"}
	}
	tpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dns[0]},
		DNSNames:     dns,
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		return
	}
	kb, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return
	}
	sum := sha256.Sum256(der)
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}))
	return certPEM, keyPEM, hex.EncodeToString(sum[:]), nil
}

func deriveStandaloneKey(keyHex string) (*ecdsa.PrivateKey, string, error) {
	raw, err := hex.DecodeString(keyHex)
	if err != nil || len(raw) < 16 {
		return nil, "", errors.New("隧道密钥无效")
	}
	curve := ecdh.P256()
	for counter := byte(0); ; counter++ {
		m := hmac.New(sha256.New, raw)
		m.Write([]byte("kaze standalone p256 v1"))
		m.Write([]byte{counter})
		scalar := m.Sum(nil)
		ecdhPriv, err := curve.NewPrivateKey(scalar)
		if err != nil {
			if counter == 255 {
				return nil, "", errors.New("无法派生独立单端密钥")
			}
			continue
		}
		pub := ecdhPriv.PublicKey().Bytes()
		if len(pub) != 65 || pub[0] != 4 {
			return nil, "", errors.New("独立单端公钥格式无效")
		}
		priv := &ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{
				Curve: elliptic.P256(),
				X:     new(big.Int).SetBytes(pub[1:33]),
				Y:     new(big.Int).SetBytes(pub[33:65]),
			},
			D: new(big.Int).SetBytes(scalar),
		}
		spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
		if err != nil {
			return nil, "", err
		}
		sum := sha256.Sum256(spki)
		return priv, "spki:" + hex.EncodeToString(sum[:]), nil
	}
}

// StandaloneCertPin 根据独立单端预共享密钥派生确定性的公钥指纹(spki:<hex>)。
func StandaloneCertPin(keyHex string) (string, error) {
	_, pin, err := deriveStandaloneKey(keyHex)
	return pin, err
}

// DeriveStandaloneCert 根据预共享密钥派生确定性 P-256 密钥并签发自签名证书及 spki 指纹。
func DeriveStandaloneCert(keyHex string, names ...string) (certPEM, keyPEM, pin string, err error) {
	priv, pin, err := deriveStandaloneKey(keyHex)
	if err != nil {
		return "", "", "", err
	}
	certPEM, keyPEM, _, err = signSelfCert(priv, names...)
	if err != nil {
		return "", "", "", err
	}
	return certPEM, keyPEM, pin, nil
}
